"""The isolation layers, as independent options around an owned workload.

This module is the PRIVILEGE MODEL of the experiment, and it is the answer
to one question of issue #8: can a layer be turned on WITHOUT turning on the
others, or does a backend enable them behind the caller's back?

The layers are the six namespaces the issue names - user, mount, PID,
network, IPC and UTS - and seccomp is measured beside them because it is a
filter and not a namespace.  Every layer is entered by its OWN flag and by
nothing else: there is no "all" in this module, and a profile that omits a
layer is a profile in which that namespace of the process is the one it
inherited.

The baseline of issue #14 - the credential drop, the removal of the
supplementary groups and the capabilities, the descriptor hygiene and
`no_new_privs` - is a MANDATORY property of every profile and not a layer.
It is measured by the host-root experiment (#14), and it is NOT repeated
here: this experiment measures what the optional layers add AROUND it, and
the runner applies `no_new_privs` after the layers are entered.

On this host the process is unprivileged (uid 1000), and the kernel gives
the other namespaces only INSIDE a user namespace: unshare(CLONE_NEWNS)
alone is refused with EPERM, and the same call after CLONE_NEWUSER
succeeds.  That is a property of THIS host and THIS privilege model, and
the experiment says so instead of assuming that a user namespace is
required for the root Supervisor of #14 - it is not measured here.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import process_identity
import seccomp as seccomp_module

LayerName = Literal["user", "mount", "pid", "net", "ipc", "uts"]
"""The order the layers are entered in.

The user namespace is FIRST: on an unprivileged host it is the thing that
gives the process the capability to create the others.  The PID namespace
is entered before the fork that runs the workload, because a PID namespace
applies to the CHILDREN of the process that unshared it.
"""


class LayerUnavailable(Exception):
    """The host will not give this layer, and the reason is the message."""


class LayerNotTested(Exception):
    """A prerequisite is absent, so the measurement did not happen."""


class LayerBroken(Exception):
    """The layer was entered and cannot be used."""


# Host detection, namespace inode reading and capability probes live in
# host.py; they are re-exported here because every consumer of this
# experiment (scenarios, runner, tests) reaches them through `layers`.
from host import (  # noqa: E402
    CLONE,
    ENTER_ORDER,
    NS_FILE,
    PR_SET_NO_NEW_PRIVS,
    Answer,
    Host,
    ProbeCrashed,
    _subid,
    detect,
    inode,
    libc,
    libseccomp_available,
    ns_inodes,
    seccomp_supported,
)

__all__ = [
    "CLONE",
    "ENTER_ORDER",
    "NS_FILE",
    "PR_SET_NO_NEW_PRIVS",
    "Answer",
    "Host",
    "LayerName",
    "ProbeCrashed",
    "_subid",
    "detect",
    "inode",
    "libc",
    "libseccomp_available",
    "ns_inodes",
    "seccomp_supported",
]


@dataclass
class Profile:
    """A named set of layers, and the mapping the user namespace gets.

    There is no default layer: an empty profile is the host's own
    namespaces, and a profile names every layer it wants.  That is the
    property the issue asks for - a profile can omit a layer without the
    backend enabling it.
    """

    layers: tuple[LayerName, ...] = ()
    uid_map: str = "single"  # "single" or "range"
    seccomp: str | None = None  # None or a name in seccomp.PROFILES

    def __post_init__(self) -> None:
        unknown = [layer for layer in self.layers if layer not in CLONE]
        if unknown:
            raise ValueError(f"unknown layers: {unknown}")
        if self.uid_map not in ("single", "range"):
            raise ValueError(f"unknown uid_map: {self.uid_map!r}")
        if self.seccomp not in (None, "invalid") and self.seccomp not in seccomp_module.PROFILES:
            raise ValueError(f"unknown seccomp profile: {self.seccomp!r}")
        if self.uid_map == "range" and "user" not in self.layers:
            raise ValueError("a uid range needs a user namespace")

    def record(self) -> dict:
        return {"layers": list(self.layers), "uid_map": self.uid_map, "seccomp": self.seccomp}


def compare_namespaces(
    host_ns: dict,
    observed_ns: dict,
    *,
    requested: set[LayerName],
    implicit: set[LayerName] | None = None,
    conditional: set[LayerName] | None = None,
    pid_from_children: bool = False,
) -> dict:
    """Compare requested namespaces with the ones actually present.

    The comparison is by namespace inode. An unreadable side is `unknown`,
    never `changed` or `unchanged`; backend-created namespaces are reported
    separately instead of being mistaken for namespaces the caller requested.
    """

    implicit = implicit or set()
    conditional = conditional or set()
    unknown_names = (requested | implicit | conditional) - set(ENTER_ORDER)
    if unknown_names:
        raise ValueError(f"unknown namespaces: {sorted(unknown_names)}")
    changed: dict[str, bool | None] = {}
    errors: dict[str, object] = {}
    for name, key in NS_FILE.items():
        observed_key = "pid_for_children" if name == "pid" and pid_from_children else key
        host_value = host_ns.get(key)
        observed_value = observed_ns.get(observed_key)
        if not isinstance(host_value, str):
            changed[name] = None
            errors[f"host.{key}"] = host_value
            continue
        if not isinstance(observed_value, str):
            changed[name] = None
            errors[f"observed.{observed_key}"] = observed_value
            continue
        changed[name] = inode(host_value) != inode(observed_value)

    effective = [name for name, value in changed.items() if value is True]
    unknown = [name for name, value in changed.items() if value is None]
    missing_requested = [name for name in sorted(requested) if changed.get(name) is False]
    undeclared_effective = [
        name
        for name in effective
        if name not in requested and name not in implicit and name not in conditional
    ]
    conditional_effective = [name for name in effective if name in conditional]
    return {
        "requested": sorted(requested),
        "implicit": sorted(implicit),
        "conditional": sorted(conditional),
        "conditional_effective": conditional_effective,
        "effective": effective,
        "changed": changed,
        "unknown": unknown,
        "errors": errors,
        "missing_requested": missing_requested,
        "undeclared_effective": undeclared_effective,
    }


def _write(path: str, text: str) -> None:
    Path(path).write_text(text)


def _map_user_namespace(pid: int, mode: str) -> str:
    """Write the uid and gid maps of a child's user namespace.

    The parent is the process that may write them, and the ORDER is a
    prerequisite the issue names: `setgroups` has to be written to "deny"
    BEFORE the gid map, or the kernel refuses the gid map to an
    unprivileged writer.  The measurement of that refusal is in the user
    scenario; here the order is the one that works.
    """

    _write(f"/proc/{pid}/setgroups", "deny")
    if mode == "range":
        uid_range = _subid("/etc/subuid")
        gid_range = _subid("/etc/subgid")
        if (
            uid_range is None
            or gid_range is None
            or not (shutil.which("newuidmap") and shutil.which("newgidmap"))
        ):
            raise LayerUnavailable(
                "the range mapping needs a subordinate id range and newuidmap/newgidmap"
            )
        start, count = uid_range
        result = subprocess.run(
            ["newuidmap", str(pid), "0", str(os.getuid()), "1", "1", str(start), str(count)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode != 0:
            raise LayerBroken(f"newuidmap failed: {result.stderr.strip()}")
        start, count = gid_range
        result = subprocess.run(
            ["newgidmap", str(pid), "0", str(os.getgid()), "1", "1", str(start), str(count)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if result.returncode != 0:
            raise LayerBroken(f"newgidmap failed: {result.stderr.strip()}")
        return "range"
    _write(f"/proc/{pid}/uid_map", f"0 {os.getuid()} 1")
    _write(f"/proc/{pid}/gid_map", f"0 {os.getgid()} 1")
    return "single"


def write_report(path: str, report: dict) -> None:
    """Write the report ATOMICALLY: a reader never sees a half-written one.

    `write_text()` creates the file before it is complete, and a parent that
    polls for the file and reads it at once can read an empty or a partial
    JSON document.  The report is written to a temporary sibling and renamed
    over the target, so the target exists only when it is whole.
    """

    target = Path(path)
    import json

    temporary = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    try:
        temporary.write_text(json.dumps(report))
        os.replace(temporary, target)
    finally:
        with contextlib.suppress(OSError):
            temporary.unlink()


def _cleanup_child(pid: int, primary: str) -> str:
    """Stop and reap the child, bounded, and say what the cleanup did.

    A child that is not reaped is a corpse of this process, and the wait is
    BOUNDED: a blocking `waitpid` after the kill would be a wait without a
    deadline on a child a signal may not end.  The answer is a DIAGNOSTIC
    and never an exception: the cleanup of a failed run must not replace the
    reason of the failure.
    """

    try:
        answer = reap(pid)
    except BaseException as exc:
        # The cleanup itself was interrupted.  It is recorded and it does not
        # travel as an exception: the reason of the failure is the reason.
        return f"{primary}; the cleanup of child {pid} did not finish: {exc!r}"
    if answer == "TIMED OUT":
        return f"{primary}; cleanup could not stop and reap child {pid}"
    return ""


def spawn(profile: Profile, spec: dict, scratch: Path, argv: list[str] | None = None) -> int:
    """Fork a child, enter the profile in it, and run the runner there.

    The parent writes the maps of the user namespace during the handshake:
    the child unshares the user namespace, says so, and WAITS for the parent
    to say that the maps are written before it enters anything else.  That
    wait is the setup order the issue asks about, and it is enforced by the
    protocol and not by a sleep.

    The child returns the runner's pid, and the runner writes the report.
    """

    spec_path = scratch / f"spec-{os.getpid()}-{time.monotonic_ns()}.json"
    spec_path.write_text(json.dumps(spec))
    runner = str(Path(__file__).resolve().parent / "runner.py")
    command = argv or [sys.executable, "-I", runner, str(spec_path)]

    up_read, up_write = os.pipe()
    try:
        go_read, go_write = os.pipe()
    except OSError:
        os.close(up_read)
        os.close(up_write)
        raise
    try:
        pid = os.fork()
    except OSError:
        for fd in (up_read, up_write, go_read, go_write):
            os.close(fd)
        raise
    if pid == 0:  # pragma: no cover - the child never returns
        os.close(up_read)
        os.close(go_write)
        try:
            if "user" in profile.layers:
                os.unshare(os.CLONE_NEWUSER)
                os.write(up_write, b"U")
                if os.read(go_read, 1) != b"G":
                    os._exit(70)
            flags = 0
            for name in ENTER_ORDER:
                if name != "user" and name in profile.layers:
                    flags |= CLONE[name]
            if flags:
                os.unshare(flags)
        except OSError as exc:
            os.write(2, f"the child could not enter the profile: {exc}\n".encode())
            os._exit(71)
        finally:
            os.close(up_write)
            os.close(go_read)
        os.execv(command[0], command)
    # The parent's side of the handshake.  From here on the parent OWNS the
    # child: the ownership travels to the caller only when this function
    # returns the pid.  Every descriptor the parent holds is closed on every
    # way out of this block, and a child that never got the release is
    # stopped and reaped instead of being left behind.
    open_fds = {up_read, up_write, go_read, go_write}
    close_errors: list[tuple[int, OSError]] = []
    failure: BaseException | None = None

    def close_fd(fd: int) -> None:
        """Close one descriptor, once, and remember a failure of the close.

        The close of a descriptor is not a reason of a failure: a close that
        failed leaves an AMBIGUOUS state - the number may be closed already,
        or it may be open and reused by somebody else - so it is never
        closed a second time, and the error is kept for the diagnostics
        instead of travelling as an exception.  A failure of one close never
        stops the closing of the others.
        """

        if fd not in open_fds:
            return
        open_fds.discard(fd)
        try:
            os.close(fd)
        except OSError as exc:
            close_errors.append((fd, exc))

    def close_notes() -> list[str]:
        """What went wrong with the closes, as diagnostics."""

        return [f"the descriptor {fd} was not closed: {exc}" for fd, exc in close_errors]

    try:
        close_fd(up_write)
        close_fd(go_read)
        if "user" in profile.layers:
            # Bounded handshake: a child that never signals would block this
            # read forever, leaking the child (and its pipes) past every
            # caller's timeout budget.
            import select as _select

            ready, _, _ = _select.select([up_read], [], [], 10.0)
            if not ready:
                raise LayerBroken("the child never signalled its user namespace within 10s")
            signal = os.read(up_read, 1)
            close_fd(up_read)
            if signal != b"U":
                raise LayerBroken(
                    f"the child signalled {signal!r} instead of entering its user namespace"
                )
            try:
                _map_user_namespace(pid, profile.uid_map)
            except (LayerUnavailable, LayerBroken, OSError, subprocess.TimeoutExpired) as exc:
                os.write(2, f"the map was not written: {exc}\n".encode())
                raise
            try:
                os.write(go_write, b"G")
            except OSError as exc:
                # The child left between the handshake and the release: there
                # is nobody to wait for the release, and the child is still
                # OURS - a child that is not reaped is a corpse of this
                # process.
                raise LayerBroken(f"the profile was not released to the child: {exc}") from exc
        else:
            close_fd(up_read)
    except BaseException as exc:
        # The child is OURS: the ownership was not handed over.  The reason
        # of the failure is kept as it is - it is not replaced by a failure of
        # the cleanup, and the cleanup itself is done in the `finally` below,
        # where a failure of a close cannot stop it.
        failure = exc
    finally:
        # Every descriptor of the parent is closed on every way out of this
        # block, and the handshake pipe goes FIRST: a child that is blocked
        # on the release must not go on to the workload.
        close_fd(go_write)
        close_fd(up_read)
        close_fd(up_write)
        close_fd(go_read)

    if failure is not None:
        # The child is stopped and reaped - bounded, because a blocking
        # `waitpid` after the kill would be a wait without a deadline.  A
        # cleanup that did not finish is a NOTE of the failure and never its
        # replacement: the original exception travels.
        note = _cleanup_child(pid, str(failure))
        if note:
            failure.add_note(note)
        for message in close_notes():
            failure.add_note(message)
        raise failure

    if close_errors:
        # A descriptor of the parent was not closed: the ownership of the
        # child does NOT travel to the caller.  The child is stopped and
        # reaped, and the error of the close is the error of the run.
        fd, error = close_errors[0]
        for message in close_notes()[1:]:
            error.add_note(message)
        note = _cleanup_child(pid, f"the descriptor {fd} was not closed: {error}")
        if note:
            error.add_note(note)
        raise error
    return pid


def reap_status(pid: int, timeout: float = 10.0) -> dict:
    """Wait for a child, bounded, and report its exit as well as the reap.

    The wait is bounded on both sides: a child that does not end within the
    timeout is killed, and the kill is followed by another BOUNDED wait - a
    blocking `waitpid` after the kill would be a wait without a deadline
    again, on a child that a signal may not end (an uninterruptible sleep
    of the kernel).  A child that is still there after both is TIMED OUT
    and not cleaned up.
    """

    deadline = time.monotonic() + timeout
    killed = False
    while True:
        try:
            waited, status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return {"state": "GONE"}
        if waited == pid:
            return _reaped(status)
        if time.monotonic() >= deadline:
            break
        time.sleep(0.01)
    with contextlib.suppress(OSError):
        identity = process_identity.snapshot(pid)
        outcome = process_identity.signal_verified(identity, 9)
        killed = bool(outcome.get("sent"))
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            waited, status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return {"state": "GONE", "killed": killed}
        if waited == pid:
            return {**_reaped(status), "killed": killed}
        time.sleep(0.01)
    return {"state": "TIMED OUT", "killed": killed}


def _reaped(status: int) -> dict:
    if os.WIFEXITED(status):
        return {"state": "REAPED", "exit_code": os.WEXITSTATUS(status), "signal": None}
    if os.WIFSIGNALED(status):
        return {"state": "REAPED", "exit_code": None, "signal": os.WTERMSIG(status)}
    return {"state": "REAPED", "exit_code": None, "signal": None, "raw_status": status}


def reap(pid: int, timeout: float = 10.0) -> str:
    """Wait for a child, bounded, and say what happened."""

    return str(reap_status(pid, timeout)["state"])
