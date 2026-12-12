"""The workloads of the experiment: the processes the cgroup has to own.

Every mode writes what it did into a manifest - one JSON object per line -
so that the supervisor can tell what the kernel did without guessing.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import signal
import sys
import time
from pathlib import Path

GATE_FD_ENV = "POC_GATE_FD"
"""The descriptor the gate of the supervisor waits on."""

GATE_TOKEN_ENV = "POC_GATE_TOKEN"
"""The token the gate is opened with."""


def note(manifest: Path, **fields: object) -> None:
    with open(manifest, "a") as handle:
        handle.write(json.dumps(fields) + "\n")
        handle.flush()


def self_cgroup() -> str:
    """The cgroup of this process, as the kernel names it."""

    for line in Path("/proc/self/cgroup").read_text().splitlines():
        if line.startswith("0::"):
            return line[3:]
    return ""


def sleep_forever() -> None:
    while True:
        time.sleep(3600)


def _the_owner_of(target: Path) -> tuple[bool | None, int | None]:
    """Whether the destination is there, and who owns it.

    The question is asked ONCE: a destination that goes away between two
    questions must not take the answer of the kernel away - the write
    that failed is what the experiment has to report.

    A destination that is NOT there is said to be not there.  A stat that
    failed for another reason says nothing at all, and an unknown is not
    a "no": the answer is then None.
    """

    try:
        return True, target.stat().st_uid
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR):
            return False, None
        return None, None


def wait_for_the_gate() -> bool:
    """Wait for the token of the gate, and say whether it came.

    A child that was started behind a gate waits for the WHOLE token: a
    byte of it, a wrong one and the end of the pipe are all no token at
    all, and a workload that nobody opened the gate for does not run.
    A child that was started without a gate has nothing to wait for, and a
    gate that is only half configured is a gate that is shut: a workload
    must not run because somebody forgot half of the gate.
    """

    fd_text = os.environ.get(GATE_FD_ENV)
    token_text = os.environ.get(GATE_TOKEN_ENV)
    if fd_text is None and token_text is None:
        # No gate at all: there is nothing to wait for.
        return True
    if not fd_text:
        # Half a gate is not a gate that is open: it is a gate that is shut.
        return False
    try:
        fd = int(fd_text)
    except ValueError:
        # The descriptor is not a descriptor: the gate cannot be waited
        # for, and a gate that cannot be waited for is not opened.
        return False
    try:
        if not token_text:
            # The descriptor is there and the token is not: the gate is
            # half configured, and it is shut.
            return False
        try:
            token = token_text.encode()
        except UnicodeEncodeError:
            # The token is not a token the gate can read: the gate stays
            # shut.
            return False
        data = b""
        try:
            while len(data) < len(token):
                try:
                    chunk = os.read(fd, len(token) - len(data))
                except InterruptedError:
                    # A read that was interrupted is not a gate that was
                    # never opened: it is read again.
                    continue
                if not chunk:
                    # The end of the pipe: the gate was never opened.
                    return False
                data += chunk
        except OSError:
            return False
        return data == token
    finally:
        # The descriptor of the gate belongs to the child, and the child
        # closes it on every path out of here - the standard ones are not
        # the gate's to close.
        if fd > 2:
            with contextlib.suppress(OSError):
                os.close(fd)


def mode_leader(manifest: str, descendants: int) -> None:
    """Fork descendants, write down who they are, and leave.

    The leader exits at once: the descendants are reparented, and they are
    still the workload's.
    """

    pids = []
    try:
        for _ in range(int(descendants)):
            pid = os.fork()
            if pid == 0:
                time.sleep(0.05)
                os.setsid()  # a new session and a new process group
                note(Path(manifest), role="descendant", pid=os.getpid(), setsid=True)
                sleep_forever()
            pids.append(pid)
        note(Path(manifest), role="leader", pid=os.getpid(), descendants=pids)
    except BaseException as exc:
        # A descendant that was already forked must not be left behind:
        # it would run for ever, and nobody would know about it.  The
        # note of the leader may be the thing that failed, and the
        # descendants are stopped all the same.
        for pid in pids:
            with contextlib.suppress(OSError):
                os.kill(pid, signal.SIGKILL)
        with contextlib.suppress(BaseException):
            note(
                Path(manifest),
                role="leader",
                pid=os.getpid(),
                descendants=pids,
                error=repr(exc),
            )
        # The failure is raised and not swallowed: the reason of the
        # failure reaches the process that started the leader, with the
        # traceback of the failure and not only with the status.
        raise
    os._exit(0)


def mode_setsid(manifest: str) -> None:
    """Leave the session and the process group, and stay in the cgroup."""

    os.setsid()
    note(Path(manifest), role="setsid", pid=os.getpid())
    sleep_forever()


def mode_invocation(manifest: str) -> None:
    """An invocation that leads a group, and a daemon that leaves it.

    This is the shape of a consumer's reusable helper: the invocation
    leads a session and a process group of its own, the daemon it starts
    leaves both with setsid(2), and the invocation itself is over.  The
    daemon keeps running, and the question the experiment asks is which
    of the two stops reaches it: the stop of the group the invocation
    owned, or the stop of the cgroup the invocation was born in.
    """

    os.setsid()
    pid = os.fork()
    if pid == 0:
        time.sleep(0.05)
        os.setsid()
        note(Path(manifest), role="daemon", pid=os.getpid())
        sleep_forever()
    note(Path(manifest), role="invocation", pid=os.getpid(), daemon=pid)
    os._exit(0)


def mode_marker(marker: str) -> None:
    """Run user code at once, and say where it ran.

    The cgroup of the process is written down WITH the marker: the question
    the experiment asks is not when the code ran but WHERE it ran - in the
    subtree of the workload, or outside it.
    """

    Path(marker).write_text(json.dumps({"pid": os.getpid(), "cgroup": self_cgroup()}))
    sleep_forever()


def mode_escape(destination: str, manifest: str) -> None:
    """Try to leave the workload, and write down what the kernel said.

    The uid the process runs under is in the note: the boundary of a
    cgroup is a permission boundary, and the question is whether a workload
    of another uid may write the destination at all.
    """

    target = Path(destination) / "cgroup.procs"
    try:
        with open(target, "w") as handle:
            handle.write(str(os.getpid()))
    except OSError as exc:
        exists, owner = _the_owner_of(target)
        note(
            Path(manifest),
            role="escape",
            pid=os.getpid(),
            uid=os.getuid(),
            moved=False,
            error=repr(exc),
            errno=getattr(exc, "errno", None),
            destination=str(target),
            destination_exists=exists,
            destination_owner_uid=owner,
            own_cgroup=self_cgroup(),
        )
    else:
        note(
            Path(manifest),
            role="escape",
            pid=os.getpid(),
            uid=os.getuid(),
            moved=True,
            error="",
            destination=str(target),
            own_cgroup=self_cgroup(),
        )
    sleep_forever()


def mode_ignore_term() -> None:
    """Refuse the polite signal, so the hard stop has to be the hard one."""

    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    sleep_forever()


def mode_sleep(seconds: str) -> None:
    time.sleep(float(seconds))


MODES = {
    "leader": mode_leader,
    "setsid": mode_setsid,
    "invocation": mode_invocation,
    "marker": mode_marker,
    "escape": mode_escape,
    "ignore-term": mode_ignore_term,
    "sleep": mode_sleep,
}


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in MODES:
        print("usage: child.py MODE [ARGS]", file=sys.stderr)
        return 2
    if not wait_for_the_gate():
        # The gate was never opened: this process is not the workload of
        # anybody, and it does not run as one.
        print("child: the gate was not opened: the workload does not run", file=sys.stderr)
        return 127
    MODES[argv[0]](*argv[1:])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
