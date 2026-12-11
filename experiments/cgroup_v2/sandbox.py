"""The privilege model: the two ways a supervisor may own a cgroup subtree.

- The DIRECT manager: the supervisor creates the subtree itself.  A
  supervisor that is not root needs a user namespace and a cgroup namespace
  for clone3(CLONE_INTO_CGROUP), and the subtree it creates is owned by its
  own uid - which is a fact about the containment, and the experiment
  measures it.
- The USER MANAGER: the supervisor asks the user manager for a scope
  (`systemd-run --user --scope`), and the user manager owns the subtree.
  The two managers never overlap: a subtree has one owner, and the owner is
  the one that created it.
"""

from __future__ import annotations

import contextlib
import ctypes
import json
import os
import pwd
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cgroup2 import UnsupportedHost

CLONE_NEWNS = 0x00020000
CLONE_NEWUSER = 0x10000000
CLONE_NEWCGROUP = 0x02000000

CGROUP_ROOT_ENV = "POC_CGROUP_ROOT"
SECOND_UID_ENV = "POC_SECOND_UID"

SANDBOX_UNAVAILABLE_EXIT = 125
"""The exit code of a sandbox that this host does not give.

The code is part of the protocol: a runner that says "there are no
namespaces here" has to say it with this code and with nothing else, so
that a runner that failed for another reason cannot be read as a host
without namespaces.
"""

SANDBOX_BROKEN_EXIT = 126
"""The exit code of a sandbox that was entered and cannot be used."""

MAPPER_TIMEOUT = 5.0
"""How long a mapper may take before the outcome is uncertain.

The mapper writes a map of this process, and a mapper that does not
answer must not hold the sandbox for ever: the wait is bounded, and a
timeout is an UNCERTAIN map, not a map that was not written.
"""

ANSWER_TIMEOUT = 30.0
"""How long the helper may take to answer before the answer is uncertain.

The helper writes two maps, and each of the two mappers may take its own
deadline.  The wait for the answer of the helper is bounded as well: a
helper that does not answer must not hold the supervisor for ever, and the
map it was writing is UNCERTAIN - an uncertain map is not a map that may be
written again, so the single-uid fallback is not possible either.
"""


class SandboxUnavailable(Exception):
    """The host will not give this process the namespaces it needs."""


class SandboxBroken(Exception):
    """The namespaces are entered, and the process cannot use them.

    This is NOT the same as a host that will not give the namespaces: the
    process is already inside a user namespace it cannot map, so it runs
    as an unmapped uid with no capability at all.  Falling back to a plain
    run here would run the scenario in that broken state and report a
    failure that says nothing about the host - so the process must die
    instead of pretending.
    """


def _subid_range(path: Path) -> tuple[int, int] | None:
    """The range of subordinate ids the host gives this user.

    The range is what lets the sandbox have a SECOND uid: the supervisor
    keeps the uid the delegation was given to, and the workload runs under
    another one - the difference the boundary of the experiment is about.
    """

    try:
        name = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return None
    try:
        lines = Path(path).read_text().splitlines()
    except OSError:
        return None
    for line in lines:
        fields = line.split(":")
        if len(fields) == 3 and fields[0] == name:
            try:
                return int(fields[1]), int(fields[2])
            except ValueError:
                return None
    return None


def _can_map_a_range() -> bool:
    """Whether this host can give the sandbox a second uid at all."""

    if shutil.which("newuidmap") is None or shutil.which("newgidmap") is None:
        return False
    return _subid_range(Path("/etc/subuid")) is not None


def _fork_mapper() -> tuple[int, int, int]:
    """Fork the helper that writes the uid maps of this process.

    The helper is forked BEFORE the unshare: it stays in the user namespace
    of the host, which is the one that may write the maps.  It is told to
    go through a pipe, and it answers through another one.
    """

    go_read, go_write = os.pipe()
    answer_read, answer_write = os.pipe()
    pid = os.fork()
    if pid == 0:  # pragma: no cover - the helper never returns
        os.close(go_write)
        os.close(answer_read)
        try:
            # The helper has a group of its own: a helper that is stopped
            # leaves the mapper it started behind, and the group of the
            # helper goes down with it.
            os.setsid()
            go = os.read(go_read, 1)
            # A parent that gave the mapping up did not say "go": nothing
            # is mapped, and the helper does not run the mapper at all.
            answer = "err:abandoned" if go != b"g" else _run_mapper()
        except BaseException as exc:  # pragma: no cover - the helper never returns
            answer = f"err:{exc!r}"
        with contextlib.suppress(OSError):
            os.write(answer_write, answer.encode()[:400])
        os.close(answer_write)
        os._exit(0 if answer.startswith("ok") else 1)
    os.close(go_read)
    os.close(answer_write)
    return pid, go_write, answer_read


def _run_mapper() -> str:
    """Map the subordinate range into the namespace of the parent process."""

    uid_range = _subid_range(Path("/etc/subuid"))
    gid_range = _subid_range(Path("/etc/subgid"))
    if uid_range is None or gid_range is None:
        return "err:no subordinate range"
    uid, gid = os.getuid(), os.getgid()
    target = str(os.getppid())
    for command, (start, count), own in (
        ("newuidmap", uid_range, uid),
        ("newgidmap", gid_range, gid),
    ):
        try:
            result = subprocess.run(
                [command, target, "0", str(own), "1", "1", str(start), str(count)],
                capture_output=True,
                text=True,
                timeout=MAPPER_TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            # The mapper did not answer, and nothing is known about the
            # map it was writing: the outcome is uncertain, and an
            # uncertain map is not a map that may be written again.
            return f"err:uncertain:{command}: the mapper did not answer in time"
        if result.returncode != 0:
            return f"err:{command}: {result.stderr.strip()}"
    return "ok"


def _map_the_range(helper: tuple[int, int, int], timeout: float = ANSWER_TIMEOUT) -> str:
    """Let the helper write the maps, and say what it managed.

    The answer is the answer of the helper: "ok", or the reason it
    failed, and the reason says WHICH mapping failed.  That matters,
    because the two maps are written one after the other and a failure
    of the second one leaves the first one committed.
    """

    pid, go_write, answer_read = helper
    os.write(go_write, b"g")
    os.close(go_write)
    chunks = []
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            # The helper does not answer.  The read that waits for it has a
            # deadline: a helper that never closes its pipe must not hold
            # the supervisor for ever, and the map it was writing is
            # UNCERTAIN - so the fallback is not possible either.
            with contextlib.suppress(OSError):
                os.close(answer_read)
            _stop_the_helper(pid)
            return "err:uncertain:the mapper helper did not answer in time"
        ready, _, _ = select.select([answer_read], [], [], remaining)
        if not ready:
            continue
        chunk = os.read(answer_read, 400)
        if not chunk:
            break
        chunks.append(chunk)
    answer = b"".join(chunks)
    os.close(answer_read)
    _reap_the_helper(pid)
    text = answer.decode(errors="replace")
    if not text.startswith("ok"):
        print(f"sandbox: the subordinate range was not mapped: {answer.decode(errors='replace')}")
        return text
    # Inside the namespace the supervisor is uid 0 and the workload may be
    # uid 1: two different uids, and the boundary between them is the
    # boundary the experiment is about.
    os.environ[SECOND_UID_ENV] = "1"
    return "ok"


def _reap_the_helper(pid: int, seconds: float = 5.0) -> None:
    """Wait for the helper to end, with a deadline, and say if it did not."""

    deadline = time.monotonic() + seconds
    while True:
        try:
            waited, _status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return
        if waited == pid:
            return
        if time.monotonic() >= deadline:
            _kill_the_helper(pid)
            # The kill is a signal and not a reap: the helper is waited
            # for again, with a deadline of its own.
            end = time.monotonic() + 5
            while time.monotonic() < end:
                try:
                    waited, _status = os.waitpid(pid, os.WNOHANG)
                except ChildProcessError:
                    return
                if waited == pid:
                    return
                time.sleep(0.02)
            print(f"sandbox: the mapper helper {pid} did not end")
            return
        time.sleep(0.02)


def _stop_the_helper(pid: int) -> None:
    """Stop a helper that does not answer, and reap it.

    The kill is a signal and not a reap, so the helper is waited for after
    it - and the wait has a deadline of its own.
    """

    _kill_the_helper(pid)
    _reap_the_helper(pid)


def _kill_the_helper(pid: int) -> None:
    """Stop a helper, and the mapper it started.

    The helper has a group of its own, and the mapper is in that group:
    a kill that reaches only the helper leaves the mapper behind on the
    host, and a mapper that is still running is still writing maps.

    The group is only killed when the helper IS its leader: the group of
    a pid that is not a leader is a group of somebody else.
    """

    with contextlib.suppress(OSError):
        if os.getpgid(pid) == pid:
            os.killpg(pid, signal.SIGKILL)
    with contextlib.suppress(OSError):
        os.kill(pid, signal.SIGKILL)


def _release_the_helper(helper: tuple[int, int, int] | None) -> None:
    """Give the mapper helper up, and reap it.

    The helper waits for a byte that says "go".  A helper that is not
    told to go maps nothing - and it must not stay on the host either:
    a helper that waits for ever is a process that waits for ever.
    """

    if helper is None:
        return
    pid, go_write, answer_read = helper
    for fd in (go_write, answer_read):
        with contextlib.suppress(OSError):
            os.close(fd)
    _reap_the_helper(pid)


def _fallback_is_possible(answer: str) -> bool:
    """Whether the single-uid fallback may still be used.

    The two maps are committed one after the other and they cannot be
    taken back.  A failure of newuidmap leaves both maps unwritten, and
    the single-uid fallback is still possible.  A failure of newgidmap
    leaves the uid map committed: the fallback would fail on a map that
    is already written, so the sandbox is broken and says so.
    """

    return answer.startswith("err:newuidmap") or answer.startswith("err:no subordinate range")


def second_uid() -> int | None:
    """The uid a workload may use to be somebody else, if there is one."""

    value = os.environ.get(SECOND_UID_ENV)
    return int(value) if value else None


def _libc() -> ctypes.CDLL:
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.unshare.restype = ctypes.c_int
    libc.mount.restype = ctypes.c_int
    return libc


def enter_namespace() -> None:
    """Become root in a user namespace, in a cgroup namespace, in a mount ns.

    The cgroup namespace is created AFTER the user namespace, so the cgroup
    namespace belongs to the user namespace: that is what gives this process
    the right to place a child into a cgroup without being root.

    The uid map is written ONCE, and a process may write its own map only
    for its own uid.  A RANGE of uids - the subordinate ids of this user -
    may be mapped by newuidmap(1), which needs a process of the same real
    uid and a map of a process that has already unshared.  So the helper is
    forked BEFORE the unshare, and it writes the maps of this process after
    it.  A host with no subordinate ids still gets the sandbox: the helper
    is not forked, the single uid is mapped the way it always was, and the
    experiment says that there is no second uid to measure with.
    """

    uid, gid = os.getuid(), os.getgid()
    libc = _libc()
    helper = _fork_mapper() if _can_map_a_range() else None
    try:
        if libc.unshare(CLONE_NEWUSER | CLONE_NEWCGROUP | CLONE_NEWNS) != 0:
            err = ctypes.get_errno()
            raise SandboxUnavailable(
                f"unshare(NEWUSER|NEWCGROUP|NEWNS) was refused: {os.strerror(err)}.  "
                "Unprivileged user namespaces may be disabled on this host."
            )
        # From here on the namespaces EXIST: every failure is a broken sandbox
        # and not a host that said no.
        try:
            Path("/proc/self/setgroups").write_text("deny")
            if helper is None:
                Path("/proc/self/uid_map").write_text(f"0 {uid} 1")
                Path("/proc/self/gid_map").write_text(f"0 {gid} 1")
            else:
                answer = _map_the_range(helper)
                # The helper is reaped by the mapping: there is nothing
                # left to release.
                helper = None
                if answer != "ok":
                    if not _fallback_is_possible(answer):
                        raise SandboxBroken(
                            "the subordinate range was not mapped and the maps of this "
                            f"namespace are half written: {answer}"
                        )
                    # The helper could not map the range and NO map of this
                    # namespace is written: the own uid is mapped after all,
                    # and the sandbox has no second uid in it.
                    Path("/proc/self/uid_map").write_text(f"0 {uid} 1")
                    Path("/proc/self/gid_map").write_text(f"0 {gid} 1")
        except OSError as exc:
            raise SandboxBroken(f"the user namespace maps could not be written: {exc}") from exc
    finally:
        # The helper is released on EVERY path out of here: a helper that
        # waits for a byte that never comes is a process that stays on
        # the host.
        _release_the_helper(helper)

    # The cgroup namespace is the root of the hierarchy this process sees, and
    # the mount is the only writable one in here.  The mount cannot go over
    # /sys/fs/cgroup: a mount that came into this namespace is locked there.
    # The mount point is the same directory every time: a run that made a new
    # directory every time would fill the disk of the host with empty ones.
    # The uid is the uid of the HOST, not the uid of the namespace: inside
    # the namespace this process is root, and a mount point named after the
    # root of the namespace would be the same directory for every user.
    target = Path(tempfile.gettempdir()) / f"poc-cgroup2-{uid}"
    target.mkdir(exist_ok=True)
    if libc.mount(b"none", str(target).encode(), b"cgroup2", 0, None) != 0:
        err = ctypes.get_errno()
        raise SandboxBroken(f"cgroup2 cannot be mounted in a user namespace: {os.strerror(err)}")
    os.environ[CGROUP_ROOT_ENV] = str(target)


def run_in_sandbox(argv: list[str]) -> int:
    """Run a program inside the sandbox, and return its exit code."""

    pid = os.fork()
    if pid == 0:  # pragma: no cover - the child never returns
        try:
            enter_namespace()
        except SandboxUnavailable as exc:
            print(
                json.dumps({"sandbox": "unavailable", "reason": str(exc)}),
                flush=True,
            )
            print(f"sandbox: {exc}", file=sys.stderr)
            os._exit(SANDBOX_UNAVAILABLE_EXIT)
        except SandboxBroken as exc:
            print(json.dumps({"sandbox": "broken", "reason": str(exc)}), flush=True)
            print(f"sandbox: {exc}", file=sys.stderr)
            os._exit(SANDBOX_BROKEN_EXIT)
        os.execv(argv[0], argv)
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status)


def exec_in_sandbox(argv: list[str]) -> None:
    """BECOME the sandboxed process: no fork, no wrapper.

    The process that calls this is the process the kernel knows about: it
    is the supervisor of the workload, and killing it is the death of the
    supervisor.  A wrapper would put a process between the killer and the
    supervisor, and the experiment would measure the wrong death.
    """

    enter_namespace()
    os.execv(argv[0], argv)


def cgroup_root() -> Path:
    """The cgroup a subtree may be created in, in this process."""

    root = os.environ.get(CGROUP_ROOT_ENV)
    if root:
        return Path(root)
    from cgroup2 import detect

    return detect().root


def systemd_scope(command: list[str], unit: str) -> tuple[Path, subprocess.Popen]:
    """Ask the USER manager for a scope, and run a command in it.

    The scope belongs to the user manager: this process only asks for it.
    The command is left RUNNING, because a scope that is gone cannot be
    looked at - and the question of the experiment is what the scope holds
    while it holds something.

    A host whose user manager is not there is an UNSUPPORTED HOST and not a
    failure of the experiment.  A manager that took the scope and did not
    give it a cgroup is a failure - and the scope is stopped before the
    failure is reported, so that a discovery that failed does not leave a
    workload running in a scope nobody looks at any more.
    """

    name = unit if unit.endswith(".scope") else f"{unit}.scope"
    if shutil.which("systemd-run") is None:
        raise UnsupportedHost(
            "this host has no systemd-run: there is no user manager to ask for a scope here."
        )
    result = subprocess.Popen(
        ["systemd-run", "--user", f"--unit={unit}", "--scope", "--", *command],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 10.0
    seen: Path | None = None
    while time.monotonic() < deadline:
        # The scope is where systemd-run itself ended up: the process that
        # asks for a scope is moved into it, and the kernel says so.
        try:
            line = next(
                line
                for line in Path(f"/proc/{result.pid}/cgroup").read_text().splitlines()
                if line.startswith("0::")
            )
        except (OSError, StopIteration):
            line = ""
        if line:
            path = Path("/sys/fs/cgroup") / line[3:].lstrip("/")
            if path.name == name:
                # The cgroup of the scope: the one that has to go away
                # if the discovery fails.
                seen = path
            # The scope's cgroup is named after the scope.  A process that
            # was NOT moved keeps its own cgroup, and that cgroup is not
            # the scope - so the name is what tells the two apart.
            # The scope is named right, and the process that was asked to
            # run is in it: the scope holds the workload and not somebody
            # else's cgroup.
            if path.is_dir() and path.name == name and _scope_holds(path, result.pid):
                return path, result
        if result.poll() is not None:
            break
        time.sleep(0.05)
    if result.poll() is not None:
        # The client is gone and the scope was never seen: the user manager
        # did not do it, and that is a fact about the host.
        # The output is taken with a deadline: the workload may hold the
        # pipe of the client, and a wait for the end of it never ends.
        stderr = _what_the_client_said(result)
        raise UnsupportedHost(f"the user manager did not give the scope {unit}: {stderr.strip()}")
    # The client runs and the scope was not found in time.  The scope may
    # exist anyway - the workload may be running in it - so it is stopped
    # before the failure is reported.
    # The client may die between the last poll and the kill: the scope
    # holds the workload and not the client, and it is stopped all the
    # same.
    with contextlib.suppress(ProcessLookupError):
        result.kill()
    # The client that was killed is REAPED: a child that is not reaped is
    # a corpse of this process, and the wait has a deadline of its own.
    reaped = "the client was not reaped"
    try:
        result.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        reaped = "the client was not reaped in time"
    else:
        reaped = f"the client was reaped (status {result.returncode})"
    stopped = systemd_stop(name)
    stderr = _what_the_client_said(result)
    gone = _the_scope_is_gone(seen)
    raise RuntimeError(
        f"the user manager did not give the scope {unit} a cgroup: {stderr.strip()}.  "
        f"The scope was asked to stop ({stopped}) and it is {gone}.  {reaped}."
    )


def _what_the_client_said(result: subprocess.Popen, seconds: float = 1.0) -> str:
    """Whatever the client wrote, without waiting for an EOF that may not come.

    The workload may have inherited the pipe of the client: the client is
    gone and the pipe is still open, and a wait for the end of it is a
    wait that never ends.  What was written is taken here, and the rest
    is not waited for.
    """

    handles = [handle for handle in (result.stdout, result.stderr) if handle is not None]
    open_fds: dict[int, object] = {}
    for handle in handles:
        try:
            open_fds[handle.fileno()] = handle
        except (OSError, ValueError):
            continue
    chunks: list[bytes] = []
    deadline = time.monotonic() + seconds
    while open_fds:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        try:
            ready, _, _ = select.select(list(open_fds), [], [], left)
        except (OSError, ValueError):
            break
        if not ready:
            break
        for fd in ready:
            try:
                data = os.read(fd, 4096)
            except OSError:
                data = b""
            if not data:
                # The end of the pipe: nothing more will come.
                del open_fds[fd]
                continue
            chunks.append(data)
    for handle in handles:
        with contextlib.suppress(OSError, ValueError):
            handle.close()
    return b"".join(chunks).decode(errors="replace")


def _the_scope_is_gone(path: Path | None) -> str:
    """What was seen of the cgroup of the scope: gone, still there, unverified.

    A scope that was stopped is a scope whose cgroup goes away.  The wait
    is bounded: a scope that stays is a fact, and not a hang.  A cgroup
    that was never seen is not a cgroup that was seen to go away: that is
    not verified, and it is not reported as a success either.
    """

    if path is None:
        # The cgroup of the scope was never seen: nothing was observed, and
        # what was not observed is not known to be gone.
        return "unverified"
    deadline = time.monotonic() + 5.0
    while path.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    return "gone" if not path.exists() else "still there"


def _scope_holds(path: Path, pid: int) -> bool:
    """Whether the scope holds the process that was asked to run in it."""

    try:
        members = [int(part) for part in (path / "cgroup.procs").read_text().split()]
    except OSError:
        return False
    return pid in members


def systemd_stop(unit: str) -> str:
    """Stop a scope, and say what the user manager did."""

    try:
        result = subprocess.run(
            ["systemctl", "--user", "stop", unit],
            check=False,
            capture_output=True,
            text=True,
            timeout=5.0,
        )
    except subprocess.TimeoutExpired as exc:
        # The manager did not answer in time.  That is neither a stop nor
        # a hang: the scope is asked for, the answer is not there, and the
        # report says so.
        stderr = exc.stderr or ""
        if isinstance(stderr, bytes):
            stderr = stderr.decode(errors="replace")
        return json.dumps({"rc": None, "timed_out": True, "stderr": stderr.strip()})
    return json.dumps(
        {"rc": result.returncode, "timed_out": False, "stderr": result.stderr.strip()}
    )
