"""The cgroup v2 owner: a subtree, the ways into it, and the ways to look at it.

Everything the operating system knows about a cgroup v2 subtree is asked
here, and nothing else is: the detection of the host, the ways a process gets
INTO a subtree, the membership, the events and the stop.

The rules this module keeps:

- A subtree has exactly ONE manager.  A handle can only be made for a
  subtree this process created; there is no adoption of somebody else's.
- The way IN is chosen by the caller and never chosen by the library: a
  kernel that cannot do clone3(CLONE_INTO_CGROUP) is refused, and the attach
  path is a different, named path - never a silent fallback.
- The answer about a workload is one of three: it is POPULATED, it is EMPTY,
  or nobody could tell.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import math
import os
import select
import signal
import time
from dataclasses import dataclass, field
from pathlib import Path

# clone3(2): the child is placed into the cgroup the caller names, before the
# child runs a single instruction of its own.  Linux 5.7 and later.
CLONE_INTO_CGROUP = 0x20000000
SIGCHLD = 17
SYS_CLONE3 = 435

#: The token of the gate.  It is written TWICE when the gate is opened:
#: the first copy is read by the forked process before it runs a single
#: instruction of its own, the second one by the program itself before it
#: dispatches a workload.  A byte of it, a wrong token and the end of the
#: pipe all open nothing.
GATE_TOKEN = b"poc-gate"

#: The descriptor the gate is handed to the program on.  It is above the
#: three standard ones and it is the ONE descriptor a workload may see.
GATE_FD = 3

#: How long the parent waits for the child to say that it ran.
EXEC_REPORT_TIMEOUT = 10.0
"""How long the parent waits for the answer of the child.

The child says that it FAILED by writing the reason on the pipe; the end
of the pipe says that the child said nothing, and the kernel is asked what
that means.  A child that could not be set up, or whose program does not
exist, says why before it dies.  The wait is bounded: a child that does
not answer must not turn a spawn into a hang.
"""

#: The status a child leaves with when it did not run the program.
CHILD_FAILED_EXIT = 70
"""The status of a child that failed before the program.

No program of the experiment returns this status, so the parent can
tell a child that failed from a program that ran and left.  A child that
could not even say WHY it failed leaves with the same status: the end of
the pipe is not a proof, and neither is the end of the pipe with a
status that says nothing.
"""


class UnsupportedHost(Exception):
    """The host cannot do what a cgroup owned workload needs."""

    def __init__(self, message: str, **detail: object) -> None:
        super().__init__(message)
        self.detail = detail
        """The facts behind the refusal - what was measured, not what is
        believed.  A caller that wants to report the refusal reports the
        evidence with it."""


class WorkloadRefused(Exception):
    """The host can do it, and this workload is not allowed to."""


class _CloneArgs(ctypes.Structure):
    _fields_ = [
        ("flags", ctypes.c_uint64),
        ("pidfd", ctypes.c_uint64),
        ("child_tid", ctypes.c_uint64),
        ("parent_tid", ctypes.c_uint64),
        ("exit_signal", ctypes.c_uint64),
        ("stack", ctypes.c_uint64),
        ("stack_size", ctypes.c_uint64),
        ("tls", ctypes.c_uint64),
        ("set_tid", ctypes.c_uint64),
        ("set_tid_size", ctypes.c_uint64),
        ("cgroup", ctypes.c_uint64),
    ]


def _libc() -> ctypes.CDLL:
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.syscall.restype = ctypes.c_long
    return libc


@dataclass(frozen=True)
class Host:
    """What the host can do about a cgroup owned workload."""

    mount: Path
    """The cgroup2 mount point."""

    root: Path
    """The cgroup of this process - the place a subtree may be created."""

    controllers: tuple[str, ...]
    """The controllers the kernel offers here.  They are NOT used by this
    experiment: ownership and resource control are separate things."""

    kill_supported: bool
    """Whether cgroup.kill exists (Linux 5.14 and later)."""

    clone3_in_kernel: bool
    """Whether the kernel VERSION knows CLONE_INTO_CGROUP (Linux 5.7 and
    later).

    This is a fact about the version and not a fact about the host: a
    host whose syscall is filtered, or whose privilege model refuses the
    call, has a kernel that knows the flag and does not have the call.
    The measurement is the spawn-race scenario, and this report does not
    claim what it has not measured."""

    delegated: bool
    """Whether this process may create a subtree of its own cgroup."""

    clone3_available: bool | None = None
    """Whether clone3(CLONE_INTO_CGROUP) was MEASURED to work here.

    None means it was not measured at all: the detection of the host does
    not start a child to find out, and the measurement is the spawn-race
    scenario."""


def _mount_points() -> list[Path]:
    points = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        head, _, tail = line.partition(" - ")
        if tail.split()[0] == "cgroup2":
            points.append(Path(head.split()[4]))
    return points


def _mount_point(root: Path | None = None) -> Path:
    points = _mount_points()
    if not points:
        raise UnsupportedHost(
            "cgroup v2 is not mounted: this host has no unified hierarchy to own "
            "a workload in.  Mount one with 'mount -t cgroup2 none /sys/fs/cgroup' "
            "or boot with systemd.unified_cgroup_hierarchy=1."
        )
    if root is not None:
        inside = [point for point in points if root == point or point in root.parents]
        if inside:
            return max(inside, key=lambda point: len(point.parts))
    return points[0]


def _self_cgroup() -> str:
    for line in Path("/proc/self/cgroup").read_text().splitlines():
        if line.startswith("0::"):
            return line[3:]
    raise UnsupportedHost(
        "this process is in no cgroup v2 group: /proc/self/cgroup names no unified hierarchy."
    )


def _kernel_version() -> tuple[int, int]:
    release = os.uname().release.split("-")[0]
    major, _, minor = release.partition(".")
    try:
        return int(major), int(minor.split(".")[0] or 0)
    except ValueError:
        return (0, 0)


def detect(root: Path | None = None) -> Host:
    """Say what this host can do, and refuse it when it cannot do enough.

    root is the cgroup a subtree may be created in.  It defaults to the
    cgroup of this process, and a caller that runs inside a cgroup namespace
    passes the mount of that namespace instead.
    """

    mount = _mount_point(root)
    if root is None:
        root = mount / _self_cgroup().lstrip("/")
    elif root != mount and mount not in root.parents:
        # The root is not inside the mount of the unified hierarchy: a
        # directory that is not a cgroup directory is not a cgroup root,
        # whatever it accepts.
        raise UnsupportedHost(f"{root} is not inside the cgroup v2 mount {mount}.")
    if not root.is_dir():
        raise UnsupportedHost(f"{root} is not a cgroup directory.")

    controllers: tuple[str, ...] = ()
    controllers_file = root / "cgroup.controllers"
    if controllers_file.exists():
        controllers = tuple(controllers_file.read_text().split())

    major, minor = _kernel_version()
    clone3_known = (major, minor) >= (5, 7)
    kill = (root / "cgroup.kill").exists()

    delegated = False
    probe = root / f".poc-probe-{os.getpid()}"
    try:
        probe.mkdir()
        delegated = True
    except OSError as exc:
        if exc.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):
            raise
    else:
        probe.rmdir()

    if not delegated:
        raise UnsupportedHost(
            f"{root} is not delegated to this process: a subtree cannot be "
            "created there.  Delegate it (systemd: Delegate=yes on the unit, "
            "or systemd-run --user --scope) or run the supervisor as root."
        )
    return Host(
        mount=mount,
        root=root,
        controllers=controllers,
        kill_supported=kill,
        clone3_in_kernel=clone3_known,
        clone3_available=None,
        delegated=delegated,
    )


def cgroup_dir(relative: str) -> Path:
    """The directory of a cgroup, given the path this process is told.

    The path in /proc/self/cgroup is the kernel's own name, and the mount
    is the one this process sees: the two together are the directory.  A
    process in a cgroup namespace sees a shorter path, and the mount of the
    namespace is the one that goes with it.
    """

    relative = relative.lstrip("/")
    for point in _mount_points():
        candidate = point / relative
        if candidate.exists():
            return candidate
    return _mount_point() / relative


def self_cgroup_path() -> str:
    """The path of the cgroup of this process, as the kernel names it."""

    return _self_cgroup()


@dataclass(frozen=True)
class Membership:
    """The answer about a workload: one of three."""

    state: str
    """POPULATED, EMPTY or UNKNOWN."""

    pids: tuple[int, ...] = ()
    reason: str = ""

    @property
    def populated(self) -> bool:
        return self.state == "POPULATED"

    @property
    def empty(self) -> bool:
        return self.state == "EMPTY"


def _validate_argv(argv: list[str]) -> list[str]:
    """The program to run, or a refusal: an argv that is not one is not a program.

    The check is made BEFORE anything is done: a descriptor that was made
    for a program that cannot be run is a descriptor that has to be closed
    again, and a fork that was made for it is a child of nobody.  An empty
    argv is refused here and not by the child that would look at argv[0]
    and fail in the middle of its own bootstrap - the caller hears about
    it while it can still do something about it.
    """

    if not argv:
        raise ValueError("the program to run is empty: a workload needs a program")
    for number, argument in enumerate(argv):
        if not isinstance(argument, str):
            raise ValueError(f"the argument {number} is not a string: {argument!r}")
        if not argument:
            raise ValueError(
                f"the argument {number} is empty: a program and its arguments are not empty"
            )
    return list(argv)


@dataclass(frozen=True)
class Placement:
    """Where a child is: PLACED, EXITED or MISPLACED.

    The three answers are apart on purpose.  A child that is IN the
    subtree is placed, a child that has LEFT before the check is exited,
    and a child that is alive somewhere else is misplaced.  The second one
    is not a failure of the kernel: the kernel does not list a task that
    is dying in `cgroup.procs`, so a child that left cannot be looked for
    there.  The third one IS a failure of the kernel, and it is refused
    with the evidence.
    """

    state: str
    """PLACED, EXITED or MISPLACED."""

    pid: int
    """The child the answer is about."""

    reason: str = ""
    """Why it is that - the evidence, and not the story."""

    @property
    def placed(self) -> bool:
        return self.state == "PLACED"

    @property
    def exited(self) -> bool:
        return self.state == "EXITED"

    @property
    def misplaced(self) -> bool:
        return self.state == "MISPLACED"


class Spawned(int):
    """The pid of a child that was started, and where it is.

    It IS the pid: everything that takes a pid takes this one, and the
    answer about the placement travels with it.  A spawn whose
    placement is EXITED is a spawn whose workload had already left when
    the placement was checked - the spawn happened, and there is no
    running workload to own.
    """

    placement: Placement
    """Where the child is, as the kernel has it."""

    def __new__(cls, pid: int, placement: Placement) -> Spawned:
        started = super().__new__(cls, pid)
        started.placement = placement
        return started

    @property
    def running(self) -> bool:
        """Whether the workload is still there to be owned."""

        return self.placement.placed

    __format__ = int.__format__
    """The pid is the pid, in every way it is written down.

    A pid is written into the listing of a cgroup and into the path of
    /proc, and a repr of this class must not get in the way of that:
    the str() and the format() of a spawn are the number, and only the
    repr says what the spawn found.
    """

    def __str__(self) -> str:
        return str(int(self))

    def __repr__(self) -> str:
        return f"Spawned({int(self)}, {self.placement.state})"


def _write_the_token(fd: int) -> None:
    """Write the whole token of the gate, and say if it could not be written.

    The token is read WHOLE, so half of it is a gate that stays shut: a
    write that was interrupted is written again, and a write that wrote
    less than it was given is written again with the rest.  A write that
    fails for any other reason is not a gate that opened, and the caller
    has to hear about it.
    """

    token = GATE_TOKEN * 2
    while token:
        try:
            written = os.write(fd, token)
        except InterruptedError:
            continue
        if written <= 0:
            raise OSError(errno.EIO, "the gate wrote nothing at all")
        token = token[written:]


def _tell_the_parent(fd: int, exc: BaseException, what: str = "") -> None:
    """Say to the parent why the child did not run.

    The descriptor is closed by the exec, so a message that arrives is a
    failure of the child.  The message is written WHOLE: a reason that is
    cut in half is a reason the parent cannot read.
    """

    text = f"{exc.__class__.__name__}: {exc}"
    if what:
        text = f"{what}: {text}"
    message = text.encode()[:512]
    with contextlib.suppress(OSError):
        _write_all(fd, message)


def _write_all(fd: int, data: bytes) -> None:
    """Write all of the data, or say that it could not be written.

    A write that is interrupted is written again, and a write that took
    only a part of the data is continued: a short write is not a whole
    message.
    """

    while data:
        try:
            written = os.write(fd, data)
        except InterruptedError:
            continue
        if written <= 0:
            raise OSError(errno.EIO, "the write wrote nothing at all")
        data = data[written:]


def _the_report_of_the_child(fd: int, timeout: float = EXEC_REPORT_TIMEOUT) -> str:
    """What the child said before it ran.  An empty answer means it ran.

    The wait is bounded: a child that does not answer is not a child that
    ran, and the answer of the parent is the refusal, not a hang.
    """

    if fd < 0:
        return ""
    deadline = time.monotonic() + timeout
    data = b""
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise OSError(
                    errno.ETIMEDOUT,
                    "the child did not say whether it ran: the wait is over",
                )
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                continue
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            data += chunk
    finally:
        os.close(fd)
    return data.decode("utf-8", "replace")


def _the_state_of_the_process(pid: int) -> str:
    """The state of a process: R, S, Z, or nothing at all.

    A zombie is a process that is not running any more: its entry in
    /proc is still there, and it is not a live member of the cgroup -
    it stays associated with the cgroup it died in until it is reaped,
    but the kernel does not list it in `cgroup.procs` and does not count
    it as live.
    """

    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return ""
    try:
        return raw[raw.rindex(")") + 2 :].split()[0]
    except (ValueError, IndexError):
        return ""


def _the_program_of_the_process(pid: int) -> list[str]:
    """The command line the kernel has for a process.

    It is empty for a process that is not running any more, and a
    process that exec'd has the command line of the program it exec'd.
    """

    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return []
    return [part.decode("utf-8", "replace") for part in raw.split(b"\0") if part]


def _the_fate_of_the_child(pid: int) -> tuple[bool, int] | None:
    """What the kernel says about a child that is not running any more.

    The answer is (it left, the status) or (it was killed, the signal),
    and None when nobody can tell.  The child is NOT taken: it stays a
    corpse that the caller may still reap.
    """

    try:
        info = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
    except (ChildProcessError, OSError):
        return None
    if info is None or not info.si_pid:
        # Nothing has changed yet: the child is not a corpse yet.
        return None
    if info.si_code == os.CLD_EXITED:
        return True, info.si_status
    if info.si_code == os.CLD_KILLED:
        return False, info.si_status
    return None


def _the_fate_of_the_child_within(pid: int, seconds: float = 5.0) -> tuple[bool, int] | None:
    """What the kernel says about a child that is not running any more.

    A child that was killed a moment ago may still be dying when the
    question is asked, and nobody can tell then.  The answer is None
    while nobody can tell, and the wait for the answer has a deadline
    of its own: a child that never becomes a corpse must not turn the
    refusal into a hang.
    """

    deadline = time.monotonic() + seconds
    while True:
        fate = _the_fate_of_the_child(pid)
        if fate is not None:
            return fate
        if not _the_state_of_the_process(pid):
            # The child is gone and nobody waits for it: there is no
            # status left to be had.
            return None
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.02)


def _the_child_must_have_reached_the_program(pid: int, argv: list[str]) -> None:
    """Say whether the program is really running, and refuse if it is not.

    The end of the pipe of the child says that the child said nothing: it
    is not a proof, because a child that dies says nothing too.  The
    kernel is asked instead:

    - a child that is still running has a command line, and the command
      line of a child that exec'd is the one the parent asked for;
    - a child that is a corpse has a status: a child that was killed
      before the program is not a program at all, and a child that left
      with a status of its own is a program that ran and finished.
    """

    state = _the_state_of_the_process(pid)
    if state and state != "Z":
        program = _the_program_of_the_process(pid)
        if program:
            if program[-len(argv) :] == argv:
                return
            raise WorkloadRefused(
                f"the child {pid} is not running the program it was asked for: {program}"
            )
        # The program left between the two reads: it is a corpse now.
    fate = _the_fate_of_the_child_within(pid)
    if fate is None:
        raise WorkloadRefused(
            f"the child {pid} is gone, and nobody could tell whether it reached the program"
        )
    left, code = fate
    if not left:
        raise WorkloadRefused(
            f"the child {pid} was killed before it reached the program: signal {code}"
        )
    if code == CHILD_FAILED_EXIT:
        # The child failed before the program and could not even say why:
        # the reason was lost, but the failure is not.
        raise WorkloadRefused(
            f"the child {pid} failed before it reached the program, and it could not say why"
        )
    # The program ran and left.  The workload is gone, but the spawn
    # happened, and the status is left for the caller that reaps it.
    return


def _the_child_must_have_run(fd: int, pid: int, argv: list[str]) -> None:
    """Refuse a spawn whose child did not run.

    A child that could not be set up and a child whose program does not
    exist are NOT a workload: the parent hears about it instead of
    reporting a spawn that did not happen.
    """

    report = _the_report_of_the_child(fd)
    if report:
        raise WorkloadRefused(f"the child {pid} did not run: {report}")
    _the_child_must_have_reached_the_program(pid, argv)


@dataclass
class Gate:
    """A child that waits for the gate, and the gate itself."""

    pid: int
    _write_fd: int
    _exec_fd: int = -1
    """The descriptor the child closes when it runs.

    It is -1 when there is no child to wait for, and the gate then says
    nothing about a run that was not measured.
    """

    _argv: tuple[str, ...] = ()
    """The program the child was asked to run.

    The parent proves that the program is running by asking the kernel
    for the command line of the child, and the command line it expects is
    the one the child was given.
    """

    def open(self) -> None:
        """Let the child run.

        The token is written TWICE: the forked process reads the first
        copy before it runs anything at all, and the program itself reads
        the second one before it dispatches a workload.  A child that is
        gone reads nothing and does not run.

        The gate is not opened until the child says that it ran: a child
        that could not be set up is a refusal, and not a gate that opened
        into nothing.
        """

        exec_fd, self._exec_fd = self._exec_fd, -1
        if self._write_fd < 0:
            # The gate was given up already: there is nothing to open and
            # nobody to wait for.
            if exec_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(exec_fd)
            return
        fd, self._write_fd = self._write_fd, -1
        try:
            try:
                _write_the_token(fd)
            except BrokenPipeError:
                # The child is gone and nobody reads the pipe any more:
                # the gate has nothing left to open.
                pass
            finally:
                os.close(fd)
        except BaseException:
            # The gate was NOT opened: the child is not going to run, and
            # the descriptor of its answer is closed here.
            if exec_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(exec_fd)
            raise
        _the_child_must_have_run(exec_fd, self.pid, list(self._argv))

    def close(self) -> None:
        """Give the gate up without opening it.

        The child then sees the end of the pipe instead of the token, and
        it does not run: a gate that nobody opens is not a door.
        """

        if self._write_fd >= 0:
            os.close(self._write_fd)
            self._write_fd = -1
        exec_fd, self._exec_fd = self._exec_fd, -1
        if exec_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(exec_fd)


def _workload_class():
    """The class of a handle, and the token that only create() hands out.

    The token lives in the CLOSURE of this factory and not in the module
    namespace: a caller that reads the module cannot get it, so a handle
    that is made by hand is refused.  The class is built here for that
    reason alone.
    """

    _TOKEN = object()

    @dataclass(frozen=True)
    class Workload:
        """A subtree this process created, and the handle to it."""

        path: Path
        _ownership: object | None = field(default=None, repr=False)
        """The proof that THIS process created the subtree.

        It is the token of the factory, and only create() hands it out: a
        handle that is made by hand has no token, and a handle for somebody
        else's subtree is refused.  The token is NOT in the namespace of
        the module - a caller that reads the module cannot forge one.  The
        handle is frozen as well: a subtree that was created may not be
        pointed at another one afterwards.
        """

        @classmethod
        def create(cls, parent: Path, name: str) -> Workload:
            """Create a subtree of parent.  A subtree has ONE manager."""

            if not name or Path(name).name != name or name in (".", ".."):
                raise WorkloadRefused(
                    f"{name!r} is not the name of a subtree: a subtree is a "
                    "directory of its parent, and the name may not name a "
                    "directory anywhere else."
                )
            path = parent / name
            try:
                path.mkdir()
            except FileExistsError as exc:
                raise WorkloadRefused(
                    f"{path} already exists: a subtree has exactly one manager, and "
                    "this process did not create that one."
                ) from exc
            except PermissionError as exc:
                raise UnsupportedHost(f"{parent} is not delegated to this process: {exc}") from exc
            return cls(path=path, _ownership=_TOKEN)

        def __init_subclass__(cls, **kwargs: object) -> None:
            raise TypeError(
                "the class of a handle may not be subclassed: a subclass "
                "could refuse the check that says who owns the subtree"
            )

        def __post_init__(self) -> None:
            if self._ownership is not _TOKEN:
                raise WorkloadRefused(
                    f"{self.path} was not created by this process: it belongs to "
                    "another manager, and this handle may not touch it."
                )

        def spawn_clone3(self, argv: list[str]) -> Spawned:
            """Start a child INSIDE the subtree, with no window at all.

            The kernel places the child in the cgroup before the child runs, so
            the child cannot execute, fork or escape before the attachment: the
            race the attach path has does not exist here.  A kernel or a
            privilege model that refuses it is refused - never silently replaced
            by the attach path.

            The placement is VERIFIED and not believed: a kernel that accepts the
            call and does not do it is refused, because a workload that is not
            owned is not a workload.

            The answer about the placement travels with the pid: a spawn
            whose placement is EXITED is a spawn whose workload had already
            left when the placement was checked, and a caller that needs a
            workload that is still there asks the returned Spawned for it.
            """

            argv = _validate_argv(argv)
            fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                pid, exec_fd = _clone3_into_cgroup(fd, argv)
            finally:
                os.close(fd)
            try:
                # The child says whether it ran: a child whose program does
                # not exist is not a placement that failed, and the parent
                # must not say that the kernel did not do the call.
                _the_child_must_have_run(exec_fd, pid, argv)
                placement = self._require_placed(pid, "clone3(CLONE_INTO_CGROUP)")
            except BaseException as exc:
                # The child exists and is NOT ours: take it down before the
                # refusal leaves a stray process behind.
                if take_down(pid) != "GONE":
                    exc.add_note(f"the child {pid} could not be stopped: it is still running")
                raise
            return Spawned(pid, placement)

        def clone3_into(self, argv: list[str]) -> Spawned:
            """Start a child in the subtree, and do NOT check that it is there.

            This is the MEASUREMENT path: the caller wants to see what the
            kernel does, and the answer may be "nothing at all".  A caller
            that wants a workload uses spawn_clone3(), which refuses what it
            cannot verify.  The placement is told apart here as well - it is
            measured and not refused: a child that is alive somewhere else
            is MISPLACED, and a child that has left is EXITED.
            """

            argv = _validate_argv(argv)
            fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                pid, exec_fd = _clone3_into_cgroup(fd, argv)
            finally:
                os.close(fd)
            try:
                # The measurement is about the placement of the child, and
                # a child that never ran measures nothing.
                _the_child_must_have_run(exec_fd, pid, argv)
            except BaseException as exc:
                # The child exists and is NOT ours: it must not go on
                # running as the child of nobody, and the refusal says
                # so if it could not be stopped.
                if take_down(pid) != "GONE":
                    exc.add_note(f"the child {pid} could not be stopped: it is still running")
                raise
            return Spawned(pid, self.placement(pid))

        def spawn_attached(
            self,
            argv: list[str],
            *,
            barrier: bool = True,
            attach_delay: float = 0.0,
            uid: int = 0,
        ) -> Spawned:
            """Start a child and attach it afterwards.

            With barrier the child waits for the attachment before it runs any
            code of its own: the window is closed for the USER's code, and the
            child process itself is outside the subtree until the attachment.
            Without it the child runs as soon as it is forked: the window is
            open, and this is the path the experiment measures.

            attach_delay is the MEASUREMENT knob: it holds the attachment back
            for a while, so that the experiment can look at what the child did in
            the window.

            uid is the uid the child runs under.  It is set BEFORE the exec,
            because a process that execs a plain program keeps no capability,
            and the capability to change the uid is what a child of the
            supervisor has and a grandchild does not.
            """

            argv = _validate_argv(argv)
            if not barrier:
                pid, _write_fd, exec_fd = self._fork(argv, gated=False, uid=uid)
                try:
                    # The child says whether it ran before anything else is
                    # done: a spawn that failed in the setup or in the exec
                    # is not a spawn, and the attachment of a child that
                    # never ran would say nothing about the kernel.
                    _the_child_must_have_run(exec_fd, pid, argv)
                    if attach_delay:
                        time.sleep(attach_delay)
                    self.attach(pid)
                    placement = self._require_placed(pid, "the attachment")
                except BaseException as exc:
                    # The child is NOT ours: it must not go on running as a
                    # workload of nobody.  It is killed and reaped, and the
                    # refusal is what the caller gets.
                    if take_down(pid) != "GONE":
                        exc.add_note(f"the child {pid} could not be stopped: it is still running")
                    raise
                return Spawned(pid, placement)

            gate = self.spawn_gated(argv, uid=uid)
            try:
                if attach_delay:
                    time.sleep(attach_delay)
                self.attach(gate.pid)
                placement = self._require_placed(gate.pid, "the attachment")
            except BaseException as exc:
                # The gate stays shut: a child that is not in the subtree must
                # not run at all.  It is killed and reaped instead.
                if take_down(gate.pid) != "GONE":
                    exc.add_note(f"the child {gate.pid} could not be stopped: it is still running")
                gate.close()
                raise
            try:
                gate.open()
            except BaseException as exc:
                # The gate was NOT opened: the child must not go on
                # waiting for a token that will never come, and it must
                # not be reported as a workload that was started.
                if take_down(gate.pid) != "GONE":
                    exc.add_note(f"the child {gate.pid} could not be stopped: it is still running")
                raise
            return Spawned(gate.pid, placement)

        def spawn_gated(self, argv: list[str], uid: int = 0) -> Gate:
            """Start a child that waits for the gate before it runs any code.

            This is the barrier of the attach path, on its own: the child exists
            and the child's code does not run until the gate is opened.  The
            experiment needs it apart, because the window has to be looked at
            while it is open.
            """

            argv = _validate_argv(argv)
            pid, write_fd, exec_fd = self._fork(argv, gated=True, uid=uid)
            return Gate(
                pid=pid,
                _write_fd=write_fd,
                _exec_fd=exec_fd,
                _argv=tuple(argv),
            )

        def _fork(self, argv: list[str], *, gated: bool, uid: int = 0) -> tuple[int, int, int]:
            """Start a child, and say whether it waits for a gate.

            The gate is a pipe the child blocks on before it runs a single
            instruction of its own.  A child that does not wait has no gate,
            and the write end of the pipe is closed right away - a gate nobody
            opens is a gate that leaks a file descriptor into the supervisor.

            The token of the gate is read WHOLE: a byte of it, a wrong one and
            the end of the pipe all mean that the gate was never opened, and a
            child whose gate was never opened does not run.  The gate is handed
            on to the program as well: the program reads the second copy of the
            token before it dispatches a workload.

            The child says whether it ran: a child that could not be set up,
            or whose program does not exist, tells the parent before it
            dies, and the parent does not report a spawn that did not
            happen.  The end of the pipe says that the child said nothing,
            and the kernel is asked whether the program is really there.
            """

            read_fd, write_fd = os.pipe()
            exec_read, exec_write = os.pipe2(os.O_CLOEXEC)
            try:
                pid = os.fork()
            except OSError:
                # A fork that failed leaves nothing behind: the pipe of the
                # child that was never born is closed here, or the supervisor
                # runs out of descriptors after a few failures.
                os.close(read_fd)
                os.close(write_fd)
                os.close(exec_read)
                os.close(exec_write)
                raise
            if pid == 0:  # pragma: no cover - the child never returns
                try:
                    os.close(write_fd)
                    os.close(exec_read)
                    if gated:
                        if not _read_the_token(read_fd, GATE_TOKEN):
                            # The gate was never opened - the supervisor is
                            # gone, or it gave the gate up on purpose.  The
                            # child does not run as a workload of nobody.
                            raise WorkloadRefused("the gate was never opened")
                        # The pipe is handed to the program: the second copy
                        # of the token is still in it, and the program reads
                        # it before it dispatches a workload.
                        os.dup2(read_fd, GATE_FD)
                        # The descriptor of the gate has to survive the
                        # exec: a descriptor that is closed on exec is not
                        # a gate.
                        os.set_inheritable(GATE_FD, True)
                        os.environ["POC_GATE_FD"] = str(GATE_FD)
                        os.environ["POC_GATE_TOKEN"] = GATE_TOKEN.decode()
                        if read_fd != GATE_FD:
                            os.close(read_fd)
                    else:
                        os.close(read_fd)
                    if uid:
                        os.setuid(uid)
                    _close_inherited_descriptors(
                        keep=GATE_FD if gated else None, also_keep=exec_write
                    )
                    os.execvp(argv[0], argv)
                except BaseException as exc:
                    # The parent is told why the child did not run: a child
                    # that dies quietly is a spawn that was never made.
                    _tell_the_parent(exec_write, exc, f"the program {argv[0]!r} did not run")
                    # The status says that the child failed: a child that
                    # ran a program and left has the status of that
                    # program, and never this one.
                    os._exit(CHILD_FAILED_EXIT)
            os.close(read_fd)
            os.close(exec_write)
            if not gated:
                os.close(write_fd)
                write_fd = -1
            return pid, write_fd, exec_read

        def placement(self, pid: int) -> Placement:
            """Where the child is: PLACED, EXITED or MISPLACED.

            The answer never refuses: it is the MEASUREMENT of the
            placement, and a measurement that refuses is a measurement that
            says nothing.  A child that is alive outside the subtree is
            MISPLACED, and a child that has left is EXITED - the kernel
            does not list a dying task in `cgroup.procs`, so a child that
            left cannot be looked for there, and its absence is not a proof
            that the kernel did not place it.
            """

            try:
                inside = self.contains(pid)
            except UnsupportedHost as exc:
                # The listing of the subtree cannot be read: the placement
                # is not proved, and an unproved placement is not a
                # placement.
                inside = False
                unreadable = str(exc)
            else:
                unreadable = ""
            if inside:
                return Placement("PLACED", pid)
            state = _the_state_of_the_process(pid)
            if not state or state == "Z":
                return Placement(
                    "EXITED",
                    pid,
                    f"the child {pid} left before the placement could be checked",
                )
            reason = f"{pid} is in {cgroup_of(pid) or 'no cgroup at all'} and not in {self.path}"
            if unreadable:
                reason = f"{reason}; the listing of the subtree cannot be read: {unreadable}"
            return Placement("MISPLACED", pid, reason)

        def _require_placed(self, pid: int, how: str) -> Placement:
            """The child must be in the subtree, or the workload is refused.

            A child that is not running any more is not a member of the
            subtree any more: the kernel does not list a dying task in
            `cgroup.procs` and does not count it as live, even though
            the task stays associated with the cgroup until it is reaped.
            There is no workload to own then, and the placement of a
            child that has left cannot be said to have failed.  The answer
            says so: PLACED or EXITED, and never a guess.
            """

            answer = self.placement(pid)
            if answer.misplaced:
                raise UnsupportedHost(
                    f"{pid} is in {cgroup_of(pid) or 'no cgroup at all'} and not in "
                    f"{self.path} after {how}: the kernel did not "
                    "do what the call promised.  A workload that is not owned is "
                    "refused, and never reported as a workload.",
                    pid=pid,
                    cgroup_of_the_child=cgroup_of(pid),
                    cgroup_of_the_workload=str(self.path),
                    how=how,
                )
            return answer

        def attach(self, pid: int) -> None:
            """Move a running process into the subtree."""

            try:
                with open(self.path / "cgroup.procs", "w") as handle:
                    handle.write(str(pid))
            except OSError as exc:
                raise WorkloadRefused(
                    f"{pid} could not be attached to {self.path}: {exc}.  The "
                    "process may be gone, or the subtree may not be ours."
                ) from exc

        def members(self) -> tuple[int, ...]:
            """The processes in this cgroup - not in the cgroups below it."""

            try:
                text = (self.path / "cgroup.procs").read_text()
            except OSError as exc:
                raise UnsupportedHost(f"{self.path}/cgroup.procs cannot be read: {exc}") from exc
            return tuple(int(part) for part in text.split())

        def membership(self) -> Membership:
            """The answer about the workload: POPULATED, EMPTY or UNKNOWN."""

            events = self.path / "cgroup.events"
            if not events.exists():
                return Membership("UNKNOWN", reason=f"{events} does not exist")
            try:
                fields = dict(
                    line.split() for line in events.read_text().splitlines() if line.split()
                )
            except OSError as exc:
                return Membership("UNKNOWN", reason=f"{events} cannot be read: {exc}")
            if "populated" not in fields:
                return Membership("UNKNOWN", reason=f"{events} says nothing about the members")
            try:
                pids = self.members()
            except UnsupportedHost as exc:
                return Membership("UNKNOWN", reason=str(exc))
            if fields["populated"] == "1":
                return Membership("POPULATED", pids=pids)
            if fields["populated"] == "0" and not pids:
                return Membership("EMPTY", pids=())
            return Membership(
                "UNKNOWN",
                pids=pids,
                reason="the events say the cgroup is empty and the listing says otherwise",
            )

        def wait_empty(self, timeout: float = 5.0) -> Membership:
            """Wait for the subtree to be empty, and say what it is when it is not."""

            if not math.isfinite(timeout) or timeout < 0:
                # A timeout that is not a timeout is not a wait: the wait
                # would never end.
                raise ValueError(f"the timeout of the wait is not a wait: {timeout}")
            deadline = time.monotonic() + timeout
            answer = self.membership()
            while answer.populated and time.monotonic() < deadline:
                time.sleep(0.02)
                answer = self.membership()
            return answer

        def kill(self) -> None:
            """Stop every process of the subtree, with one write.

            cgroup.kill is the whole-workload stop: it reaches the members in
            the cgroups below it too.  It is idempotent: a subtree that is
            already empty is stopped again, and nothing happens.
            """

            kill_file = self.path / "cgroup.kill"
            if not kill_file.exists():
                raise UnsupportedHost(
                    f"{kill_file} does not exist: this kernel cannot stop a whole "
                    "workload with one write (Linux 5.14 and later).  Stop the "
                    "members one by one instead, and say that the stop was partial."
                )
            try:
                with open(kill_file, "w") as handle:
                    handle.write("1")
            except OSError as exc:
                raise WorkloadRefused(f"{kill_file} refused the stop: {exc}") from exc

        def destroy(self) -> None:
            """Remove the subtree.  A populated subtree is not removed."""

            try:
                self.path.rmdir()
            except OSError as exc:
                raise WorkloadRefused(f"{self.path} was not removed: {exc}") from exc

        def contains(self, pid: int) -> bool:
            """Whether the process is in this subtree right now."""

            return pid in self.members()

        def migration_attempt(self, pid: int, destination: Path) -> tuple[bool, str]:
            """Try to move a process OUT of the subtree, and say what happened.

            The kernel lets a process be moved out of a cgroup by anybody who may
            write the destination's cgroup.procs and read the source's: the
            boundary is a PERMISSION boundary and not a kinship one.  So the
            answer here is the answer about the privilege model, and the
            experiment measures it instead of assuming it.
            """

            try:
                with open(destination / "cgroup.procs", "w") as handle:
                    handle.write(str(pid))
            except OSError as exc:
                return False, f"{exc.__class__.__name__}: {exc}"
            return True, "the process was moved out"

    return Workload


Workload = _workload_class()


def _clone3_into_cgroup(cgroup_fd: int, argv: list[str]) -> tuple[int, int]:
    """Start a child in a cgroup, and give back the way to ask whether it ran.

    The second number is the descriptor the child closes when it execs:
    the end of that pipe is the proof that the child ran, and a message in
    it is the reason the child did not.
    """

    libc = _libc()
    args = _CloneArgs(
        flags=CLONE_INTO_CGROUP,
        exit_signal=SIGCHLD,
        cgroup=cgroup_fd,
    )
    exec_read, exec_write = os.pipe2(os.O_CLOEXEC)
    pid = libc.syscall(SYS_CLONE3, ctypes.byref(args), ctypes.sizeof(args))
    if pid == 0:  # pragma: no cover - the child execs or is gone
        try:
            os.close(exec_read)
            _close_inherited_descriptors(also_keep=exec_write)
            os.execvp(argv[0], argv)
        except BaseException as exc:
            _tell_the_parent(exec_write, exc, f"the program {argv[0]!r} did not run")
            os._exit(CHILD_FAILED_EXIT)
    os.close(exec_write)
    if pid < 0:
        os.close(exec_read)
        err = ctypes.get_errno()
        if err == errno.EPERM:
            raise UnsupportedHost(
                "clone3(CLONE_INTO_CGROUP) was refused: this process needs "
                "CAP_SYS_ADMIN in the user namespace that owns the cgroup "
                "namespace.  Run the supervisor in a user namespace and a "
                "cgroup namespace, or as root."
            )
        if err == errno.EINVAL:
            raise UnsupportedHost(
                "clone3(CLONE_INTO_CGROUP) was refused: this kernel does not "
                "know the flag (Linux 5.7 and later).  There is no race free "
                "way in on this host - say so, and do not fall back silently."
            )
        if err == errno.ENOSYS:
            raise UnsupportedHost(
                "clone3(CLONE_INTO_CGROUP) was refused with ENOSYS: this host "
                "does not have the clone3 syscall.  The kernel is too old for "
                "it, or the call is filtered - the experiment cannot tell "
                "which, and says so.  There is no race free way in on this "
                "host - say so, and do not fall back silently."
            )
        raise OSError(err, os.strerror(err), argv[0])
    return pid, exec_read


def _read_the_token(fd: int, token: bytes) -> bool:
    """Read the token of the gate, and say whether it is the right one.

    The token is read WHOLE: a pipe hands out what it has, and a token
    that arrives in pieces is not a token yet.  The end of the pipe is not
    a token either - a gate that nobody opened is not a door.
    """

    data = b""
    while len(data) < len(token):
        try:
            chunk = os.read(fd, len(token) - len(data))
        except OSError:
            return False
        if not chunk:
            return False
        data += chunk
    return data == token


def _close_the_range(first: int, last: int = 0xFFFFFFFF) -> bool:
    """Close the descriptors from first to last, and say whether it worked.

    close_range(3) is the whole range and not a guess: a descriptor above
    any bound a library would pick is closed as well.  The bound of the
    old fallback was a bound and nothing else.
    """

    libc = _libc()
    try:
        close_range = libc.close_range
    except AttributeError:
        return False
    close_range.restype = ctypes.c_int
    close_range.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_int]
    # The last descriptor is UINT_MAX: there is no descriptor above it.
    return close_range(first, last, 0) == 0


def _close_inherited_descriptors(keep: int | None = None, also_keep: int | None = None) -> None:
    """Close everything above stderr, so the workload inherits nothing.

    The workload is not the supervisor: a descriptor of the supervisor is
    a capability the workload must not get.  Python makes the descriptors
    it creates non-inheritable, but a descriptor somebody marked
    inheritable on purpose would otherwise cross into the workload.

    keep is the ONE descriptor the workload is given on purpose: the gate
    the program waits for.  also_keep is the descriptor the child closes
    when it runs: it is closed by the exec and not by the child, and the
    parent is waiting for the end of it.  A host that cannot be asked
    about its own descriptors is asked to close the whole range instead,
    and a host that cannot do that either gets NO workload: the caller
    refuses to exec.
    """

    kept = {fd for fd in (keep, also_keep) if fd is not None}
    try:
        names = os.listdir("/proc/self/fd")
    except OSError:
        # /proc is not readable here, so the descriptors are closed by
        # range instead - the whole range, and not a bound somebody
        # picked.  If that is not possible either, the caller refuses to
        # exec: a workload must not run with the descriptors of the
        # supervisor.
        first = 3
        for fd in sorted(kept):
            if fd > first and not _close_the_range(first, fd - 1):
                raise OSError(
                    errno.EPERM,
                    "the descriptors of the supervisor could not be closed: "
                    "neither /proc nor close_range is available here",
                ) from None
            first = max(first, fd + 1)
        if not _close_the_range(first):
            raise OSError(
                errno.EPERM,
                "the descriptors of the supervisor could not be closed: neither "
                "/proc nor close_range is available here",
            ) from None
        return
    for name in names:
        try:
            fd = int(name)
        except ValueError:
            continue
        if fd > 2 and fd not in kept:
            try:
                os.close(fd)
            except OSError as exc:
                if exc.errno != errno.EBADF:
                    # A descriptor that could not be closed for a reason
                    # nobody knows is a descriptor the workload may
                    # inherit: the caller refuses to exec.
                    raise
                # The descriptor was already closed: there is nothing
                # left to close.


def take_down(pid: int, timeout: float = 2.0) -> str:
    """Stop a process that must not be left behind, and reap it.

    The answer is what happened: GONE means the process is stopped - it was
    reaped here, or the kernel says there is no such process at all.
    ALIVE means it is still running and UNKNOWN means that the state of the
    process could not be established.  The caller has to say so in the last
    two cases.  The wait is bounded: a child that cannot be killed must
    not turn the cleanup into a hang.

    The wait comes FIRST: a process that is not a child of this one is not
    ours to kill - the pid may belong to somebody else entirely - and the
    answer about it is the answer of the kernel: there is such a process,
    or there is not.
    """

    if pid <= 0:
        # A pid of zero or less is not a process: it is a GROUP of
        # processes, and waitpid and kill would take the whole group.
        raise ValueError(f"a pid is not a group of processes: {pid}")
    if not math.isfinite(timeout) or timeout < 0:
        raise ValueError(f"the timeout of the cleanup is not a wait: {timeout}")

    try:
        waited, _status = os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        # Not a child of this process: it cannot be reaped here and it is
        # not ours to kill.  Whether it runs is a question of the kernel.
        answer = _the_kernel_knows(pid)
        return "GONE" if answer is False else "UNKNOWN"
    except OSError:
        # The state of the process could not be established, and a state
        # that is not established is not a state that is good.
        return "UNKNOWN"
    if waited == pid:
        return "GONE"
    # It is a child of this process and it is still running: it is stopped
    # the hard way, and then it is waited for.
    with contextlib.suppress(OSError):
        os.kill(pid, signal.SIGKILL)
    deadline = time.monotonic() + timeout
    while True:
        try:
            waited, _status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            # Nobody waits for the child any more.  That alone does not say
            # that the process is gone: the kernel is asked.
            answer = _the_kernel_knows(pid)
            return "GONE" if answer is False else "UNKNOWN"
        except OSError:
            # The state of the child could not be established, and a
            # state that is not established is not a state that is good.
            return "UNKNOWN"
        if waited == pid:
            return "GONE"
        if time.monotonic() >= deadline:
            return "ALIVE"
        time.sleep(0.01)


def _the_kernel_knows(pid: int) -> bool | None:
    """Whether the kernel knows such a process: True, False, or None.

    The signal 0 asks the kernel and signals nothing: ESRCH says there is
    no such process, EPERM says there is one that this process may not
    signal, and any other error says nothing at all.
    """

    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return None
    return True


def cgroup_of(pid: int) -> str:
    """The cgroup of a process, as the kernel names it."""

    try:
        for line in Path(f"/proc/{pid}/cgroup").read_text().splitlines():
            if line.startswith("0::"):
                return line[3:]
    except OSError:
        return ""
    return ""
