"""The syscall surface of a real workflow, measured with ptrace.

The question this module answers is narrow: WHICH SYSCALLS does a workload
really make?  A policy that is written from an argument is not measured, and
an allow list that was never observed is a guess - so the surface is taken
from the kernel: the tracer follows every process of the tree and asks the
kernel which syscall the stopped task is in.

The names come from the HOST's own syscall table (asm/unistd_64.h), not
from a table kept here: a hand-kept table is a second source of truth that
drifts.  A number the host does not name is reported as the number.

THE MEASUREMENT IS COMPLETE OR IT IS NOT.  A trace that timed out, a tracer
that failed, a tracee that could not be reaped - none of them is a surface:
they are a measurement that did not happen, and the record says so instead
of reporting the syscalls that were seen before the failure.  A partial
surface is the most dangerous answer there is: an allow list built from it
would name the syscalls the workload happened to make before it stopped.

THE WAIT IS BOUNDED.  Every wait for a tracee is bounded by ONE monotonic
deadline, an interrupted wait is retried, and a timeout ends the walk with
an explicit cleanup that kills and reaps every tracee the tracer owns.
"""

from __future__ import annotations

import ctypes
import errno
import os
import re
import signal
import time
from pathlib import Path
from typing import Any

PTRACE_TRACEME = 0
PTRACE_SETOPTIONS = 0x4200
PTRACE_SYSCALL = 24
PTRACE_GETEVENTMSG = 0x4201
PTRACE_GET_SYSCALL_INFO = 0x420E

TRACESYSGOOD = 0x00000001
TRACEFORK = 0x00000002
TRACEVFORK = 0x00000004
TRACECLONE = 0x00000008
TRACEEXEC = 0x00000010
EXITKILL = 0x00100000

EVENT_FORK = 1
EVENT_VFORK = 2
EVENT_CLONE = 3
EVENT_EXEC = 4

#: The op of PTRACE_GET_SYSCALL_INFO that reports the ENTRY of a syscall.
#: The exit of the same syscall is a different op, so a syscall is counted
#: exactly once - at its entry, and never again.
OP_ENTRY = 1

#: The poll interval of the wait.  It is NOT a synchronisation: nothing in
#: the measurement waits for a moment, and the interval only decides how
#: often the tracer looks at the kernel.
POLL_INTERVAL = 0.002

#: The headers the host keeps its syscall numbers in.  The first one that is
#: there is the one that is used; a host with none of them is measured by
#: number.
HEADER_PATHS = (
    "/usr/include/asm/unistd_64.h",
    "/usr/include/x86_64-linux-gnu/asm/unistd_64.h",
    "/usr/include/asm-generic/unistd.h",
)

_NUMBER = re.compile(r"#define __NR_(\w+)\s+(\d+)")


class TraceUnavailable(Exception):
    """The host does not let this process trace its own child."""


class TraceFailed(Exception):
    """The tracer itself failed: the measurement did not happen."""


class _Timeout(Exception):
    """The deadline of the walk passed."""


class _SyscallInfo(ctypes.Structure):
    """The kernel struct ptrace_syscall_info."""

    _fields_ = [
        ("op", ctypes.c_uint8),
        ("pad", ctypes.c_uint8 * 3),
        ("arch", ctypes.c_uint32),
        ("instruction_pointer", ctypes.c_uint64),
        ("stack_pointer", ctypes.c_uint64),
        ("nr", ctypes.c_uint64),
        ("args", ctypes.c_uint64 * 6),
    ]


class _Libc:
    def __init__(self) -> None:
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.ptrace.argtypes = [
            ctypes.c_long,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        self.libc.ptrace.restype = ctypes.c_long
        self.libc.waitpid.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
        self.libc.waitpid.restype = ctypes.c_int
        self.status = ctypes.c_int()

    def ptrace(self, request: int, pid: int, data: int = 0) -> int:
        ctypes.set_errno(0)
        return self.libc.ptrace(request, pid, None, ctypes.c_void_p(data))

    def ptrace_event(self, pid: int) -> tuple[int, int]:
        """The pid of the new child of a fork event."""

        message = ctypes.c_ulong()
        ctypes.set_errno(0)
        # The kernel reads the message out of the FOURTH argument of the
        # call, and not the third: the third one is where the SIZE of
        # PTRACE_GET_SYSCALL_INFO goes.
        result = self.libc.ptrace(PTRACE_GETEVENTMSG, pid, None, ctypes.byref(message))
        return result, int(message.value)

    def syscall_info(self, pid: int) -> tuple[int, _SyscallInfo]:
        """What the kernel says about the syscall of a stopped task."""

        info = _SyscallInfo()
        ctypes.set_errno(0)
        result = self.libc.ptrace(
            PTRACE_GET_SYSCALL_INFO,
            pid,
            ctypes.c_void_p(ctypes.sizeof(info)),
            ctypes.byref(info),
        )
        return result, info

    def waitpid(self, pid: int, options: int) -> int:
        ctypes.set_errno(0)
        return self.libc.waitpid(pid, ctypes.byref(self.status), options)

    def waitpid_any(self) -> int:
        """Wait for ANY child, without blocking forever."""

        return self.waitpid(-1, os.WNOHANG)


def syscall_table() -> dict[int, str]:
    """The host's own syscall numbers, read out of its own headers."""

    table: dict[int, str] = {}
    for path in HEADER_PATHS:
        try:
            text = Path(path).read_text()
        except OSError:
            continue
        for macro, number in _NUMBER.findall(text):
            table.setdefault(int(number), macro.lower())
    return table


def _wait_any(libc: _Libc, deadline: float) -> int:
    """Wait for any tracee to stop, WITHIN the deadline.

    The wait never blocks without a bound: the deadline is checked before
    every look at the kernel, and the look itself does not block.  An
    interrupted wait is retried - a signal that arrives while the tracer
    waits is not the end of the measurement - and the deadline is what ends
    it.
    """

    while True:
        if time.monotonic() >= deadline:
            raise _Timeout()
        stopped = libc.waitpid_any()
        if stopped > 0:
            return stopped
        if stopped == 0:
            # Nothing has stopped yet: the wait CONTINUES.
            time.sleep(POLL_INTERVAL)
            continue
        error = ctypes.get_errno()
        if error == errno.EINTR:
            continue
        if error == errno.ECHILD:
            return -1
        raise TraceFailed(f"waitpid failed: {os.strerror(error)}")


def _child(argv: list[str], cwd: str | None, env: dict[str, str] | None) -> None:
    """The traced child: it stops before the exec, and then runs argv."""

    try:
        if _Libc().ptrace(PTRACE_TRACEME, 0) != 0:
            os._exit(127)
        # The child stops BEFORE the exec, so the exec itself is one of the
        # syscalls of the measurement: without the stop, the first syscall
        # the tracer sees is the one AFTER the exec, and the exec is missing
        # from the surface.
        os.kill(os.getpid(), signal.SIGSTOP)
        # The trace is a MEASUREMENT: the workload's own output would land on
        # the scenario's stdout, which is one line of JSON.
        null = os.open(os.devnull, os.O_WRONLY)
        os.dup2(null, 1)
        os.dup2(null, 2)
        if cwd is not None:
            os.chdir(cwd)
        os.execve(argv[0], argv, env if env is not None else os.environ)
    except BaseException:
        os._exit(127)


def _resume(libc: _Libc, pid: int) -> bool:
    """Resume a stopped tracee, and say whether the kernel agreed."""

    return libc.ptrace(PTRACE_SYSCALL, pid) == 0


def _attach(libc: _Libc, pid: int, deadline: float, options: int) -> None:
    """Wait for the child's first stop and configure the tracer on it."""

    stopped = _wait_any(libc, deadline)
    if stopped < 0:
        raise TraceUnavailable("the traced child could not be waited for")
    if stopped != pid:
        raise TraceUnavailable("another process was stopped instead of the traced child")
    status = libc.status.value
    if not os.WIFSTOPPED(status):
        raise TraceUnavailable("the traced child died before it could be traced")
    if libc.ptrace(PTRACE_SETOPTIONS, pid, options) != 0:
        raise TraceUnavailable("the tracer options could not be set on the child")
    if not _resume(libc, pid):
        raise TraceUnavailable("the traced child could not be resumed")


def _record_syscall(libc: _Libc, table: dict[int, str], record: dict[str, Any], pid: int) -> bool:
    """Count the syscall of a stopped task, once, at its entry."""

    result, info = libc.syscall_info(pid)
    if result < 0:
        error = ctypes.get_errno()
        if error == errno.EIO:
            record["error"] = (
                "the kernel does not report the syscall of a stopped task (PTRACE_GET_SYSCALL_INFO)"
            )
        else:
            record["error"] = f"the syscall of {pid} could not be read: {os.strerror(error)}"
        return False
    if info.op != OP_ENTRY:
        # The EXIT of a syscall: the entry was counted already, and a
        # syscall is counted once.
        return True
    number = int(info.nr)
    name = table.get(number, f"syscall-{number}")
    per_pid = record["syscalls"].setdefault(pid, {})
    per_pid[name] = per_pid.get(name, 0) + 1
    record["sequences"].setdefault(pid, []).append(name)
    return True


def _cleanup(libc: _Libc, live: set[int], budget: float) -> dict[str, Any]:
    """Kill and reap every tracee the tracer owns, within a budget.

    The cleanup has its OWN budget: a walk that timed out must not spend
    forever on the way out, and a cleanup that did not finish is reported
    as a failure of the cleanup and not as a successful measurement.
    """

    result: dict[str, Any] = {"killed": [], "reaped": [], "leftover": [], "error": ""}
    for tracee in sorted(live):
        try:
            os.kill(tracee, signal.SIGKILL)
            result["killed"].append(tracee)
        except OSError as exc:
            if exc.errno != errno.ESRCH:
                result["error"] = f"the tracee {tracee} could not be killed: {exc.strerror}"
    deadline = time.monotonic() + budget
    while live:
        try:
            stopped = _wait_any(libc, deadline)
        except _Timeout:
            break
        if stopped < 0:
            break
        live.discard(stopped)
        result["reaped"].append(stopped)
    result["leftover"] = sorted(live)
    if result["leftover"] and not result["error"]:
        result["error"] = f"the tracees {result['leftover']} were not reaped"
    return result


def trace(
    argv: list[str],
    *,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 60.0,
    cleanup_timeout: float = 5.0,
) -> dict[str, Any]:
    """Run argv and report the syscalls every process of its tree made.

    The result carries the syscalls PER PID, so the caller can take the
    subtree of the workload and leave the machinery that built the sandbox
    out of the measurement.  It also carries whether the walk was COMPLETE:
    a trace that timed out, that failed, or that left a tracee behind is not
    a measurement, and measured says so.
    """

    libc = _Libc()
    table = syscall_table()
    deadline = time.monotonic() + timeout
    record: dict[str, Any] = {
        "available": False,
        "measured": False,
        "timed_out": False,
        "error": "",
        "method": "PTRACE_GET_SYSCALL_INFO",
        "syscalls": {},
        "sequences": {},
        "children": {},
        "seen": [],
        "cleanup": {"killed": [], "reaped": [], "leftover": [], "error": ""},
    }
    pid = os.fork()
    if pid == 0:  # pragma: no cover - the child never returns
        _child(argv, cwd, env)
    live = {pid}
    options = TRACESYSGOOD | TRACEFORK | TRACEVFORK | TRACECLONE | TRACEEXEC | EXITKILL
    known = {pid}
    try:
        _attach(libc, pid, deadline, options)
        record["available"] = True
        while live:
            try:
                stopped = _wait_any(libc, deadline)
            except _Timeout:
                record["timed_out"] = True
                record["error"] = "the walk of the process tree did not finish in time"
                break
            if stopped < 0:
                record["error"] = "the tracer has no children left"
                break
            status = libc.status.value
            if stopped not in record["seen"]:
                record["seen"].append(stopped)
            if os.WIFEXITED(status) or os.WIFSIGNALED(status):
                live.discard(stopped)
                continue
            stop_signal = (status >> 8) & 0xFF
            event = (status >> 16) & 0xFFFF
            if stopped not in known:
                if libc.ptrace(PTRACE_SETOPTIONS, stopped, options) != 0:
                    record["error"] = f"the tracer options could not be set on {stopped}"
                    break
                known.add(stopped)
            if stop_signal == (signal.SIGTRAP | 0x80):
                if not _record_syscall(libc, table, record, stopped):
                    break
                if not _resume(libc, stopped):
                    record["error"] = f"the trace of {stopped} could not be resumed"
                    break
            elif stop_signal == signal.SIGTRAP and event in (EVENT_FORK, EVENT_VFORK, EVENT_CLONE):
                result, child = libc.ptrace_event(stopped)
                if result < 0:
                    record["error"] = f"the new child of {stopped} could not be read"
                    break
                live.add(child)
                record["children"].setdefault(str(stopped), []).append(child)
                if not _resume(libc, stopped):
                    record["error"] = f"the trace of {stopped} could not be resumed"
                    break
            else:
                # A signal-delivery stop, or the exec of the workload: the
                # signal is delivered when the tracee is resumed, and the
                # exec changes the image the syscalls belong to.
                if not _resume(libc, stopped):
                    record["error"] = f"the trace of {stopped} could not be resumed"
                    break
        else:
            record["measured"] = True
    except _Timeout:
        record["timed_out"] = True
        record["error"] = "the traced child did not stop in time"
    except TraceUnavailable as exc:
        record["error"] = str(exc)
    except TraceFailed as exc:
        record["error"] = str(exc)
    finally:
        record["cleanup"] = _cleanup(libc, live, cleanup_timeout)
    if record["cleanup"]["error"] or record["cleanup"]["leftover"]:
        record["measured"] = False
        if not record["error"]:
            record["error"] = record["cleanup"]["error"]
    return record
