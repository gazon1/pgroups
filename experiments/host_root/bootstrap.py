"""The trusted bootstrap of the workload: the child that drops and then runs.

This is the code that runs, for a moment, with the credentials of root.
It is TRUSTED code and it is written as if it were: no shell, no
interpolation, no import of anything the operator asked for, no
configuration file, no callback.  Everything it does is in this file,
and the only thing that comes from outside is a number (the uid and the
gid) and the argv of the program - and the argv is read AFTER the drop,
from a message the parent sends.

The order of the drop is the order the issue asks for:

1. the supplementary groups are dropped,
2. the gid is set,
3. the uid is set (real, effective and saved at once),
4. the capabilities are cleared - effective, permitted, ambient and the
   bounding set,
5. no_new_privs is set.

The bounding set is the one that needs care: it can only be DROPPED,
and dropping it needs CAP_SETPCAP, which a process that already left
root does not have.  The child therefore keeps its capabilities across
the uid change (PR_SET_KEEPCAPS), asks for CAP_SETPCAP and nothing
else, drops every capability of the bounding set, and then empties the
capability sets.  The window in which the child holds CAP_SETPCAP is
inside this file, before a single instruction of the workload runs.

The protocol with the parent is two pipes and framed messages: a
four byte length and the bytes of the message.  The parent says
"attach" when the child is in the workload cgroup, and the child says
who it is; the parent says "exec" when it has checked that answer, and
only then does the child exec the program.

An end of pipe is a refusal: the child that does not hear what it waits
for does not run the program.

THE CONTRACT OF THE PROTOCOL IS CHECKED BY BOTH ENDS.  The child reads
the uid and the gid out of its own environment, closes every
descriptor it may not pass on, drops to the identity it was given, and
says who it is; the parent checks that answer against /proc before it
opens the gate that releases the program.  The two checks are the
same facts read from two sides, and a contract that only one end
checks is a contract that one end may break silently.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import json
import os
import select
import struct
import sys
import time
from pathlib import Path

CTRL_FD_ENV = "POC_CTRL_FD"
"""The descriptor the parent speaks on: the child only reads it."""

REPORT_FD_ENV = "POC_REPORT_FD"
"""The descriptor the child speaks on: the child only writes it."""

UID_ENV = "POC_WORKLOAD_UID"
GID_ENV = "POC_WORKLOAD_GID"

ATTACH_MESSAGE = b"attach"
"""The message the parent sends when the child is IN the workload cgroup."""

EXEC_MESSAGE = b"exec"
"""The message the parent sends when it has checked the identity."""

LENGTH = struct.Struct(">I")
"""The frame of every message: a four byte length, then the bytes."""

#: The capabilities the child asks for while it drops the bounding set.
CAP_SETPCAP = 8

PR_SET_KEEPCAPS = 8
PR_CAPBSET_DROP = 24
PR_SET_NO_NEW_PRIVS = 38
PR_CAP_AMBIENT = 47
PR_CAP_AMBIENT_CLEAR_ALL = 4

SYS_CAPSET_BY_MACHINE = {
    "x86_64": 126,
    "aarch64": 91,
    "armv7l": 190,
    "armv8l": 190,
    "i386": 185,
    "i686": 185,
    "riscv64": 91,
    "s390x": 331,
    "ppc64le": 99,
}
"""The number of capset(2) on the architectures this experiment names.

The number is NOT the same everywhere: x86_64 and the architectures
that use the generic numbering do not agree, and a hardcoded number on
the wrong architecture is not a failed syscall - it is a syscall that
does something else entirely.  The number is looked up, and an
architecture that is not in the table is refused rather than guessed.
"""

SYS_CAPSET = SYS_CAPSET_BY_MACHINE.get(os.uname().machine)
"""The number of capset(2) here, or None when it is not known here."""

CHILD_FAILED_EXIT = 70
"""The status of a child that failed before the program.

No program of the experiment returns this status, so the parent can
tell a child that failed from a program that ran and left.
"""


class _CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class _CapData(ctypes.Structure):
    _fields_ = [
        ("effective", ctypes.c_uint32),
        ("permitted", ctypes.c_uint32),
        ("inheritable", ctypes.c_uint32),
    ]


def _libc() -> ctypes.CDLL:
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.syscall.restype = ctypes.c_long
    return libc


def _prctl(option: int, arg2: int = 0, arg3: int = 0, arg4: int = 0, arg5: int = 0) -> int:
    """One prctl(2), and whether it worked."""

    libc = _libc()
    result = libc.prctl(option, arg2, arg3, arg4, arg5)
    if result != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, os.strerror(errno))
    return result


def _capset(effective: int, permitted: int, inheritable: int) -> None:
    """One capset(2), and whether it worked.

    The kernel wants TWO cap_data structures: the capability sets are 64
    bits wide, and the second structure carries the bits from 32
    upwards.  A call that passes one structure leaves the second one to
    whatever happens to be in memory - and the result is a capability
    set that nobody asked for.  This host measured exactly that: the
    capabilities from 32 upwards came back as a mask that had never
    been asked for.
    """

    if SYS_CAPSET is None:
        raise OSError(
            f"the number of capset(2) is not known for {os.uname().machine}: the "
            "drop would be a syscall nobody asked for"
        )
    header = _CapHeader(version=0x20080522, pid=0)
    data = (_CapData * 2)()
    data[0].effective = effective & 0xFFFFFFFF
    data[0].permitted = permitted & 0xFFFFFFFF
    data[0].inheritable = inheritable & 0xFFFFFFFF
    data[1].effective = (effective >> 32) & 0xFFFFFFFF
    data[1].permitted = (permitted >> 32) & 0xFFFFFFFF
    data[1].inheritable = (inheritable >> 32) & 0xFFFFFFFF
    libc = _libc()
    result = libc.syscall(SYS_CAPSET, ctypes.byref(header), ctypes.byref(data))
    if result != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, os.strerror(errno))


def _status() -> dict[str, str]:
    """The status of this process, as the kernel has it."""

    found: dict[str, str] = {}
    for line in Path("/proc/self/status").read_text().splitlines():
        name, _, value = line.partition(":")
        if name:
            found[name] = value.strip()
    return found


def _capabilities(text: str) -> list[int]:
    """The capabilities of a hexadecimal mask, as the numbers of the caps.

    The kernel has 64 bits of capabilities and prints them as 16
    hexadecimal digits: the capabilities from 32 upwards are as real as
    the ones below, and a mask that is read as 32 bits leaves half of
    the bounding set standing.
    """

    try:
        mask = int(text, 16)
    except ValueError:
        return []
    return [bit for bit in range(64) if mask & (1 << bit)]


def _self_cgroup() -> str:
    """The cgroup of this process, as the kernel names it."""

    for line in Path("/proc/self/cgroup").read_text().splitlines():
        if line.startswith("0::"):
            return line[3:]
    return ""


def _open_fds() -> list[int]:
    """The descriptors this process has open.

    A listing that FAILS is not an empty listing: an empty list of
    descriptors is a claim about this process, and the closing must
    not make that claim when it could not look.  The error is raised.
    """

    try:
        names = os.listdir("/proc/self/fd")
    except OSError as exc:
        raise OSError(f"the descriptors of this process could not be listed: {exc}") from exc
    found = []
    for name in names:
        try:
            found.append(int(name))
        except ValueError:
            continue
    return sorted(found)


def _open_fd_targets() -> dict[str, str]:
    """The descriptors this process has open, and what EACH one is.

    The number of descriptors says little: what matters is what they
    are.  A descriptor of a cgroup is a door, and a pipe of the
    protocol is a way to talk to the supervisor, and neither of them
    may survive into the program.

    The listing of /proc/self/fd is made with os.listdir, and the
    directory descriptor that the listing opens is ITSELF inside the
    listing.  Those entries are artifacts of the measurement and not
    descriptors of the process, and they are told apart by their
    target: the artifact points into /proc, and a real descriptor of
    this process points somewhere else.
    """

    found: dict[str, str] = {}
    try:
        names = os.listdir("/proc/self/fd")
    except OSError as exc:
        raise OSError(f"the descriptors of this process could not be listed: {exc}") from exc
    for name in names:
        try:
            target = os.readlink(f"/proc/self/fd/{name}")
        except FileNotFoundError:
            # The descriptor was closed between the listing and the
            # reading: it is gone, and a descriptor that is gone is
            # not a door.
            continue
        except OSError as exc:
            # A descriptor that could not be looked at is UNKNOWN,
            # and an unknown is not a descriptor that is not there.
            raise OSError(f"the descriptor {name} could not be read: {exc}") from exc
        if target.startswith("/proc/"):
            continue
        found[name] = target
    return found


def identity() -> dict[str, object]:
    """Who this process is, as the kernel says it.

    Everything here is READ BACK from the kernel after the drop: the
    child does not report what it meant to do, it reports what it is.
    """

    status = _status()
    return {
        "uid": status.get("Uid"),
        "gid": status.get("Gid"),
        "groups": status.get("Groups"),
        "cap_inheritable": status.get("CapInh"),
        "cap_permitted": status.get("CapPrm"),
        "cap_effective": status.get("CapEff"),
        "cap_bounding": status.get("CapBnd"),
        "cap_ambient": status.get("CapAmb"),
        "no_new_privs": status.get("NoNewPrivs"),
        "seccomp": status.get("Seccomp"),
        "cgroup": _self_cgroup(),
        "open_fds": _open_fds(),
        "open_fd_targets": _open_fd_targets(),
        "pid": os.getpid(),
    }


class DropFailed(Exception):
    """The drop did not finish, and the step that failed is named.

    A drop that fails is a refusal, and a refusal that does not say
    WHERE it failed is a bug that hides itself: the names of the steps
    are the ones the issue asks for.
    """

    def __init__(self, step: str, error: OSError) -> None:
        super().__init__(f"the drop failed at {step}: {error}")
        self.step = step
        self.error = error


def drop(uid: int, gid: int) -> None:
    """Become the workload identity, and have nothing left of root.

    The order is the order the issue names, and each step is checked by
    the caller afterwards: the child reports the identity it ended up
    with, and the parent compares it with what it asked for.
    """

    def step(name: str, action: object) -> None:
        """One step of the drop, and the name of it when it fails."""

        try:
            action()  # type: ignore[operator]
        except OSError as exc:
            raise DropFailed(name, exc) from exc

    # 1. The supplementary groups go first: a process that kept them
    #    would keep the reach of the groups it was given.
    step("setgroups", lambda: os.setgroups([]))

    # 2. The gid, before the uid: after the uid is set the process may
    #    not set the gid any more.
    step("setgid", lambda: os.setgid(gid))

    # 3. The capabilities are KEPT across the uid change on purpose:
    #    the bounding set may only be dropped, and dropping it needs
    #    CAP_SETPCAP, which a process that left root does not have.
    step("keepcaps", keep_capabilities)

    # 4. The uid: real, effective and saved at once, so that nothing
    #    can be given back.
    step("setuid", lambda: os.setuid(uid))

    # 5. The capabilities.
    #
    #    The order inside this step is the MEASURED one, and it is not
    #    the order the issue names, because the order the issue names
    #    does not work on this kernel.  The issue asks for the
    #    permitted set to be reduced to CAP_SETPCAP first and for the
    #    bounding set to be dropped afterwards.  The kernel refuses
    #    that: a capability may only be dropped from the bounding set
    #    while it is in the EFFECTIVE set (prctl(2), PR_CAPBSET_DROP),
    #    and the drops of this host failed with EPERM.  What works, and
    #    what this experiment measured, is: raise the effective set to
    #    the permitted set that KEEPCAPS kept across the uid change,
    #    drop every capability of the bounding set - the effective set
    #    empties itself as the drops go - and empty the sets.
    bounding = _capabilities(_status().get("CapBnd", "0"))
    for cap in bounding:
        # The effective set is raised to the ONE capability that is
        # about to be dropped, and not to the whole permitted set: a
        # trusted bootstrap that holds every capability of root in its
        # effective set holds a key to everything, and the window in
        # which it holds that key is a window something may enter.
        #
        # The cap that is dropped has to be IN the effective set (the
        # kernel says so), so the effective set is raised to that one
        # capability - together with CAP_SETPCAP, which is what the
        # drop itself needs - and lowered again by the next step.
        current = int(_status().get("CapPrm", "0"), 16)
        wanted = (1 << cap) | (1 << CAP_SETPCAP)
        wanted &= current
        if not wanted & (1 << cap):
            raise DropFailed(
                f"drop-bounding-{cap}",
                OSError(
                    f"the capability {cap} is not in the permitted set any more: "
                    "the bounding set cannot be dropped"
                ),
            )
        step(
            f"raise-effective-{cap}",
            lambda wanted=wanted, current=current: _capset(wanted, current, 0),
        )
        step(f"drop-bounding-{cap}", lambda cap=cap: _prctl(PR_CAPBSET_DROP, cap))
    step("empty-capabilities", lambda: _capset(0, 0, 0))
    step("clear-ambient", lambda: _prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL))

    # 6. No new privileges: a program that is setuid, or a file with
    #    capabilities, gives this process nothing.
    step("no-new-privs", lambda: _prctl(PR_SET_NO_NEW_PRIVS, 1))


def drop_bounding_set() -> list[int]:
    """Drop every capability of the bounding set, and empty the sets.

    The bounding set is the set that SURVIVES an exec: a capability
    that is not in it may never be acquired again - neither by a
    setuid program nor by a file that carries capabilities.  The drop
    needs the capability in the EFFECTIVE set (prctl(2),
    PR_CAPBSET_DROP), and a process that is still root holds all of
    them.

    The helper exists for the CONTROLS of the supervisor: a control
    that has to look like the workload has to be able to build the
    same bounding set, and a control that builds it in a different
    way is a control of something else.
    """

    dropped = []
    for cap in _capabilities(_status().get("CapBnd", "0")):
        # The drop needs the capability in the EFFECTIVE set, and the
        # effective set of a process that kept its capabilities across
        # the uid change is empty.  The effective set is raised to the
        # ONE capability that is about to be dropped - together with
        # CAP_SETPCAP, which the drop itself needs - and the next drop
        # lowers it again.  It is the order the drop of the workload
        # uses, and a control that dropped the bounding set in another
        # way would be a control of something else.
        current = int(_status().get("CapPrm", "0"), 16)
        wanted = ((1 << cap) | (1 << CAP_SETPCAP)) & current
        if not wanted & (1 << cap):
            raise OSError(
                f"the capability {cap} is not in the permitted set: "
                "the bounding set cannot be dropped"
            )
        _capset(wanted, current, 0)
        _prctl(PR_CAPBSET_DROP, cap)
        dropped.append(cap)
    _capset(0, 0, 0)
    return dropped


def keep_capabilities() -> None:
    """Ask the kernel to keep the capabilities across the uid change.

    The bit is asked for and not assumed: a process that believes it
    kept its capabilities and did not keep them is a process that
    believes it may drop a bounding set and may not.
    """

    _prctl(PR_SET_KEEPCAPS, 1)


def set_no_new_privs() -> None:
    """Ask the kernel for no new privileges, and check that it said yes.

    The bit is asked for and not assumed: a process that believes it
    has no_new_privs and does not have it is a process that believes
    it may not gain anything and may.
    """

    _prctl(PR_SET_NO_NEW_PRIVS, 1)


def close_everything(keep: tuple[int, ...]) -> list[int]:
    """Close every descriptor except the ones that are named.

    The workload must not inherit a privileged descriptor, and the
    supervisor may hold one: a cgroup directory that is open is a door
    that stays open in the child.

    A listing that fails is NOT a successful closing of nothing: the
    error is raised, and the caller refuses to run the program.
    """

    closed = []
    for fd in _open_fds():
        if fd <= 2 or fd in keep:
            continue
        try:
            os.close(fd)
        except OSError as exc:
            if exc.errno == errno.EBADF:
                # The descriptor was already closed: nothing was left
                # behind, and the closing did what it was asked to do.
                continue
            # A close that FAILED is a descriptor that MAY still be
            # open, and a descriptor that may still be open is a door
            # the workload may inherit.  The child says so and does
            # not run the program.
            raise OSError(f"the descriptor {fd} could not be closed: {exc}") from exc
        closed.append(fd)
    return closed


def make_non_inheritable(fds: tuple[int, ...]) -> None:
    """Mark the descriptors of the protocol non-inheritable, and prove it.

    The workload must not inherit the pipe of the protocol: a
    descriptor that survives the exec is a way to talk to the
    supervisor, and the supervisor is the other side of the boundary.

    A flag that could not be set is a flag that is NOT set, and a
    descriptor that may be inherited is a descriptor that may be
    inherited by the program.  The error is raised, and the caller
    refuses to run the program: this is the one invariant that is
    never traded for anything.
    """

    for fd in fds:
        try:
            os.set_inheritable(fd, False)
        except OSError as exc:
            raise OSError(f"the descriptor {fd} could not be made non-inheritable: {exc}") from exc
        if os.get_inheritable(fd) is not False:
            raise OSError(f"the descriptor {fd} is still inheritable")


def read_message(fd: int, timeout: float | None = None) -> bytes | None:
    """One framed message, or None when the pipe is closed.

    A message that is cut in half is not a message: the frame says how
    long it is, and a short read is waited out.  The end of the pipe is
    the answer "nobody said anything", and it is not a message.

    A timeout, when one is given, is a DEADLINE and not a hint: the
    read gives up when it passes and says that there was no message.
    The parent uses it, and the child does not: the child waits for
    what it waits for.
    """

    header = _read_exactly(fd, LENGTH.size, timeout)
    if header is None:
        return None
    (length,) = LENGTH.unpack(header)
    if length == 0:
        return b""
    body = _read_exactly(fd, length, timeout)
    if body is None:
        return None
    return body


def _read_exactly(fd: int, count: int, timeout: float | None = None) -> bytes | None:
    """Read exactly count bytes, or None when the pipe ends first.

    With a timeout, the wait is bounded: a pipe that nobody writes
    into does not hold the reader for ever, and the reader says that
    there was no message.
    """

    data = b""
    deadline = None if timeout is None else time.monotonic() + timeout
    while len(data) < count:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            try:
                ready, _, _ = select.select([fd], [], [], remaining)
            except (OSError, ValueError):
                return None
            if not ready:
                return None
        try:
            chunk = os.read(fd, count - len(data))
        except InterruptedError:
            continue
        except OSError:
            return None
        if not chunk:
            return None
        data += chunk
    return data


def write_message(fd: int, payload: bytes) -> None:
    """Write one framed message, whole."""

    frame = LENGTH.pack(len(payload)) + payload
    while frame:
        try:
            written = os.write(fd, frame)
        except InterruptedError:
            continue
        if written <= 0:
            raise OSError("the pipe wrote nothing at all")
        frame = frame[written:]


def main(argv: list[str]) -> int:
    """Run the bootstrap: drop, report, wait, exec."""

    if argv:
        print("usage: bootstrap.py", file=sys.stderr)
        return 2
    try:
        ctrl = int(os.environ[CTRL_FD_ENV])
        report = int(os.environ[REPORT_FD_ENV])
        uid = int(os.environ[UID_ENV])
        gid = int(os.environ[GID_ENV])
    except (KeyError, ValueError) as exc:
        print(f"bootstrap: the protocol is not configured: {exc}", file=sys.stderr)
        return CHILD_FAILED_EXIT

    # The two descriptors of the protocol do not survive the exec: the
    # workload inherits nothing of the pipe.  The flag is set, and it
    # is CHECKED: a flag that could not be set is a descriptor the
    # program may inherit, and the child refuses to run the program
    # rather than run it with a door open.
    try:
        make_non_inheritable((ctrl, report))
    except OSError as exc:
        print(
            f"bootstrap: the protocol descriptors could not be closed to the program: {exc}",
            file=sys.stderr,
        )
        with contextlib.suppress(OSError):
            write_message(
                report,
                json.dumps({"event": "exec-failed", "error": repr(exc)}).encode(),
            )
        return CHILD_FAILED_EXIT

    # Everything else the supervisor had open goes away here, BEFORE
    # any privilege is given up and before any program is run.  A
    # closing that could not look is not a closing: the child says so
    # and does not run the program.
    try:
        close_everything((ctrl, report))
    except OSError as exc:
        print(f"bootstrap: the descriptors could not be closed: {exc}", file=sys.stderr)
        return CHILD_FAILED_EXIT

    write_message(report, json.dumps({"event": "ready"}).encode())

    first = read_message(ctrl)
    if first != ATTACH_MESSAGE:
        # The parent did not say that the child is in the workload
        # cgroup: the child does not run the program.  The end of the
        # pipe lands here too, and it is the same refusal.
        print("bootstrap: the parent did not attach the child", file=sys.stderr)
        return CHILD_FAILED_EXIT

    if os.environ.get("POC_FAULT") == "during-drop":
        # The experiment asked the drop to fail.  The child says so and
        # does NOT run the program: a failed drop is not a workload.
        write_message(
            report,
            json.dumps(
                {
                    "event": "drop-failed",
                    "error": "the drop was told to fail",
                    # The name of the fault point travels with the
                    # failure: a record that says only "the child
                    # failed" does not say WHICH fault was reached,
                    # and a test cannot check a fault it cannot see.
                    "fault": "during-drop",
                }
            ).encode(),
        )
        print("bootstrap: the drop was told to fail", file=sys.stderr)
        return CHILD_FAILED_EXIT

    try:
        drop(uid, gid)
    except DropFailed as exc:
        write_message(
            report,
            json.dumps(
                {"event": "drop-failed", "step": exc.step, "error": repr(exc.error)}
            ).encode(),
        )
        print(f"bootstrap: the drop failed at {exc.step}: {exc.error}", file=sys.stderr)
        return CHILD_FAILED_EXIT
    except OSError as exc:
        write_message(report, json.dumps({"event": "drop-failed", "error": repr(exc)}).encode())
        print(f"bootstrap: the drop failed: {exc}", file=sys.stderr)
        return CHILD_FAILED_EXIT

    try:
        who = identity()
    except OSError as exc:
        write_message(
            report,
            json.dumps({"event": "drop-failed", "error": repr(exc)}).encode(),
        )
        print(f"bootstrap: the identity could not be read: {exc}", file=sys.stderr)
        return CHILD_FAILED_EXIT
    write_message(report, json.dumps({"event": "identity", **who}).encode())

    second = read_message(ctrl)
    if second is None or not second.startswith(EXEC_MESSAGE):
        print("bootstrap: the parent did not open the gate", file=sys.stderr)
        return CHILD_FAILED_EXIT

    try:
        payload = json.loads(second[len(EXEC_MESSAGE) :].decode("utf-8"))
        program = list(payload["argv"])
        environment = {str(k): str(v) for k, v in dict(payload["env"]).items()}
    except (ValueError, KeyError, TypeError) as exc:
        print(f"bootstrap: the program was not given: {exc}", file=sys.stderr)
        return CHILD_FAILED_EXIT
    if not program:
        print("bootstrap: the program is empty", file=sys.stderr)
        return CHILD_FAILED_EXIT

    # The exec is the last thing that happens: no shell, no
    # interpolation, no lookup in $PATH.
    os.execve(program[0], program, environment)
    return CHILD_FAILED_EXIT


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
