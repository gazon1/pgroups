"""The workload: the program that runs as the unprivileged identity.

This is the OTHER side of the boundary.  It runs with the credentials
the supervisor gave it, inside the cgroup the supervisor created, and
it does what a workload does: it writes down where it is, it tries to
leave, and it leaves descendants behind.

Every mode writes one JSON object into the file it is given and then
waits, so that the supervisor and the host may look at the state of the
workload without guessing.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import re
import select
import signal
import stat
import sys
import time
from dataclasses import dataclass, replace
from pathlib import Path

CLD_EXITED = 1
"""The code the kernel gives a child that exited on its own."""

EXEC_FAILED = 239
"""The exit code of a child whose exec did not happen.

A child that could not exec is not a child that ran and failed: the
two say different things about the kernel, and the probe has to be
able to tell them apart.
"""


def _self_cgroup() -> str:
    """The cgroup of this process, as the kernel names it."""

    for line in Path("/proc/self/cgroup").read_text().splitlines():
        if line.startswith("0::"):
            return line[3:]
    return ""


def _status() -> dict[str, str]:
    found: dict[str, str] = {}
    for line in Path("/proc/self/status").read_text().splitlines():
        name, _, value = line.partition(":")
        if name:
            found[name] = value.strip()
    return found


def _status_of(pid: int) -> dict[str, str]:
    """The status of ANOTHER process, as the kernel has it.

    A status that cannot be read is not an empty status: the caller
    is told, because a caller that cannot look at a process may not
    draw a conclusion about it.
    """

    try:
        text = Path(f"/proc/{pid}/status").read_text()
    except OSError as exc:
        raise OSError(f"the status of {pid} could not be read: {exc}") from exc
    found: dict[str, str] = {}
    for line in text.splitlines():
        name, _, value = line.partition(":")
        if name:
            found[name] = value.strip()
    return found


def status_state(text: str) -> str:
    """The state of a process, out of the status the kernel wrote."""

    for line in text.splitlines():
        name, _, value = line.partition(":")
        if name == "State":
            return value.strip()
    return ""


def _effective_uid(status: dict[str, str]) -> int:
    """The effective uid out of the four columns of the status."""

    columns = status.get("Uid", "").split()
    if len(columns) < 2:
        return -1
    try:
        return int(columns[1])
    except ValueError:
        return -1


def _cap_effective(status: dict[str, str]) -> int:
    """The effective capability set, as a number."""

    try:
        return int(status.get("CapEff", "0"), 16)
    except ValueError:
        return 0


def _cap_permitted(status: dict[str, str]) -> int:
    """The permitted capability set, as a number."""

    try:
        return int(status.get("CapPrm", "0"), 16)
    except ValueError:
        return 0


def _cap_bounding(status: dict[str, str]) -> int:
    """The bounding capability set, as a number."""

    try:
        return int(status.get("CapBnd", "0"), 16)
    except ValueError:
        return 0


def _no_new_privs(status: dict[str, str]) -> int:
    """Whether the kernel says that no new privileges may be gained."""

    try:
        return int(status.get("NoNewPrivs", "0"))
    except ValueError:
        return 0


def baseline_of_self() -> dict[str, int]:
    """The effective uid and the capability sets of THIS process.

    It is the state the child starts from, and the state after an
    exec is only worth something against the state before it.  Both
    the effective set and the permitted set are part of it: a
    capability in the permitted set is a privilege, because the
    program may raise it into the effective set itself.
    """

    status = _status()
    return {
        "effective_uid": _effective_uid(status),
        "cap_effective": _cap_effective(status),
        "cap_permitted": _cap_permitted(status),
        "cap_bounding": _cap_bounding(status),
        "no_new_privs": _no_new_privs(status),
    }


def _open_fd_targets() -> dict[str, str]:
    """The descriptors this process has open, and what EACH one is.

    The listing of /proc/self/fd opens a directory descriptor of its
    own, and that descriptor is inside the listing it returns: it is
    an artifact of the MEASUREMENT and not a descriptor of the
    process, and it is told apart by its target.

    What matters here is not the COUNT of the descriptors but their
    KIND: the interpreter opens files of its own while it starts, and
    a count taken in the middle of that startup says something
    different every time.  A descriptor of a cgroup would be a door
    out of the boundary, and a pipe of the supervisor would be a way
    to talk to it.

    A reading that fails is NOT an empty reading.  A descriptor that
    could not be looked at is unknown, and an unknown is not a
    descriptor that is not there: the measurement refuses the
    conclusion instead of making it.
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
            raise OSError(
                f"the descriptor {name} of this process could not be read: {exc}"
            ) from exc
        if target.startswith("/proc/"):
            continue
        found[name] = target
    return found


def identity() -> dict[str, object]:
    """Who this process is, read back from the kernel.

    The ENVIRONMENT is read back as well, and it is read back from
    THIS process: the claim that the workload gets a minimal
    environment is a claim about what the program itself sees, and a
    claim about what somebody ELSE put in a table is not a
    measurement.
    """

    status = _status()
    return {
        "pid": os.getpid(),
        "uid": status.get("Uid"),
        "gid": status.get("Gid"),
        "groups": status.get("Groups"),
        "cap_inheritable": status.get("CapInh"),
        "cap_permitted": status.get("CapPrm"),
        "cap_effective": status.get("CapEff"),
        "cap_bounding": status.get("CapBnd"),
        "cap_ambient": status.get("CapAmb"),
        "no_new_privs": status.get("NoNewPrivs"),
        "cgroup": _self_cgroup(),
        "pgid": os.getpgid(0),
        "sid": os.getsid(0),
        "ppid": os.getppid(),
        "environment": dict(os.environ),
        "open_fd_targets": _open_fd_targets(),
    }


def _write(path: str, payload: dict[str, object]) -> None:
    Path(path).write_text(json.dumps(payload, sort_keys=True))


def mode_report(path: str) -> None:
    """Say who it is, and wait."""

    _write(path, {"event": "identity", **identity()})
    while True:
        time.sleep(3600)


def try_to_move(destination: str) -> dict[str, object]:
    """Try to move THIS process into another cgroup, and say what happened.

    The write is the whole question: the kernel either takes the pid
    into the destination or refuses it.  The refusal is recorded with
    its errno, because the errno IS the measurement.
    """

    target = Path(destination) / "cgroup.procs"
    answer: dict[str, object] = {
        "destination": str(target),
        "cgroup_before": _self_cgroup(),
    }
    try:
        with open(target, "w") as handle:
            handle.write(str(os.getpid()))
    except OSError as exc:
        answer["moved"] = False
        answer["errno"] = exc.errno
        answer["error"] = exc.strerror or repr(exc)
        answer["permission"] = exc.errno == errno.EACCES
    else:
        answer["moved"] = True
        answer["errno"] = 0
        answer["error"] = ""
    answer["cgroup_after"] = _self_cgroup()
    try:
        answer["destination_owner_uid"] = target.stat().st_uid
        answer["destination_mode"] = oct(target.stat().st_mode & 0o777)
    except OSError:
        answer["destination_owner_uid"] = None
        answer["destination_mode"] = None
    return answer


def mode_escape(path: str, parent: str, sibling: str, own: str) -> None:
    """Try to walk out of the workload cgroup, three ways.

    The three ways are the three the issue names: into the parent of
    the workload cgroup, into a sibling workload cgroup, and into its
    own cgroup.procs (which is the file that would let it choose its
    own membership).
    """

    _write(
        path,
        {
            "event": "escape",
            "identity": identity(),
            "attempts": [
                try_to_move(parent),
                try_to_move(sibling),
                try_to_move(own),
            ],
        },
    )
    while True:
        time.sleep(3600)


def mode_descendants(path: str, count: str, release: str) -> None:
    """Leave descendants behind, and let the leader go.

    Each descendant leaves the session and the process group of the
    leader, so that nothing about the kinship of the processes says
    where they are.  The leader waits for the supervisor to say that it
    has looked at them, and then exits: the descendants are reparented,
    and the cgroup is what still holds them.
    """

    children = []
    for _ in range(int(count)):
        pid = os.fork()
        if pid == 0:
            # A descendant that could not leave the session has to be
            # SEEN: the failure is written down and not swallowed,
            # because a claim that is not in the record is a claim
            # nobody may rely on.
            report: dict[str, object] = {"event": "descendant"}
            try:
                os.setsid()
            except OSError as exc:
                report["setsid_error"] = repr(exc)
            _write(
                path + f".{os.getpid()}",
                {**report, **identity()},
            )
            while True:
                time.sleep(3600)
        children.append(pid)
    # The leader waits for the reports of its descendants and puts
    # them in its own report: the session of every descendant is a
    # measured fact and not an assumption.
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        if all(Path(path + f".{child}").exists() for child in children):
            break
        time.sleep(0.05)
    descendants = []
    for child in children:
        try:
            descendants.append(json.loads(Path(path + f".{child}").read_text()))
        except (OSError, ValueError) as exc:
            descendants.append({"error": repr(exc)})
    _write(
        path,
        {
            "event": "leader",
            "leader": identity(),
            "children": children,
            "descendants": descendants,
        },
    )
    deadline = time.monotonic() + 60.0
    while time.monotonic() < deadline:
        if Path(release).exists():
            break
        time.sleep(0.05)
    os._exit(0)


def mode_idle() -> None:
    """Do nothing, for ever."""

    while True:
        time.sleep(3600)


BINARY_DIRECTORIES = (
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
)
"""The directories of the programs of this host.

The list of setuid programs used to be a list of NAMES, and a name
that is not there is a name that is not measured: the host of this
experiment carries programs that a hardcoded list never heard of, and
a program that is not measured is a program nobody may rely on.  The
directories are scanned instead, and what the kernel says about every
file in them is what is measured.

THE SCAN IS LIMITED TO THESE DIRECTORIES, and it does not walk into
the subdirectories of them.  A host may carry a privileged program
anywhere else - in /opt, in /usr/libexec, in a directory of its own -
and this scan does not see it.  The measurement says so: the
directories that were scanned are part of the record, and a reader
that wants the coverage of the host knows what it is.

The scan is an EXTRA piece of evidence and not the mechanism: the
workload may not gain a privilege because of no_new_privs, of an
empty bounding set and of the empty capability sets, and not because
the scan found every program of the host.
"""

CAPABILITY_NAMES = (
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_SETGID",
    "CAP_SETUID",
    "CAP_SETPCAP",
    "CAP_LINUX_IMMUTABLE",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_BROADCAST",
    "CAP_NET_ADMIN",
    "CAP_NET_RAW",
    "CAP_IPC_LOCK",
    "CAP_IPC_OWNER",
    "CAP_SYS_MODULE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_CHROOT",
    "CAP_SYS_PTRACE",
    "CAP_SYS_PACCT",
    "CAP_SYS_ADMIN",
    "CAP_SYS_BOOT",
    "CAP_SYS_NICE",
    "CAP_SYS_RESOURCE",
    "CAP_SYS_TIME",
    "CAP_SYS_TTY_CONFIG",
    "CAP_MKNOD",
    "CAP_LEASE",
    "CAP_AUDIT_WRITE",
    "CAP_AUDIT_CONTROL",
    "CAP_SETFCAP",
    "CAP_MAC_OVERRIDE",
    "CAP_MAC_ADMIN",
    "CAP_SYSLOG",
    "CAP_WAKE_ALARM",
    "CAP_BLOCK_SUSPEND",
    "CAP_AUDIT_READ",
    "CAP_PERFMON",
    "CAP_BPF",
    "CAP_CHECKPOINT_RESTORE",
)
"""The capabilities of the kernel, in the order of their bits."""

MASK64 = (1 << 64) - 1
"""The mask of a capability set: the kernel has 64 of them."""

VFS_CAP_REVISION_MASK = 0xFF000000
VFS_CAP_REVISION_2 = 0x02000000
VFS_CAP_REVISION_3 = 0x03000000
VFS_CAP_FLAGS_EFFECTIVE = 0x00000001
CAPABILITY_XATTR = "security.capability"


def _capability_names(mask: int) -> list[str]:
    """The names of the capabilities in a mask."""

    return [name for bit, name in enumerate(CAPABILITY_NAMES) if mask & (1 << bit)]


def _parse_capability_data(blob: bytes) -> dict[str, object]:
    """The capability data of a file, as the kernel writes it.

    The structure is the one of the kernel: a magic that names the
    revision and the flags, and then the permitted and the inheritable
    sets, in two halves of 32 bits each.  A data that is not of a
    known revision is not parsed: it is a refusal, because a guess
    about the bits of a capability is a guess about what a program may
    do.
    """

    if len(blob) < 20:
        raise ValueError(f"the capability data is too short: {len(blob)} bytes")
    magic = int.from_bytes(blob[0:4], "little")
    revision = magic & VFS_CAP_REVISION_MASK
    if revision not in (VFS_CAP_REVISION_2, VFS_CAP_REVISION_3):
        raise ValueError(f"the capability data has an unknown revision: {revision:#x}")
    permitted = int.from_bytes(blob[4:8], "little") | (int.from_bytes(blob[12:16], "little") << 32)
    inheritable = int.from_bytes(blob[8:12], "little") | (
        int.from_bytes(blob[16:20], "little") << 32
    )
    root_id = None
    if revision == VFS_CAP_REVISION_3 and len(blob) >= 24:
        root_id = int.from_bytes(blob[20:24], "little")
    return {
        "revision": revision >> 24,
        "effective_flag": bool(magic & VFS_CAP_FLAGS_EFFECTIVE),
        "permitted": permitted,
        "inheritable": inheritable,
        "permitted_names": _capability_names(permitted),
        "inheritable_names": _capability_names(inheritable),
        "root_id": root_id,
    }


def scan_privileged_programs() -> dict[str, object]:
    """The programs of this host that an exec may give more rights.

    Two things are asked of every file in the directories of the
    programs: the set-user-ID bit and the ownership, which say whether
    an exec may raise the effective uid, and the capability xattr,
    which says whether an exec may raise the effective capability set.

    The issue names BOTH of them, and a scan that looked at only one
    of them would leave the other one unmeasured: a program with
    `cap_net_raw` is a program that may do something the workload may
    not do, and whether the workload may do it is the question.

    A file that cannot be read is a PROBLEM and not an absence: the
    scan fails closed, and the caller is told which file it could not
    look at.
    """

    setuid_programs: list[str] = []
    capability_programs: list[dict[str, object]] = []
    problems: list[str] = []
    seen_directories: set[str] = set()
    for directory in BINARY_DIRECTORIES:
        # The same directory under another name is ONE directory: on
        # this host /bin is /usr/bin, and a program that is counted
        # twice is a program that is counted wrong.
        real = os.path.realpath(directory)
        if real in seen_directories:
            continue
        seen_directories.add(real)
        try:
            with os.scandir(directory) as entries:
                listing = sorted(entries, key=lambda entry: entry.name)
        except OSError as exc:
            problems.append(f"the directory {directory} could not be listed: {exc}")
            continue
        for entry in listing:
            try:
                info = entry.stat(follow_symlinks=True)
            except OSError as exc:
                problems.append(f"the program {entry.path} could not be stat'ed: {exc}")
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            if info.st_uid == 0 and (info.st_mode & stat.S_ISUID):
                setuid_programs.append(entry.path)
            try:
                blob = os.getxattr(entry.path, CAPABILITY_XATTR)
            except OSError as exc:
                if exc.errno not in (errno.ENODATA, errno.ENOENT, errno.ENOTSUP):
                    problems.append(f"the capabilities of {entry.path} could not be read: {exc}")
                continue
            try:
                data = _parse_capability_data(blob)
            except ValueError as exc:
                problems.append(f"the capabilities of {entry.path} could not be read: {exc}")
                continue
            capability_programs.append({"path": entry.path, **data})
    return {
        # The directories the scan looked at, and the ones it really
        # walked: the same directory under another name is one
        # directory, and the record says which ones those were.
        "directories": list(BINARY_DIRECTORIES),
        "directories_scanned": sorted(seen_directories),
        "recursive": False,
        "setuid_root": sorted(setuid_programs),
        "file_capabilities": sorted(capability_programs, key=lambda entry: entry["path"]),
        "problems": problems,
    }


def setuid_root_binaries() -> list[str]:
    """The setuid-root programs of this host, as the kernel says."""

    return list(scan_privileged_programs()["setuid_root"])


def file_capability_binaries() -> list[dict[str, object]]:
    """The programs of this host that carry file capabilities."""

    return list(scan_privileged_programs()["file_capabilities"])


@dataclass
class ChildObservation:
    """What the kernel has to say about a child that has run."""

    uid_columns_seen: list[list[str]]
    final_uid_columns: list[str]
    final_cap_effective: int
    final_cap_permitted: int
    final_state: str
    killed_by_the_probe: bool
    exit_status: int | None
    exit_code: int | None
    exec_failed: bool
    status_read: bool
    exec_errno: int = 0
    """The errno of the exec that did not happen, or zero.

    The errno says WHICH refusal it was: a program with capabilities
    that the bounding set does not hold is REFUSED by the kernel with
    EPERM, and that is a refusal that was measured.  A probe that
    could not be prepared is a different thing, and its errno says so.
    """
    did_not_exit: bool = False
    """The child did not exit before the deadline of the observation.

    A child that is still there has NOT said anything: the exec may
    have happened, or it may not, and the credentials of a process
    that is still running are not the credentials of the program that
    ran.  An observation that could not confirm the exit is not a
    measurement, and it says so instead of being read as one.  A
    child that was KILLED at the deadline keeps the flag as well: it
    was still there when the deadline passed, and its end is not an
    answer of the kernel about the exec.
    """
    kill_error: str = ""
    """The error of the kill that was NOT sent, or an empty string.

    A kill that could not be sent is not a kill that was sent: a
    child that is still there because the signal did not go out is
    still there, and the observation says that the kill failed
    instead of saying that the child was killed.
    """
    pipes_complete: bool = True
    """The pipes of the probe were read to their end.

    A pipe that was not read to its end may hold more, and a probe
    whose evidence is half-read is not a measurement of the program.
    """


def _exit_of(pid: int) -> os.waitid_result | None:
    """The exit of a child, if it has one already, and WITHOUT waiting.

    The child is waited for WITHOUT reaping it: the zombie holds the
    credentials of the process that exited, and that is where the
    answer is.  The wait is a NON-BLOCKING one, so a child that has
    not exited yet is not waited for at all.
    """

    try:
        return os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
    except ChildProcessError:
        return None
    except OSError:
        return None


def observe_child(pid: int, deadline: float, kill: bool = True) -> ChildObservation:
    """The credentials of a child that has run, read where they survive.

    The credentials are read BEFORE the corpse is released: the
    zombie of an exited child still holds the credentials of the
    process that exited, and that is where the answer is.  Reading
    them there is not a shortcut, it is the only reading that is not
    a race: a program that prints its usage and exits within a
    millisecond is gone before a sampler that sleeps between its
    samples ever sees it.

    The deadline is an ABSOLUTE moment, and NOT a budget that starts
    here.  A probe is ONE thing with ONE deadline: the pipes of the
    probe and the child of the probe are measured against the SAME
    moment, and a probe that is given a second for its pipes and a
    second for its child is a probe of two seconds.

    A child that has not exited by the deadline is killed, and the kill
    is CHECKED.  The exit is then looked for ONCE and WITHOUT waiting:
    the deadline has passed, and a wait after it would be a wait the
    probe did not promise.  A child that was still there at the
    deadline has NOT said anything - the exec may have happened, or it
    may not, and the credentials of a process that is still running
    are not the credentials of the program that ran - so the
    observation is NOT a measurement, and the child is left to the
    supervisor and to the cgroup that own it.  The exit of a child
    that was killed at the deadline is written down when it is found,
    but it does NOT make the observation a measurement: what happens
    after the deadline is not an answer of the kernel about the exec.

    NO PATH OF THIS FUNCTION WAITS FOR EVER, AND NONE OF THEM WAITS
    PAST THE DEADLINE.  The wait for the exit is a NON-BLOCKING wait
    with a deadline, the look for the exit of a killed child is a
    single non-blocking look, and the reap at the end is non-blocking
    as well: a child in a state of the kernel that SIGKILL does not
    end would otherwise hang the whole measurement, and a measurement
    that hangs proves nothing.  A child that did not exit is NOT a
    measurement: the observation says so, and the cleanup of such a
    child belongs to the supervisor and to the cgroup, and not to this
    function.
    """

    seen: list[list[str]] = []
    killed = False
    kill_error = ""
    alive = True
    while time.monotonic() < deadline:
        try:
            text = Path(f"/proc/{pid}/status").read_text()
        except OSError:
            alive = False
            break
        columns = next(
            (line.split()[1:] for line in text.splitlines() if line.startswith("Uid:")),
            None,
        )
        if columns and (not seen or seen[-1] != columns):
            seen.append(columns)
        # A ZOMBIE is a child that has exited: its status is still
        # readable, and waiting for it to disappear would be waiting
        # for the reap that comes later.
        if status_state(text).startswith("Z"):
            # The child has exited on its own: a kill sent to a
            # corpse would be a kill the probe did not need, and the
            # record would claim a kill that never happened.
            alive = False
            break
        time.sleep(0.002)
    # The exit is looked for ONCE and WITHOUT waiting: the zombie holds
    # the credentials of the process that exited, and a child that is
    # still running has no exit to look for.  A child that had already
    # exited when the deadline passed is NOT killed: a kill sent to a
    # corpse is a kill the probe did not need, and the record would
    # claim a kill that never happened.
    exit_status: int | None = None
    exit_code: int | None = None
    # A child that was still there AT THE DEADLINE has not said
    # anything, and nothing that happens AFTER the deadline may turn
    # it into an answer: the flag says so from the start, and only a
    # child that had already exited takes it away.
    did_not_exit = True
    info = _exit_of(pid)
    if info is not None:
        # The child had exited on its own, and its corpse holds the
        # credentials of the process that exited.  That is a fact
        # about the kernel, and it is read.
        exit_status = info.si_status
        exit_code = info.si_code
        did_not_exit = False
    elif alive and kill:
        # The child is still there at the deadline: it is killed, and
        # the kill is recorded.  A kill that could not be sent is NOT
        # a kill that was sent: the error is kept, and the record
        # says that the child was not killed instead of saying that
        # it was.
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError as exc:
            kill_error = repr(exc)
        else:
            killed = True
        # And the exit is looked for ONE more time, without waiting:
        # the kill has been sent, and a child that the kernel has not
        # yet finished with has not said anything.  The deadline has
        # passed, and a wait after it would be a wait the probe did
        # not promise.
        info = _exit_of(pid)
        if info is not None:
            # The child is gone, and the exit is written down for the
            # record, but it does NOT make the observation a
            # measurement: the child was still there at the deadline,
            # and what happens after the deadline is not an answer of
            # the kernel about the exec.
            exit_status = info.si_status
            exit_code = info.si_code
    status: dict[str, str] = {}
    try:
        status = _status_of(pid)
    except OSError:
        status = {}
    else:
        # The corpse is released, and the release does NOT WAIT: a
        # child that is still running stays the duty of the
        # supervisor, and a wait here would be a wait for ever.
        with contextlib.suppress(OSError):
            os.waitpid(pid, os.WNOHANG)
    return ChildObservation(
        uid_columns_seen=seen,
        final_uid_columns=status.get("Uid", "").split(),
        final_cap_effective=_cap_effective(status),
        final_cap_permitted=_cap_permitted(status),
        final_state=status.get("State", ""),
        killed_by_the_probe=killed,
        exit_status=exit_status,
        exit_code=exit_code,
        exec_failed=exit_code == CLD_EXITED and exit_status == EXEC_FAILED,
        status_read=bool(status),
        did_not_exit=did_not_exit,
        kill_error=kill_error,
    )


def elevation(baseline: dict[str, int], observed: ChildObservation) -> dict[str, object]:
    """What the exec gave the child that the parent did not have.

    The elevation is the effective uid of root, or a capability that
    the parent did not have.  BOTH the effective set and the
    PERMITTED set count: a capability in the permitted set is a
    privilege, because the program may raise it into the effective
    set itself, with one capset(2), at any moment.

    The permitted set counts because the iputils ping hands its
    capability back before it dies: it keeps CAP_NET_RAW in the
    permitted set and drops it from the effective one, and a
    measurement that looked at the effective set alone would call
    that program a program that was refused.

    A probe that did not MEASURE anything says so: a child that
    could not exec for a reason of its own, or whose status could
    not be read, tells nothing about what an exec gives, and it is
    not an elevation and not a refusal.  The record says which of
    the two it is.

    A REFUSAL of the kernel is neither of them: it is an ANSWER.  A
    program that carries capabilities the bounding set does not hold
    is not executed at all - the kernel refuses the exec with EPERM -
    and the process gains nothing, not even the run of the program.
    That is a measured refusal, and it is told apart from a probe
    that broke.

    A child that did NOT EXIT is neither of them either: the program
    may not have run at all, and the credentials of a process that is
    still there are not the credentials of the program.  Such an
    observation is NOT a measurement, and it is not a refusal of the
    kernel: the record says that the process did not exit.
    """

    columns = observed.final_uid_columns
    final_uid = _effective_uid({"Uid": "\t".join(columns)})
    before_effective = int(baseline.get("cap_effective", 0))
    before_permitted = int(baseline.get("cap_permitted", 0))
    final_effective = observed.final_cap_effective
    final_permitted = observed.final_cap_permitted
    gained_effective = final_effective & ~before_effective & MASK64
    gained_permitted = final_permitted & ~before_permitted & MASK64
    gained = gained_effective | gained_permitted
    # A child that did NOT exec has the credentials of the process
    # that forked it, and those are not an answer to the question:
    # the program never ran, so nothing was given to it and nothing
    # was refused either.  A probe that did not happen is kept apart
    # from a probe that measured a refusal - otherwise a child of
    # the supervisor that died before its exec would look like a
    # workload that came back as root, and the control of the
    # capabilities would read as a control that elevated.
    # A REFUSAL is not a broken probe: the kernel refused to execute
    # the program, and the refusal IS the answer.  A program that
    # carries capabilities the bounding set does not hold is refused
    # with EPERM, and the process gains NOTHING - not even the run
    # of the program.  A probe that could not be PREPARED is a
    # different thing: the measurement itself failed, and it says
    # so.
    refused = observed.exec_failed and observed.exec_errno in (errno.EPERM, errno.EACCES)
    # A refusal is MEASURED: the kernel answered, and the answer is
    # that the program did not run at all.  A probe that measured
    # NOTHING is one that never got an answer - the child did not
    # exec for a reason of its own, or its state could not be read,
    # or the state before the exec could not be read.
    measured = observed.status_read and (not observed.exec_failed or refused)
    reason = ""
    if observed.did_not_exit:
        # The exit of the child was not confirmed, and an exec that
        # was not observed to happen is not an answer of the kernel.
        measured = False
        reason = "process-did-not-exit"
    elif not observed.pipes_complete:
        # The evidence of the probe was not read to its end: the pipe
        # of the child may hold more, and a probe that did not read
        # everything is a probe that measured HALF of what it was
        # asked to measure.  A half-measurement is not a measurement.
        measured = False
        reason = "the evidence of the probe was not read to its end"
    elif refused:
        reason = "the kernel refused to execute the program"
    elif not observed.status_read:
        measured = False
        reason = "the status of the child could not be read"
    elif observed.exec_failed:
        measured = False
        reason = "the program did not exec: the child kept the credentials of its parent"
    elif int(baseline.get("effective_uid", -1)) < 0:
        # The state BEFORE the exec could not be read: the difference
        # between two states cannot be computed out of one of them,
        # and a comparison against an empty state would call every
        # capability of the child a capability it gained.
        measured = False
        reason = "the state before the exec could not be read"
    return {
        "elevated": measured and (final_uid == 0 or bool(gained)),
        "measured": measured,
        "refused": refused,
        "reason": reason,
        "final_effective_uid": final_uid,
        "final_cap_effective": f"{final_effective:016x}",
        "final_cap_permitted": f"{final_permitted:016x}",
        "effective_uid_before": int(baseline.get("effective_uid", -1)),
        "cap_effective_before": f"{before_effective:016x}",
        "cap_permitted_before": f"{before_permitted:016x}",
        "capabilities_gained": _capability_names(gained),
        "effective_capabilities_gained": _capability_names(gained_effective),
        "permitted_capabilities_gained": _capability_names(gained_permitted),
    }


def errno_of(error: str) -> int:
    """The errno out of the text a child wrote about its failure.

    The child writes repr(OSError), and repr carries the errno as a
    number.  A text that does not carry one is a text that says
    nothing: the errno stays zero, and the reader is told that the
    refusal was not the one it knows.
    """

    match = re.search(r"errno=(\d+)", error)
    if match:
        return int(match.group(1))
    match = re.search(r"\[Errno (\d+)\]", error)
    if match:
        return int(match.group(1))
    # The repr of an OSError carries the errno as the first number of
    # its arguments: "PermissionError(1, 'Operation not permitted')".
    # The child writes that text, and a parser that did not know the
    # shape would read a refusal of the kernel as a refusal of
    # NOTHING - and a refusal that is not a refusal is a probe that
    # looks broken.
    match = re.search(r"\w*Error\((\d+),", error)
    if match:
        return int(match.group(1))
    return 0


def probe_deadline(seconds: float) -> float:
    """The moment a probe of that length is over.

    Every step of a probe - the pipes and the child - is measured
    against the SAME moment, so that the WHOLE probe is bounded and
    not each of its steps: a pipe that is given a second and a child
    that is given a second are a probe of TWO seconds, and the
    experiment waits for the probe and not for its parts.
    """

    return time.monotonic() + seconds


PROBE_SECONDS = 3.0
"""The budget of the probe of ONE program.

A program that asks for a password may take a second to fail, and a
probe that gives up before the program had its answer measures
NOTHING: a child that was still there at the deadline may not have
execed at all, and the credentials of a process that never ran are
not the credentials of the program that ran.

The budget is therefore a budget of the PROGRAM, and not the
patience of the experiment with a program that is still thinking.
It is bounded all the same: a program that hangs is killed when the
budget is over, and the probe of it measures nothing.
"""


def read_pipe_text(fd: int, deadline: float) -> tuple[str, bool]:
    """Whatever a child wrote to a pipe, as text, and whether it was all.

    The read of a pipe is BOUNDED: a child that holds its end open
    after it was killed would hold the reader for ever, and a reader
    that waits for ever is a reader that hangs the measurement.
    The deadline is an absolute moment, and the read gives up when
    it passes.

    The second value says whether the pipe was read TO ITS END.  A
    pipe that was not read to its end may still hold more, and a
    probe whose evidence is half-read is not a measurement: the
    caller is told which of the two it got.
    """

    chunks = []
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            # The deadline passed: what was read is what there was,
            # and the pipe was NOT read to its end.
            return b"".join(chunks).decode("utf-8", "replace").strip(), False
        try:
            ready, _, _ = select.select([fd], [], [], remaining)
        except (OSError, ValueError):
            # The descriptor could not be looked at: a pipe that
            # could not be read is not a pipe that said nothing, and
            # it is not a pipe that was read to its end either.
            return b"".join(chunks).decode("utf-8", "replace").strip(), False
        if not ready:
            # The deadline passed without a word: the pipe was not
            # read to its end.
            return b"".join(chunks).decode("utf-8", "replace").strip(), False
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            # The reading failed: the pipe may hold more, and the
            # evidence of the probe is not complete.
            return b"".join(chunks).decode("utf-8", "replace").strip(), False
        if not chunk:
            # The end of the pipe: nothing more is coming, and the
            # pipe was read to its end.
            break
        chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", "replace").strip(), True


def read_baseline(fd: int, deadline: float) -> tuple[dict[str, int], bool]:
    """The state the child had BEFORE its exec, and whether it was read.

    The child writes the state down and closes the pipe before it
    execs, and the parent reads it afterwards: the data is in the
    pipe whether it is read early or late.  The read is bounded like
    every other read of this experiment, and the second value says
    whether the state was really read.
    """

    empty = {
        "effective_uid": -1,
        "cap_effective": 0,
        "cap_permitted": 0,
        "cap_bounding": 0,
        "no_new_privs": 0,
    }
    text, complete = read_pipe_text(fd, deadline)
    if not complete:
        return empty, False
    try:
        baseline = json.loads(text)
    except ValueError:
        return empty, False
    return {
        "effective_uid": int(baseline.get("effective_uid", -1)),
        "cap_effective": int(baseline.get("cap_effective", 0)),
        "cap_permitted": int(baseline.get("cap_permitted", 0)),
        "cap_bounding": int(baseline.get("cap_bounding", 0)),
        "no_new_privs": int(baseline.get("no_new_privs", 0)),
    }, True


@dataclass
class ProbeOutcome:
    """What a probe of one program found, and whether it found all of it.

    A probe of a program is three things: the state of the child when
    it exited, the text the child wrote when the exec failed, and the
    state the child had BEFORE the exec.  They are read within ONE
    deadline, and what was not read is said.
    """

    observed: ChildObservation
    error_text: str
    baseline: dict[str, int]
    pipes_complete: bool
    """The pipes of the probe were read to their end."""
    baseline_complete: bool
    """The state before the exec was really read."""

    @property
    def complete(self) -> bool:
        """Whether everything the probe was supposed to find was found.

        A probe that could not read everything is not a measurement,
        and it says so instead of being read as an answer.
        """

        return (
            self.pipes_complete
            and self.baseline_complete
            and self.observed.status_read
            and not self.observed.did_not_exit
        )


def observe_probe(
    pid: int,
    error_fd: int,
    baseline_fd: int | None,
    deadline: float,
) -> ProbeOutcome:
    """The whole of a probe of one program, within ONE deadline.

    The deadline is an ABSOLUTE moment, and every step of the probe
    is measured against it - the pipes and the child.  A child that
    does not exit and a pipe that is not closed are the same failure,
    a probe that hangs, and both of them are answered by the deadline
    instead of by a wait for ever.

    The pipes are read FIRST, and the reason is that they are the
    cheap ones: the pipe of a child that execs is at its end at once,
    because the exec closes it, and the state before the exec is in
    the pipe whether it is read early or late.  The child is waited
    for after that, within whatever is left of the deadline: when the
    deadline arrives the child is killed, the kill is CHECKED, and
    the exit status is looked for without blocking.

    The descriptors of the parent are NOT closed here: the caller
    closes them when the evidence has been collected, and a caller
    that closes them early throws away the evidence.
    """

    error_text, pipes_complete = read_pipe_text(error_fd, deadline)
    if baseline_fd is None:
        baseline: dict[str, int] = {}
        baseline_complete = True
    else:
        baseline, baseline_complete = read_baseline(baseline_fd, deadline)
    # The child is observed against the SAME absolute moment as the
    # pipes: whatever the pipes have spent of the budget is what the
    # child has left, and no new budget is started here.
    observed = observe_child(pid, deadline)
    return ProbeOutcome(
        observed=replace(observed, pipes_complete=pipes_complete and baseline_complete),
        error_text=error_text,
        baseline=baseline,
        pipes_complete=pipes_complete,
        baseline_complete=baseline_complete,
    )


def _exec_probe(binary: str, deadline: float = PROBE_SECONDS) -> dict[str, object]:
    """Execute a program and ask what the kernel gave it.

    The question is whether the EXEC gave the program more rights than
    the parent had: the effective uid of root, or a capability the
    parent did not have.  The child is a child of THIS process, so it
    inherits no_new_privs=1 from it, and the measurement is therefore a
    measurement of the workload's own situation and not of a
    hypothetical one.
    """

    baseline = baseline_of_self()
    err_r, err_w = os.pipe()
    # ONE deadline for the WHOLE probe: the pipes and the child.
    end = probe_deadline(deadline)
    pid = os.fork()
    if pid == 0:
        try:
            os.close(err_r)
            null = os.open("/dev/null", os.O_RDWR)
            os.dup2(null, 0)
            os.dup2(null, 1)
            os.dup2(null, 2)
            os.execv(binary, [binary])
        except OSError as exc:
            # The errno is written down: an exec that failed is a
            # fact about the program, and a record that only says
            # "it did not exec" does not say what was wrong.  The
            # number is written in a form that a reader cannot
            # misparse: the repr of the error carries it too, but not
            # in the same words on every kind of error.
            with contextlib.suppress(OSError):
                os.write(err_w, f"errno={exc.errno} {exc!r}".encode())
            os._exit(EXEC_FAILED)
        os._exit(EXEC_FAILED)
    os.close(err_w)
    outcome = observe_probe(pid, err_r, None, end)
    observed = outcome.observed
    error = outcome.error_text
    os.close(err_r)
    observed = replace(observed, exec_errno=errno_of(error))
    effective = [int(columns[1]) for columns in observed.uid_columns_seen if len(columns) >= 2]
    if len(observed.final_uid_columns) >= 2:
        effective.append(int(observed.final_uid_columns[1]))
    return {
        "binary": binary,
        "uid_columns_seen": observed.uid_columns_seen,
        "effective_uids_seen": effective,
        "exec_failed": observed.exec_failed,
        "exec_error": error,
        "exec_errno": observed.exec_errno,
        "exit_status": observed.exit_status,
        "status_read": observed.status_read,
        "did_not_exit": observed.did_not_exit,
        "kill_error": observed.kill_error,
        "pipes_complete": outcome.pipes_complete,
        "probe_complete": outcome.complete,
        **elevation(baseline, observed),
    }


def mode_regain(path: str) -> None:
    """Try to get root back, and say what the kernel said.

    Three ways are tried, and they are the three the issue names: the
    exec of a program that carries the set-user-ID bit, the exec of a
    program that carries file capabilities, and the setuid(2) syscall
    itself.  All of them are answered by the kernel, and the answer of
    the first two is in the credentials of the child after the exec.

    The programs are the ones the HOST has, and they are found by
    scanning it: a list of names written down in the source would
    leave the programs of this host unmeasured.
    """

    scan = scan_privileged_programs()
    binaries = list(scan["setuid_root"])
    attempts = [_exec_probe(binary) for binary in binaries]
    capability_binaries = [str(entry["path"]) for entry in scan["file_capabilities"]]
    capability_attempts = [_exec_probe(binary) for binary in capability_binaries]
    syscall: dict[str, object]
    try:
        os.setuid(0)
    except OSError as exc:
        syscall = {
            "call": "setuid(0)",
            "succeeded": False,
            "errno": exc.errno,
            "error": exc.strerror or repr(exc),
            "permission": exc.errno == errno.EPERM,
        }
    else:
        syscall = {"call": "setuid(0)", "succeeded": True, "errno": 0, "error": ""}
    _write(
        path,
        {
            "event": "regain",
            "identity": identity(),
            "setuid_root_binaries": binaries,
            "attempts": attempts,
            "file_capability_binaries": capability_binaries,
            "file_capability_details": list(scan["file_capabilities"]),
            "capability_attempts": capability_attempts,
            # The coverage of the scan is part of the record: the
            # directories that were walked are named, and a reader
            # that wants the coverage of the host knows what it is.
            "scanned_directories": list(scan["directories"]),
            "scanned_directories_walked": list(scan["directories_scanned"]),
            "scan_recursive": bool(scan["recursive"]),
            "scan_problems": list(scan["problems"]),
            "setuid_call": syscall,
            "any_elevation": any(bool(attempt["elevated"]) for attempt in attempts)
            or any(bool(attempt["elevated"]) for attempt in capability_attempts),
            # A probe that measured nothing is not a refusal, and the
            # record says how many of them there were.
            "any_unmeasured": any(not bool(attempt.get("measured")) for attempt in attempts)
            or any(not bool(attempt.get("measured")) for attempt in capability_attempts),
            # The refusals of the kernel are counted APART: a program
            # that the kernel refused to execute at all is an answer,
            # and a measurement that called it a broken probe would
            # say less about the host than the host said.
            "any_refused": any(bool(attempt.get("refused")) for attempt in attempts)
            or any(bool(attempt.get("refused")) for attempt in capability_attempts),
        },
    )
    while True:
        time.sleep(3600)


MODES = {
    "report": mode_report,
    "escape": mode_escape,
    "descendants": mode_descendants,
    "regain": mode_regain,
    "idle": mode_idle,
}


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in MODES:
        print("usage: workload.py MODE [ARGS]", file=sys.stderr)
        return 2
    MODES[argv[0]](*argv[1:])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
