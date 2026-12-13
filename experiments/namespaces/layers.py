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
import ctypes
import json
import os
import pwd
import shutil
import socket
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

ENTER_ORDER = ("user", "mount", "pid", "net", "ipc", "uts")
"""The order the layers are entered in.

The user namespace is FIRST: on an unprivileged host it is the thing that
gives the process the capability to create the others.  The PID namespace
is entered before the fork that runs the workload, because a PID namespace
applies to the CHILDREN of the process that unshared it.
"""

CLONE = {
    "user": os.CLONE_NEWUSER,
    "mount": os.CLONE_NEWNS,
    "pid": os.CLONE_NEWPID,
    "net": os.CLONE_NEWNET,
    "ipc": os.CLONE_NEWIPC,
    "uts": os.CLONE_NEWUTS,
}

NS_FILE = {
    "user": "user",
    "mount": "mnt",
    "pid": "pid",
    "net": "net",
    "ipc": "ipc",
    "uts": "uts",
}

MS_BIND = 4096
MS_REMOUNT = 32
MS_RDONLY = 1
MS_REC = 16384
MS_PRIVATE = 1 << 18
"""mount(2): the flags of a private mount, recursively.

A mount namespace whose root is SHARED propagates its mounts BACK to the
host: the setup order is `mount --make-rprivate /` BEFORE anything is
mounted, and the experiment measures the propagation it inherits instead of
assuming it.
"""

PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2
SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_KILL_PROCESS = 0x80000000
AUDIT_ARCH_X86_64 = 0xC000003E
"""The architecture id `seccomp_data.arch` carries for native x86-64.

The deny filter compares it before the syscall number: a 32-bit binary on an
x86-64 kernel runs under another ABI with other numbers, and a filter that
only read the number would let it through.
"""


class LayerUnavailable(Exception):
    """The host will not give this layer, and the reason is the message."""


class LayerBroken(Exception):
    """The layer was entered and cannot be used."""


def libc() -> ctypes.CDLL:
    handle = ctypes.CDLL(None, use_errno=True)
    handle.mount.restype = ctypes.c_int
    handle.umount2.restype = ctypes.c_int
    handle.prctl.restype = ctypes.c_int
    handle.sethostname.restype = ctypes.c_int
    return handle


def ns_inodes(prefix: str = "/proc/self/ns") -> dict[str, str]:
    """The inode of every namespace of a process, by name.

    The inode is the IDENTITY of a namespace and not its path: a process
    that shares a namespace with another one has the same inode, and a
    process in a new namespace has a new one.  The comparison of two
    inodes is the whole measurement of "is this layer on or off".
    """

    found: dict[str, str | None] = {}
    try:
        entries = sorted(os.listdir(prefix))
    except OSError as exc:
        # A missing namespace directory is not "no namespaces": it is an
        # unknown measurement, and the caller must not treat it as success.
        found["_error"] = f"cannot list {prefix}: {exc}"
        return found
    for name in entries:
        try:
            found[name] = os.readlink(f"{prefix}/{name}")
        except OSError as exc:
            found[name] = None
            found[f"{name}_error"] = str(exc)
    return found


def inode(value: str | None) -> str | None:
    """The inode NUMBER of a namespace value, without its `name:` prefix.

    `/proc/self/ns/net` reads back as `net:[4026531833]` and a listing of a
    namespace inside another process as `[4026531833]`: the two name the same
    namespace, and comparing the raw strings would call every one of them
    changed.  One place does the stripping, so no scenario compares them
    wrongly.
    """

    if value is None:
        return None
    return value.partition(":")[2] if ":" in value else value


def _subid(path: str) -> tuple[int, int] | None:
    """The subordinate id range the host gives this user, if it gives one."""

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


class ProbeCrashed(Exception):
    """The probe child died without saying what it measured.

    It is NOT a "the host does not have it" answer: a child that was killed
    by a signal, or that exited without writing, proved nothing about the
    kernel - and reading its silence as "unavailable" would turn a broken
    measurement into a successful skip.
    """


def _probe(action) -> tuple[int | None, int | None]:
    """Run `action` in a child, and return (payload, errno) it reported.

    The child writes either `E<errno>` (the kernel refused the operation) or
    `K<ok>` (it succeeded), and the PARENT checks the child's EXIT STATUS
    before it reads the pipe: a child that died of a signal, or that exited
    without writing, has an answer that is not a measurement, and it is a
    `ProbeCrashed` rather than an implied refusal.

    The operation runs in a CHILD because a namespace cannot be undone: a
    probe that unshared in the experiment process would take it with it.
    """

    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:  # pragma: no cover - the child never returns
        os.close(read_fd)
        try:
            try:
                action()
            except OSError as exc:
                os.write(write_fd, f"E{exc.errno}".encode())
            except BaseException as exc:  # a crash is reported, not hidden
                os.write(write_fd, f"X{type(exc).__name__}:{exc}".encode())
            else:
                os.write(write_fd, b"K")
        finally:
            os.close(write_fd)
            os._exit(0)
    os.close(write_fd)
    chunks = []
    import select
    deadline = time.monotonic() + 10.0
    timed_out = False
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
            break
        ready, _, _ = select.select([read_fd], [], [], remaining)
        if not ready:
            timed_out = True
            break
        chunk = os.read(read_fd, 4096)
        if not chunk:
            break
        chunks.append(chunk)
    os.close(read_fd)
    if timed_out:
        try:
            os.kill(pid, 9)
        except ProcessLookupError:
            pass
        _waited, status = os.waitpid(pid, 0)
        raise ProbeCrashed("the probe child did not finish within 10s")
    _waited, status = os.waitpid(pid, 0)
    answer = b"".join(chunks).decode(errors="replace")
    if os.WIFSIGNALED(status):
        raise ProbeCrashed(f"the probe child was killed by signal {os.WTERMSIG(status)}")
    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        raise ProbeCrashed(f"the probe child exited abnormally ({status}): {answer!r}")
    if not answer:
        # An empty pipe is not an answer: the child exited without writing,
        # which says nothing about the kernel.
        raise ProbeCrashed("the probe child wrote nothing: the measurement is empty")
    if answer.startswith("E"):
        return None, int(answer[1:])
    if answer.startswith("K"):
        return 0, None
    raise ProbeCrashed(f"the probe child reported an exception: {answer[1:]}")


def _can_unshare(flag: int) -> tuple[bool, str, int | None]:
    """Whether this host gives this process a namespace, measured by doing it.

    The refusal keeps the kernel's ERRNO (as a number, not only in the
    message), and a probe that crashed is not a refusal: it is raised as
    `ProbeCrashed`, because "the child died" is not evidence that the
    namespace is unavailable.
    """

    _ok, err = _probe(lambda: os.unshare(flag))
    if err is None:
        return True, "", None
    return False, f"unshare was refused ({os.strerror(err)})", err


def _after_no_new_privs(flag: int) -> dict:
    """Whether a namespace can still be made AFTER `no_new_privs` and a drop.

    This probe measures ONLY the effect of `no_new_privs` (plus a user
    namespace, which is how an unprivileged process can create the others).
    It does NOT drop supplementary groups, UID/GID, capabilities or perform
    FD hygiene: those belong to the credential baseline of #14 and are not
    exercised here.  Do not read its result as a measurement of the full
    #14 baseline.

    It does NOT measure the root Supervisor: with root there is no user
    namespace needed, and that is a different model.
    """

    def enter() -> None:
        handle = libc()
        if handle.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
        os.unshare(os.CLONE_NEWUSER)
        os.unshare(flag)

    _ok, err = _probe(enter)
    return {
        "available": err is None,
        "errno": err,
        "reason": "" if err is None else f"after no_new_privs: {os.strerror(err)}",
    }


def _can_seccomp() -> tuple[bool, str, int | None]:
    """Whether a seccomp filter can be installed here, measured by doing it."""

    def install() -> None:
        handle = libc()
        if handle.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
        program = _bpf([(0x06, 0, 0, SECCOMP_RET_ALLOW)])
        if _install(program) != 0:
            raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))

    _ok, err = _probe(install)
    if err is None:
        return True, "", None
    return False, f"a seccomp filter was refused ({os.strerror(err)})", err


def _bpf(instructions: list[tuple[int, int, int, int]]) -> bytes:
    """Assemble a classic BPF program from (code, jt, jf, k) tuples."""

    return b"".join(struct.pack("HBBI", *instruction) for instruction in instructions)


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def _install(program: bytes) -> int:
    """Install a BPF program as a seccomp filter, and return the prctl answer."""

    handle = libc()
    buffer = ctypes.create_string_buffer(program)
    sock_fprog = _SockFprog(len(program) // 8, ctypes.cast(buffer, ctypes.c_void_p))
    return handle.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(sock_fprog), 0, 0)


@dataclass
class Answer:
    """One measured capability: whether it is available, the errno, the reason.

    The errno is kept as a NUMBER beside the prose, so that a reader of the
    record can assert on the kernel's answer instead of parsing a message -
    and `None` means the capability is available (or that no errno was
    involved), never "unknown, assume unavailable".
    """

    available: bool
    errno: int | None
    reason: str

    def record(self) -> dict:
        return {"available": self.available, "errno": self.errno, "reason": self.reason}


@dataclass
class Host:
    """What this host is, what it gives, and the reason it may not give it."""

    kernel: str
    uid: int
    gid: int
    namespaces: dict[str, str]
    userns: bool
    userns_reason: str
    layers: dict[str, Answer]
    direct: dict[str, Answer]
    after_no_new_privs: dict[str, dict]
    subuid: tuple[int, int] | None
    subgid: tuple[int, int] | None
    mappers: bool
    bwrap: str | None
    seccomp: bool
    seccomp_reason: str
    lsm: list[str]
    selinux: str
    apparmor: str

    def record(self) -> dict:
        return {
            "kernel": self.kernel,
            "uid": self.uid,
            "gid": self.gid,
            "host_namespaces": dict(self.namespaces),
            "unprivileged_userns": self.userns,
            "userns_reason": self.userns_reason,
            "layers": {name: answer.record() for name, answer in self.layers.items()},
            "layers_direct": {name: answer.record() for name, answer in self.direct.items()},
            "layers_after_no_new_privs": self.after_no_new_privs,
            "subuid": list(self.subuid) if self.subuid else None,
            "subgid": list(self.subgid) if self.subgid else None,
            "newuidmap": self.mappers,
            "bwrap": self.bwrap,
            "seccomp": self.seccomp,
            "seccomp_reason": self.seccomp_reason,
            "lsm": self.lsm,
            "selinux": self.selinux,
            "apparmor": self.apparmor,
        }


def _selinux() -> str:
    try:
        enforce = Path("/sys/fs/selinux/enforce").read_text().strip()
    except OSError:
        return "absent"
    if enforce == "1":
        return "enforcing"
    if enforce == "0":
        return "permissive"
    return f"unknown({enforce!r})"


def _apparmor() -> str:
    try:
        enabled = Path("/sys/module/apparmor/parameters/enabled").read_text().strip()
    except OSError:
        return "absent"
    return "enabled" if enabled.upper().startswith("Y") else "disabled"


def _lsm() -> list[str]:
    try:
        return Path("/sys/kernel/security/lsm").read_text().strip().split(",")
    except OSError:
        return []


def detect() -> Host:
    """What this host is, and what each layer needs from it.

    The prerequisites are MEASURED and not assumed: a layer is "available"
    when a child of this process could actually create its namespace, and
    the reason it is not - with the kernel's errno - is kept for the report.

    BOTH ways are measured for every layer - directly, and inside a user
    namespace - and the two are reported apart: a host that can create a
    namespace directly is not the same host as one that only can inside a
    user namespace, and treating the second as the first would describe the
    wrong privilege model.  `layers` is the way the experiment will use (the
    direct one when it works), `direct` is the direct answer on its own.

    A probe that CRASHED is not caught here: it is a broken measurement and
    it propagates, because a host that cannot run the probe has not been
    shown to lack the namespace.
    """

    userns_ok, userns_reason, userns_errno = _can_unshare(os.CLONE_NEWUSER)
    layers: dict[str, Answer] = {}
    direct: dict[str, Answer] = {}
    for name in ENTER_ORDER:
        if name == "user":
            answer = Answer(userns_ok, userns_errno, userns_reason)
            layers[name] = answer
            direct[name] = answer
            continue
        direct_ok, direct_why, direct_errno = _can_unshare(CLONE[name])
        direct[name] = Answer(direct_ok, direct_errno, direct_why)
        if direct_ok:
            layers[name] = Answer(True, None, "")
        elif userns_ok:
            # Not directly, but inside a user namespace.  The measurement is
            # still by DOING: a child that unshares the user namespace first
            # and then the layer.
            ok, why, err = _can_unshare_in_userns(CLONE[name])
            layers[name] = Answer(ok, err, why)
        else:
            layers[name] = direct[name]
    seccomp_ok, seccomp_reason, _seccomp_errno = _can_seccomp()
    after_no_new_privs = {
        name: _after_no_new_privs(CLONE[name]) for name in ENTER_ORDER if name != "user"
    }
    return Host(
        kernel=os.uname().release,
        uid=os.getuid(),
        gid=os.getgid(),
        namespaces=ns_inodes(),
        userns=userns_ok,
        userns_reason=userns_reason,
        layers=layers,
        direct=direct,
        after_no_new_privs=after_no_new_privs,
        subuid=_subid("/etc/subuid"),
        subgid=_subid("/etc/subgid"),
        mappers=bool(shutil.which("newuidmap") and shutil.which("newgidmap")),
        bwrap=shutil.which("bwrap"),
        seccomp=seccomp_ok,
        seccomp_reason=seccomp_reason,
        lsm=_lsm(),
        selinux=_selinux(),
        apparmor=_apparmor(),
    )


def _can_unshare_in_userns(flag: int) -> tuple[bool, str, int | None]:
    """Whether a layer can be entered inside a user namespace, by doing it.

    The two unshares are measured as one child, and the errno is the one of
    whichever of them was refused - kept as a number, not collapsed to "it
    failed".
    """

    def enter() -> None:
        os.unshare(os.CLONE_NEWUSER)
        os.unshare(flag)

    _ok, err = _probe(enter)
    if err is None:
        return True, "", None
    return False, f"unshare inside a user namespace was refused ({os.strerror(err)})", err


@dataclass
class Profile:
    """A named set of layers, and the mapping the user namespace gets.

    There is no default layer: an empty profile is the host's own
    namespaces, and a profile names every layer it wants.  That is the
    property the issue asks for - a profile can omit a layer without the
    backend enabling it.
    """

    layers: tuple[str, ...] = ()
    uid_map: str = "single"  # "single" or "range"
    seccomp: str | None = None  # None, "allow", "deny", "invalid"

    def __post_init__(self) -> None:
        unknown = [layer for layer in self.layers if layer not in CLONE]
        if unknown:
            raise ValueError(f"unknown layers: {unknown}")
        if self.uid_map not in ("single", "range"):
            raise ValueError(f"unknown uid_map: {self.uid_map!r}")
        if self.seccomp not in (None, "allow", "deny", "deny-fork", "invalid"):
            raise ValueError(f"unknown seccomp profile: {self.seccomp!r}")
        if self.uid_map == "range" and "user" not in self.layers:
            raise ValueError("a uid range needs a user namespace")

    def record(self) -> dict:
        return {"layers": list(self.layers), "uid_map": self.uid_map, "seccomp": self.seccomp}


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
    temporary = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(report))
    os.replace(temporary, target)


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
    go_read, go_write = os.pipe()
    pid = os.fork()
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
    os.close(up_write)
    os.close(go_read)
    if "user" in profile.layers:
        os.read(up_read, 1)
        os.close(up_read)
        try:
            _map_user_namespace(pid, profile.uid_map)
        except (LayerUnavailable, LayerBroken, OSError, subprocess.TimeoutExpired) as exc:
            os.write(2, f"the map was not written: {exc}\n".encode())
            # The child is blocked on the handshake: the pipe is closed so it
            # may leave, and it is stopped and REAPED whatever it does - a
            # child that stays is a corpse of this process and a leaked pipe.
            # The wait is BOUNDED: a blocking waitpid after the kill would be a
            # wait without a deadline on a child a signal may not end.
            os.close(go_write)
            reap(pid)
            raise
        try:
            os.write(go_write, b"G")
        except OSError as exc:
            # The child left between the handshake and the release: there is
            # nobody to wait for the release, and the child is still OURS - a
            # child that is not reaped is a corpse of this process.  So it is
            # reaped (bounded) before the error travels, and the descriptors
            # are closed whatever happens.
            os.close(go_write)
            reap(pid)
            raise LayerBroken(f"the profile was not released to the child: {exc}") from exc
    else:
        os.close(up_read)
    os.close(go_write)
    return pid


def reap(pid: int, timeout: float = 10.0) -> str:
    """Wait for a child, bounded, and say what happened: REAPED/GONE/TIMED OUT.

    The wait is bounded on both sides: a child that does not end within the
    timeout is killed, and the kill is followed by another BOUNDED wait - a
    blocking `waitpid` after the kill would be a wait without a deadline
    again, on a child that a signal may not end (an uninterruptible sleep
    of the kernel).  A child that is still there after both is TIMED OUT
    and not cleaned up.
    """

    deadline = time.monotonic() + timeout
    while True:
        try:
            waited, _status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return "GONE"
        if waited == pid:
            return "REAPED"
        if time.monotonic() >= deadline:
            break
        time.sleep(0.01)
    with contextlib.suppress(OSError):
        os.kill(pid, 9)
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            waited, _status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return "GONE"
        if waited == pid:
            return "REAPED"
        time.sleep(0.01)
    return "TIMED OUT"


def set_lo_up() -> dict:
    """Bring the loopback interface up, and say what the kernel did.

    The flags of `lo` are read, `IFF_UP` is set on top of them, and the flags
    are read back: a write of the flags that are already there changes
    nothing, and the up interface is the one with `IFF_UP` in its flags after
    the write - not the one whose ioctl returned zero.
    """

    import fcntl

    flags_before = _lo_flags()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        request = struct.pack("16sH", b"lo", flags_before | IFF_UP) + b"\x00" * 22
        try:
            fcntl.ioctl(sock, 0x8914, request)  # SIOCSIFFLAGS
        except OSError as exc:
            return {"before": flags_before, "up": False, "errno": exc.errno, "error": exc.strerror}
        after = _lo_flags()
        return {"before": flags_before, "after": after, "up": bool(after & IFF_UP)}
    finally:
        sock.close()


IFF_UP = 0x1
IFF_LOOPBACK = 0x8


def _lo_flags() -> int:
    import fcntl

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        request = struct.pack("16sH", b"lo", 0) + b"\x00" * 22
        answer = fcntl.ioctl(sock, 0x8913, request)  # SIOCGIFFLAGS
        return struct.unpack("16sH", answer[:18])[1]
    finally:
        sock.close()


def egress_probe(address: tuple[str, int] = ("8.8.8.8", 53)) -> dict:
    """Whether a datagram socket could be connected, and why not.

    A UDP connect sends nothing: it asks the routing table.  That is the
    difference between "an empty namespace" and "an enforced deny policy":
    an empty namespace has no route, and a namespace that can still join
    the host's would route.
    """

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(address)
        return {"connected": True, "address": list(address)}
    except OSError as exc:
        return {
            "connected": False,
            "address": list(address),
            "errno": exc.errno,
            "error": exc.strerror,
        }
    finally:
        sock.close()


def loopback_probe() -> dict:
    """Whether the loopback interface actually carries traffic.

    The interface being listed and being UP are two facts, and neither of
    them is "the loopback works".  A listener on 127.0.0.1 is made and a
    client connects to it: with `lo` DOWN the connect fails, with it UP it
    succeeds - and that is the behaviour, not the flag.
    """

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        address = server.getsockname()
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            client.settimeout(2)
            client.connect(address)
            return {"connected": True, "address": list(address)}
        except OSError as exc:
            return {
                "connected": False,
                "address": list(address),
                "errno": exc.errno,
                "error": exc.strerror,
            }
        finally:
            client.close()
    finally:
        server.close()


def interfaces() -> list[str]:
    """The network interfaces of THIS process, as the socket layer names them.

    `/sys/class/net` is NOT used on purpose: sysfs is a mount of the host
    and it keeps showing the host's interfaces inside a new network
    namespace unless it is remounted, so a listing of it would say that an
    empty namespace still has every interface of the host.  The kernel's
    own answer about this process is `if_nameindex(3)`.
    """

    try:
        return sorted(name for _index, name in socket.if_nameindex())
    except OSError:
        return []


def mountinfo() -> list[dict]:
    """The mount table of this process, parsed enough to read propagation.

    Each row says the mount point and the PROPAGATION fields of the entry:
    `shared:N`, `master:N` and `propagate_from:N` are the optional fields
    between the mount options and the separator, and an entry with none of
    them is private.
    """

    rows: list[dict] = []
    try:
        lines = Path("/proc/self/mountinfo").read_text().splitlines()
    except OSError:
        return rows
    for line in lines:
        left, _, right = line.partition(" - ")
        fields = left.split()
        if len(fields) < 6:
            continue
        optional = fields[6:]
        propagation = [
            field
            for field in optional
            if field.split(":")[0] in ("shared", "master", "propagate_from", "unbindable")
        ]
        rows.append(
            {
                "mount_point": fields[4],
                "propagation": propagation,
                "fstype": right.split()[0] if right else "",
                "options": fields[5],
            }
        )
    return rows


def mount(
    source: str | None, target: str, fstype: str | None, flags: int, data: str | None = None
) -> None:
    """mount(2), with the errno raised as an OSError."""

    handle = libc()
    result = handle.mount(
        source.encode() if source else None,
        target.encode(),
        fstype.encode() if fstype else None,
        flags,
        data.encode() if data else None,
    )
    if result != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def make_root_private() -> None:
    """Make the mount namespace's root private, recursively.

    This is the FIRST thing a mount namespace does, or a mount made in it
    can propagate back to the host's shared mount.
    """

    mount(None, "/", None, MS_REC | MS_PRIVATE)


def sethostname(name: str) -> None:
    handle = libc()
    if handle.sethostname(name.encode(), len(name)) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def shmget(size: int = 4096) -> int:
    """Create a System V shared memory segment in this IPC namespace."""

    handle = libc()
    handle.shmget.restype = ctypes.c_int
    identifier = handle.shmget(0, ctypes.c_size_t(size), 0o1000 | 0o600)
    if identifier < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return identifier


def sysvipc(kind: str = "shm") -> list[str]:
    try:
        lines = Path(f"/proc/sysvipc/{kind}").read_text().splitlines()
    except OSError:
        return []
    return lines[1:] if lines else []


def lsm_label() -> str:
    try:
        return Path("/proc/self/attr/current").read_text().strip()
    except OSError as exc:
        return f"<unreadable: {exc}>"


class SeccompRefused(Exception):
    """A seccomp filter that was asked for could not be installed.

    It carries the errno of the kernel, so that the report can say WHY the
    profile was refused - and it is an exception and not a silent skip:
    a profile that cannot be installed fails CLOSED.
    """

    def __init__(self, errno: int, message: str) -> None:
        super().__init__(message)
        self.errno = errno


class SeccompCompileError(Exception):
    """The filter could not be BUILT - a mistake of the program, not the kernel.

    It is kept apart from `SeccompRefused`, which is the kernel saying no to
    a well-formed filter: a program the experiment cannot assemble and a
    filter the kernel will not accept are two different failures, and
    reporting either as the other would hide which one happened.
    """


def compile_seccomp(profile: str) -> bytes:
    """The BPF program a profile names, assembled - NOT installed.

    The compilation is a separate step from the installation so that a
    program the experiment cannot build is told apart from a filter the
    kernel refuses: `invalid` here is a WELL-FORMED program with an opcode
    the kernel does not know, so its refusal is the kernel's and not ours.
    """

    if profile == "allow":
        return _bpf([(0x06, 0, 0, SECCOMP_RET_ALLOW)])
    if profile == "deny":
        denied = (SYS_mount, SYS_unshare)
    elif profile == "deny-fork":
        # A syscall the WORKFLOW needs: fork is `clone` on x86_64, and a
        # filter that denies it must BREAK the workflow - that is how the
        # workflow probe is shown to detect a breakage and not to pass always.
        denied = (SYS_clone,)
    else:
        denied = None
    if denied is not None:
        # The ARCHITECTURE is checked first: a filter that only reads the
        # syscall number would let a process of another ABI (a 32-bit binary
        # on an x86-64 kernel) through, because its numbers are different.
        # Any architecture but the native one is killed, not filtered.
        instructions: list[tuple[int, int, int, int]] = [
            (0x20, 0, 0, 4),  # ld arch
            (0x15, 1, 0, AUDIT_ARCH_X86_64),  # jeq arch, skip the kill
            (0x06, 0, 0, SECCOMP_RET_KILL_PROCESS),  # ret KILL
            (0x20, 0, 0, 0),  # ld nr
        ]
        for number in denied:
            instructions.append((0x15, 0, 1, number))  # jeq nr, skip ret
            instructions.append((0x06, 0, 0, SECCOMP_RET_ERRNO | 1))  # ret EPERM
        instructions.append((0x06, 0, 0, SECCOMP_RET_ALLOW))
        return _bpf(instructions)
    if profile == "invalid":
        return _bpf([(0xFF, 0, 0, 0)])  # an opcode the kernel does not know
    raise SeccompCompileError(f"unknown seccomp profile: {profile!r}")


def install_seccomp(profile: str) -> int:
    """Install the seccomp filter a profile names, and return the prctl answer.

    The profiles are the PoC of the layer and not a policy: "allow" is a
    filter that permits everything, "deny" refuses `mount` and `unshare`
    with EPERM and permits everything else, and "invalid" is a program the
    kernel cannot install - the FAIL CLOSED case.

    `no_new_privs=1` is set first, and it is what a filter needs: a process
    that may gain privileges through an exec may not install one.  It is a
    property of the process, not a layer, and it is the baseline of #14.
    """

    handle = libc()
    if handle.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        raise SeccompRefused(err, f"no_new_privs was refused: {os.strerror(err)}")
    program = compile_seccomp(profile)
    answer = _install(program)
    if answer != 0:
        err = ctypes.get_errno()
        raise SeccompRefused(err, f"the filter was refused: {os.strerror(err)}")
    return answer


SYS_mount = 165
SYS_unshare = 272
SYS_clone = 56
"""The syscall numbers of x86_64, which is the architecture this experiment supports.

The deny filter names them, and a seccomp filter is per-architecture: on
another architecture the numbers would name other calls, so the experiment
says which architecture it is written for instead of pretending to be
portable.  The numbers are only used under `seccomp_supported()`, which
refuses another architecture before a filter is installed.
"""

SECCOMP_ARCH = "x86_64"


def seccomp_supported() -> tuple[bool, str]:
    """Whether this architecture is the one the seccomp numbers are written for.

    The syscall numbers of the deny filter are x86_64 numbers, and a filter
    built from them on another architecture would install and then deny the
    WRONG calls - a measurement that says "denied" about a call nobody asked
    about.  So the seccomp scenario is refused on another architecture
    instead of being measured wrongly.
    """

    machine = os.uname().machine
    if machine == SECCOMP_ARCH:
        return True, ""
    return False, f"the seccomp filter is written for {SECCOMP_ARCH}, not {machine}"
