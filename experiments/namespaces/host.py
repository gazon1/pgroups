"""Host capability detection for the namespace experiment.

This module answers "what does this host/kernel/process model provide?"
It measures by doing real operations in child probes, not by parsing
platform claims.
"""

from __future__ import annotations

import ctypes
import json
import os
import pwd
import select
import shutil
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

ENTER_ORDER = ("user", "mount", "pid", "net", "ipc", "uts")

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

PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2
SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_KILL_PROCESS = 0x80000000
AUDIT_ARCH_X86_64 = 0xC000003E


class LayerUnavailable(Exception):
    """The host will not give this layer, and the reason is the message."""


class ProbeCrashed(Exception):
    """The probe child died without saying what it measured."""


def libc() -> ctypes.CDLL:
    handle = ctypes.CDLL(None, use_errno=True)
    handle.mount.restype = ctypes.c_int
    handle.umount2.restype = ctypes.c_int
    handle.prctl.restype = ctypes.c_int
    handle.sethostname.restype = ctypes.c_int
    return handle


def ns_inodes(prefix: str = "/proc/self/ns") -> dict[str, str]:
    """The inode of every namespace of a process, by name.

    A read error is not "namespace absent" and not "namespace unchanged".
    Missing/unreadable entries are raised so callers can fail the measurement
    instead of comparing fake values.
    """

    found: dict[str, str] = {}
    errors: dict[str, str] = {}
    try:
        entries = sorted(os.listdir(prefix))
    except OSError as exc:
        raise OSError(f"cannot list {prefix}: {exc}") from exc
    for name in entries:
        path = f"{prefix}/{name}"
        try:
            found[name] = os.readlink(path)
        except OSError as exc:
            errors[name] = f"{exc.__class__.__name__}: {exc}"
    if errors:
        found["_errors"] = json.dumps(errors, sort_keys=True)
        raise OSError(f"cannot read namespace inodes in {prefix}: {errors}")
    return found


def inode(value: str | None) -> str | None:
    """The inode number of a namespace value, without its `name:` prefix."""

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


def _probe(action) -> tuple[int | None, int | None]:
    """Run `action` in a child, and return (payload, errno) it reported."""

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
        raise ProbeCrashed("the probe child wrote nothing: the measurement is empty")
    if answer.startswith("E"):
        return None, int(answer[1:])
    if answer.startswith("K"):
        return 0, None
    raise ProbeCrashed(f"the probe child reported an exception: {answer[1:]}")


def _can_unshare(flag: int) -> tuple[bool, str, int | None]:
    _ok, err = _probe(lambda: os.unshare(flag))
    if err is None:
        return True, "", None
    return False, f"unshare was refused ({os.strerror(err)})", err


def _can_unshare_in_userns(flag: int) -> tuple[bool, str, int | None]:
    def enter() -> None:
        os.unshare(os.CLONE_NEWUSER)
        os.unshare(flag)

    _ok, err = _probe(enter)
    if err is None:
        return True, "", None
    return False, f"unshare inside a user namespace was refused ({os.strerror(err)})", err


def _after_no_new_privs(flag: int) -> dict:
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


def _bpf(instructions: list[tuple[int, int, int, int]]) -> bytes:
    return b"".join(struct.pack("HBBI", *instruction) for instruction in instructions)


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def _install_bpf(program: bytes) -> int:
    """Legacy BPF installer used only by the old research probe.

    Production direction is libseccomp via experiments.namespaces.seccomp.
    """
    handle = libc()
    buffer = ctypes.create_string_buffer(program)
    sock_fprog = _SockFprog(len(program) // 8, ctypes.cast(buffer, ctypes.c_void_p))
    return handle.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(sock_fprog), 0, 0)


class SeccompRefused(Exception):
    """A seccomp filter that was asked for could not be installed."""

    def __init__(self, errno_value: int, message: str) -> None:
        super().__init__(message)
        self.errno = errno_value


class SeccompCompileError(Exception):
    """The filter could not be built - a program bug, not a kernel refusal."""


SECCOMP_ARCH = "x86_64"
AUDIT_ARCH = {
    "x86_64": 0xC000003E,
    "aarch64": 0xC00000B7,
}


def seccomp_supported() -> tuple[bool, str]:
    machine = os.uname().machine
    if machine not in AUDIT_ARCH:
        return False, f"the seccomp filter is not written for {machine}"
    return True, ""


def libseccomp_available() -> bool:
    return shutil.which("scmp_sys_resolver") is not None or Path("/usr/lib64/libseccomp.so.2").exists() or Path("/lib64/libseccomp.so.2").exists() or Path("/usr/lib/x86_64-linux-gnu/libseccomp.so.2").exists()


def _resolve_syscall(name: str) -> int:
    """Resolve a syscall name using libseccomp's resolver tool."""

    resolver = shutil.which("scmp_sys_resolver")
    if not resolver:
        raise SeccompCompileError("scmp_sys_resolver (libseccomp tool) is not available")
    done = subprocess.run([resolver, name], capture_output=True, text=True, timeout=10)
    if done.returncode != 0:
        raise SeccompCompileError(f"cannot resolve syscall {name!r}: {done.stderr.strip() or done.stdout.strip()}")
    try:
        return int(done.stdout.strip())
    except ValueError as exc:
        raise SeccompCompileError(f"invalid syscall number for {name!r}: {done.stdout!r}") from exc


def compile_seccomp(profile: str) -> bytes:
    """Build a classic BPF seccomp program.

    The syscall numbers are resolved through libseccomp's tooling, not
    hardcoded. This keeps the research probe honest about the target
    architecture while avoiding a hand-maintained syscall table.

    Profiles:
    - allow: allow all syscalls
    - deny: return EPERM for mount/unshare
    - deny-fork: return EPERM for clone/clone3/fork/vfork (breaks workflow)
    - invalid: malformed BPF opcode (kernel must reject)
    """

    if profile == "allow":
        return _bpf([(0x06, 0, 0, SECCOMP_RET_ALLOW)])
    if profile == "invalid":
        return _bpf([(0xFF, 0, 0, 0)])

    ok, why = seccomp_supported()
    if not ok:
        raise SeccompCompileError(why)

    arch = AUDIT_ARCH[os.uname().machine]
    denied_names: list[str]
    if profile == "deny":
        denied_names = ["mount", "unshare"]
    elif profile == "deny-fork":
        denied_names = ["clone", "clone3", "fork", "vfork"]
    else:
        raise SeccompCompileError(f"unknown seccomp profile: {profile!r}")

    denied_numbers: list[int] = []
    for name in denied_names:
        try:
            denied_numbers.append(_resolve_syscall(name))
        except SeccompCompileError:
            # Some names may not exist on all arches (e.g. clone3/fork/vfork);
            # only deny those that resolve.
            if name in ("mount", "unshare", "clone"):
                raise
            continue
    if not denied_numbers:
        raise SeccompCompileError(f"no syscall numbers resolved for profile {profile!r}")

    instructions: list[tuple[int, int, int, int]] = [
        (0x20, 0, 0, 4),  # ld arch
        (0x15, 1, 0, arch),  # jeq arch, skip kill
        (0x06, 0, 0, SECCOMP_RET_KILL_PROCESS),
        (0x20, 0, 0, 0),  # ld syscall nr
    ]
    for number in denied_numbers:
        instructions.append((0x15, 0, 1, number))  # jeq nr, skip ret
        instructions.append((0x06, 0, 0, SECCOMP_RET_ERRNO | 1))  # EPERM
    instructions.append((0x06, 0, 0, SECCOMP_RET_ALLOW))
    return _bpf(instructions)


def install_seccomp(profile: str) -> int:
    """Install a seccomp filter for the named profile.

    Fails closed: if no_new_privs or the filter cannot be installed, raises
    SeccompRefused/SeccompCompileError.
    """

    handle = libc()
    if handle.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        raise SeccompRefused(err, f"no_new_privs was refused: {os.strerror(err)}")
    program = compile_seccomp(profile)
    answer = _install_bpf(program)
    if answer != 0:
        err = ctypes.get_errno()
        raise SeccompRefused(err, f"the filter was refused: {os.strerror(err)}")
    return answer


def _can_seccomp() -> tuple[bool, str, int | None]:
    def install() -> None:
        handle = libc()
        if handle.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
        program = _bpf([(0x06, 0, 0, SECCOMP_RET_ALLOW)])
        if _install_bpf(program) != 0:
            raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))

    _ok, err = _probe(install)
    if err is None:
        return True, "", None
    return False, f"a seccomp filter was refused ({os.strerror(err)})", err


@dataclass
class Answer:
    available: bool
    errno: int | None
    reason: str

    def record(self) -> dict:
        return {"available": self.available, "errno": self.errno, "reason": self.reason}


@dataclass
class Host:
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
