"""Host capability detection for the namespace experiment.

This module answers "what does this host/kernel/process model provide?"
It measures by doing real operations in child probes, not by parsing
platform claims.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import json
import os
import pwd
import select
import shutil
import time
from dataclasses import dataclass
from pathlib import Path

from results import FAILED, NOT_TESTED, SUPPORTED, UNSUPPORTED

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

# A kernel refusal is only `unsupported` when it has one of these answers.
# A crashed probe, a failed read, or an unexpected errno is a broken
# measurement and must not turn into "this host cannot do it".
CONFIRMED_REFUSAL_ERRNOS = {
    errno.EACCES,
    errno.EPERM,
    errno.EINVAL,
    errno.ENOSYS,
}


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


def _waitpid_bounded(pid: int, timeout: float = 5.0) -> int | None:
    """Wait for a probe child without the unbounded `waitpid(pid, 0)`."""

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            waited, status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            raise ProbeCrashed(f"the probe child {pid} was reaped outside the probe") from None
        if waited == pid:
            return status
        time.sleep(0.01)
    return None


def _probe(action) -> tuple[int | None, int | None]:
    """Run `action` in a child, and return (payload, errno) it reported."""

    read_fd, write_fd = os.pipe()
    try:
        pid = os.fork()
    except OSError:
        os.close(read_fd)
        os.close(write_fd)
        raise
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
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, 9)
        if _waitpid_bounded(pid) is None:
            raise ProbeCrashed(f"the probe child {pid} was not reaped after the timeout")
        raise ProbeCrashed("the probe child did not finish within 10s")
    status = _waitpid_bounded(pid)
    if status is None:
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, 9)
        if _waitpid_bounded(pid) is None:
            raise ProbeCrashed(f"the probe child {pid} was not reaped after EOF")
        raise ProbeCrashed("the probe child held its pipe open past the deadline")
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
    try:
        _ok, err = _probe(lambda: os.unshare(flag))
    except ProbeCrashed as exc:
        # A crashed probe is not a refusal: errno stays None so callers must
        # report the measurement as inconclusive/failed, never unsupported.
        return False, f"the probe itself failed: {exc}", None
    if err is None:
        return True, "", None
    return False, f"unshare was refused ({os.strerror(err)})", err


def _can_unshare_in_userns(flag: int) -> tuple[bool, str, int | None]:
    def enter() -> None:
        os.unshare(os.CLONE_NEWUSER)
        os.unshare(flag)

    try:
        _ok, err = _probe(enter)
    except ProbeCrashed as exc:
        return False, f"the probe itself failed: {exc}", None
    if err is None:
        return True, "", None
    return False, f"unshare inside a user namespace was refused ({os.strerror(err)})", err


def _after_no_new_privs(flag: int, *, inside_userns: bool) -> dict:
    def enter() -> None:
        handle = libc()
        if handle.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
        if inside_userns:
            os.unshare(os.CLONE_NEWUSER)
        os.unshare(flag)

    try:
        _ok, err = _probe(enter)
    except ProbeCrashed as exc:
        return {
            "state": FAILED,
            "available": False,
            "errno": None,
            "reason": f"the probe itself failed: {exc}",
            "inside_userns": inside_userns,
        }
    state = SUPPORTED if err is None else UNSUPPORTED if err in CONFIRMED_REFUSAL_ERRNOS else FAILED
    return {
        "state": state,
        "available": err is None,
        "errno": err,
        "reason": "" if err is None else f"after no_new_privs: {os.strerror(err)}",
        "inside_userns": inside_userns,
    }


def seccomp_supported() -> Answer:
    """Whether this host can install a seccomp filter, measured for real.

    The probe installs an allow-all filter built by libseccomp (the one
    supported mechanism, see seccomp.py) in a child. There is no second,
    hand-rolled BPF path: a filter this experiment cannot build through
    libseccomp is not reported as available.
    """

    if not libseccomp_available():
        return Answer(False, None, "libseccomp is not available", missing=True)

    def install() -> None:
        import seccomp as seccomp_module

        result = seccomp_module.install_or_error("allow")
        if not result.get("installed"):
            raise OSError(errno.EINVAL, f"libseccomp install refused: {result.get('error')}")

    try:
        _ok, err = _probe(install)
    except ProbeCrashed as exc:
        return Answer(False, None, f"the seccomp probe itself failed: {exc}")
    if err is None:
        return Answer(True, None, "")
    return Answer(False, err, f"a seccomp filter was refused ({os.strerror(err)})")


def libseccomp_available() -> bool:
    """Whether libseccomp can be loaded at all (ctypes resolution)."""

    import seccomp as seccomp_module

    try:
        seccomp_module._load()
    except seccomp_module.SeccompUnavailable:
        return False
    return True


@dataclass
class Answer:
    available: bool
    errno: int | None
    reason: str
    missing: bool = False

    def record(self) -> dict:
        return {
            "state": self.state,
            "available": self.available,
            "errno": self.errno,
            "reason": self.reason,
            "missing": self.missing,
        }

    @property
    def state(self) -> str:
        if self.available:
            return SUPPORTED
        if self.missing:
            return NOT_TESTED
        if self.errno in CONFIRMED_REFUSAL_ERRNOS:
            return UNSUPPORTED
        return FAILED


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
    seccomp_state: str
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
            "layers": {
                name: {**answer.record(), "capability": name}
                for name, answer in self.layers.items()
            },
            "layers_direct": {
                name: {**answer.record(), "capability": name}
                for name, answer in self.direct.items()
            },
            "layers_after_no_new_privs": {
                name: {**answer, "capability": f"no-new-privs:{name}"}
                for name, answer in self.after_no_new_privs.items()
            },
            "subuid": list(self.subuid) if self.subuid else None,
            "subgid": list(self.subgid) if self.subgid else None,
            "newuidmap": self.mappers,
            "bwrap": self.bwrap,
            "seccomp": self.seccomp,
            "seccomp_state": self.seccomp_state,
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
    return "unknown"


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
    seccomp_answer = seccomp_supported()
    after_no_new_privs = {
        name: _after_no_new_privs(
            CLONE[name], inside_userns=not direct[name].available and userns_ok
        )
        for name in ENTER_ORDER
        if name != "user"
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
        seccomp=seccomp_answer.available,
        seccomp_state=seccomp_answer.state,
        seccomp_reason=seccomp_answer.reason,
        lsm=_lsm(),
        selinux=_selinux(),
        apparmor=_apparmor(),
    )
