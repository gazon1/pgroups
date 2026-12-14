"""Seccomp policy built via libseccomp.

Production/research profiles in this experiment must not maintain a syscall
number table. libseccomp resolves syscall names for the current architecture
and builds the BPF filter.

The module fails closed: if libseccomp is unavailable or a filter cannot be
installed, callers get an explicit error.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
from dataclasses import dataclass

PR_SET_NO_NEW_PRIVS = 38


class SeccompUnavailable(Exception):
    pass


class SeccompError(Exception):
    pass


def _load() -> ctypes.CDLL:
    name = ctypes.util.find_library("seccomp") or "libseccomp.so.2"
    try:
        lib = ctypes.CDLL(name)
    except OSError as exc:
        raise SeccompUnavailable(f"libseccomp is not available: {exc}") from exc

    # int seccomp_init(uint32_t def_action);
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    # int seccomp_rule_add(void *ctx, uint32_t action, int syscall, unsigned int arg_cnt, ...);
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_rule_add.restype = ctypes.c_int
    # int seccomp_load(void *ctx);
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_load.restype = ctypes.c_int
    # void seccomp_release(void *ctx);
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.restype = None
    # int seccomp_syscall_resolve_name(const char *name);
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    # int seccomp_export_bpf(void *ctx, int fd);
    lib.seccomp_export_bpf.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.seccomp_export_bpf.restype = ctypes.c_int
    return lib


SCMP_ACT_ALLOW = 0x7FFF0000
SCMP_ACT_ERRNO_EPERM = 0x00050000 | 1
SCMP_ACT_KILL_PROCESS = 0x80000000


@dataclass(frozen=True)
class Profile:
    name: str
    default_action: int
    deny: tuple[str, ...] = ()


PROFILES: dict[str, Profile] = {
    # Allow everything (mechanism probe / usability baseline).
    "allow": Profile("allow", SCMP_ACT_ALLOW, ()),
    # Deny selected syscalls with EPERM; allow the rest.
    "deny": Profile("deny", SCMP_ACT_ALLOW, ("getpgid", "mount", "umount2", "unshare", "setns")),
    # Deny fork/clone family so workflow probe can prove breakage.
    "deny-fork": Profile("deny-fork", SCMP_ACT_ALLOW, ("clone", "clone3", "fork", "vfork")),
    # A requested rule that libseccomp cannot resolve must fail the compile;
    # it is a policy error, not a rule that may be silently skipped.
    "unresolvable": Profile(
        "unresolvable", SCMP_ACT_ALLOW, ("this_syscall_does_not_exist_for_the_experiment",)
    ),
    # Invalid profile is represented by an explicit construction error.
}


def available() -> tuple[bool, str]:
    try:
        _load()
    except SeccompUnavailable as exc:
        return False, str(exc)
    # Also verify no_new_privs+load is possible? The host probe does that.
    return True, ""


def _resolve(lib: ctypes.CDLL, name: str) -> int:
    nr = lib.seccomp_syscall_resolve_name(name.encode())
    # libseccomp returns __NR_SCMP_ERROR (-1) for unknown names.
    if nr < 0:
        raise SeccompError(f"libseccomp could not resolve syscall {name!r}")
    return nr


def compile_filter(profile: str):
    """Return an opaque libseccomp context for `profile`.

    The context must be released by the caller with `release()`.
    """
    if profile == "invalid":
        raise SeccompError("invalid seccomp profile requested")
    if profile not in PROFILES:
        raise SeccompError(f"unknown seccomp profile: {profile!r}")
    spec = PROFILES[profile]
    lib = _load()
    ctx = lib.seccomp_init(spec.default_action)
    if not ctx:
        raise SeccompError("seccomp_init failed")
    try:
        resolved = 0
        for name in spec.deny:
            # Every name in a profile is mandatory policy. An unresolved name
            # is an error, never a silently skipped rule: a filter that
            # quietly dropped the deny it was asked for would report success
            # with weaker protection than requested (I6, fail-closed).
            nr = _resolve(lib, name)
            resolved += 1
            rc = lib.seccomp_rule_add(ctx, SCMP_ACT_ERRNO_EPERM, nr, 0)
            if rc != 0:
                raise SeccompError(f"seccomp_rule_add failed for {name} (nr={nr}): rc={rc}")
        if spec.deny and resolved == 0:
            raise SeccompError(f"no deny rules could be built for profile {profile!r}")
        return lib, ctx
    except Exception:
        lib.seccomp_release(ctx)
        raise


def release(lib: ctypes.CDLL, ctx) -> None:
    lib.seccomp_release(ctx)


def compile_allow_filter(names: tuple[str, ...], default_action: int = SCMP_ACT_ERRNO_EPERM):
    """Compile a filter that allows EXACTLY `names` and refuses the rest.

    The default action is a REFUSAL, so a syscall the policy does not name
    is refused with `EPERM` - the policy is an allow list and not a deny
    list, and the refusal is the answer of the kernel, not of this code.

    Every name is MANDATORY: a name libseccomp cannot resolve for this
    architecture fails the compilation, because a filter that quietly
    dropped a rule would protect less than it says it protects.
    """

    lib = _load()
    ctx = lib.seccomp_init(default_action)
    if not ctx:
        raise SeccompError("seccomp_init failed")
    try:
        for name in names:
            nr = _resolve(lib, name)
            rc = lib.seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 0)
            if rc != 0:
                raise SeccompError(f"seccomp_rule_add failed for {name} (nr={nr}): rc={rc}")
        return lib, ctx
    except Exception:
        lib.seccomp_release(ctx)
        raise


def export_bpf(lib: ctypes.CDLL, ctx, path: str) -> str:
    """Write the compiled filter to `path` as a BPF program.

    Bubblewrap takes a filter as a descriptor (`--seccomp FD`), and the
    program it reads is the one libseccomp exported.  The file is written
    and closed here, so the descriptor the caller passes is a FRESH read
    at offset zero.
    """

    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        rc = lib.seccomp_export_bpf(ctx, fd)
        if rc != 0:
            raise SeccompError(f"seccomp_export_bpf failed: rc={rc}")
    finally:
        os.close(fd)
    return path


def install(profile: str) -> dict:
    """Compile and install a seccomp profile. Fails closed."""

    # No architecture whitelist of our own: libseccomp resolves names for
    # the native architecture, and a name it cannot resolve fails closed
    # above. A hand-kept arch list would only add a second, wronger source
    # of truth next to the library's.

    # no_new_privs is mandatory before unprivileged seccomp install.
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    libc.prctl.restype = ctypes.c_int
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        raise SeccompError(f"prctl(PR_SET_NO_NEW_PRIVS) failed: {os.strerror(err)} (errno={err})")

    lib, ctx = compile_filter(profile)
    try:
        rc = lib.seccomp_load(ctx)
        if rc != 0:
            raise SeccompError(f"seccomp_load failed: rc={rc}")
    finally:
        release(lib, ctx)
    return {
        "installed": True,
        "state": "supported",
        "profile": profile,
        "engine": "libseccomp",
    }


def install_or_error(profile: str) -> dict:
    try:
        return install(profile)
    except SeccompUnavailable as exc:
        return {
            "installed": False,
            "state": "unsupported",
            "profile": profile,
            "engine": "libseccomp",
            "error": str(exc),
        }
    except (SeccompError, OSError) as exc:
        return {
            "installed": False,
            "state": "failed",
            "profile": profile,
            "engine": "libseccomp",
            "error": str(exc),
        }
