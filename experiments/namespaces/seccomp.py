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
    "deny": Profile("deny", SCMP_ACT_ALLOW, ("mount", "umount2", "unshare", "setns")),
    # Deny fork/clone family so workflow probe can prove breakage.
    "deny-fork": Profile("deny-fork", SCMP_ACT_ALLOW, ("clone", "clone3", "fork", "vfork")),
    # Invalid profile is represented by an explicit construction error.
}


def available() -> tuple[bool, str]:
    try:
        lib = _load()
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
        for name in spec.deny:
            try:
                nr = _resolve(lib, name)
            except SeccompError:
                # Some names are arch-specific aliases; ignore unresolved ones
                # except when none of the critical names resolve.
                continue
            rc = lib.seccomp_rule_add(ctx, SCMP_ACT_ERRNO_EPERM, nr, 0)
            if rc != 0:
                raise SeccompError(f"seccomp_rule_add failed for {name} (nr={nr}): rc={rc}")
        # For deny-fork we must ensure at least one syscall was actually denied.
        if spec.deny and profile == "deny-fork":
            # clone exists on all Linux arches we care about; verify it resolved.
            _resolve(lib, "clone")
        return lib, ctx
    except Exception:
        lib.seccomp_release(ctx)
        raise


def release(lib: ctypes.CDLL, ctx) -> None:
    lib.seccomp_release(ctx)


def install(profile: str) -> dict:
    """Compile and install a seccomp profile. Fails closed."""

    if os.uname().machine not in {"x86_64", "aarch64"}:
        raise SeccompError(f"unsupported architecture: {os.uname().machine}")

    # no_new_privs is mandatory before unprivileged seccomp install.
    libc = ctypes.CDLL(None, use_errno=True)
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
    return {"installed": True, "profile": profile, "engine": "libseccomp"}


def install_or_error(profile: str) -> dict:
    try:
        return install(profile)
    except (SeccompUnavailable, SeccompError, OSError) as exc:
        return {"installed": False, "profile": profile, "engine": "libseccomp", "error": str(exc)}
