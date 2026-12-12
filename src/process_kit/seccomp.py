"""The syscall filter: a profile compiled by libseccomp, handed to the backend.

The filter is NOT assembled here. libseccomp knows the syscall numbers of the
architecture it runs on and the ABI of the kernel it runs on, and it emits the
classic BPF program a kernel accepts - so a filter written by hand would be a
second, worse copy of what libseccomp already does, with the architecture
numbers baked into it. This module is the thin layer between the library's
own vocabulary (a `SeccompProfile`, names of syscalls, the default action) and
that library: it resolves the names, adds the rules, exports the program to a
descriptor, and hands that descriptor to the backend.

WHY A DESCRIPTOR, AND WHY IT IS SEEKABLE. The program is exported as raw BPF
bytes into a descriptor, and `bwrap --seccomp FD` (or any other backend that
can install a filter) reads it from there. The filter never has to be
installed by this process: the backend installs it in the workload, after the
namespaces are entered and before the workload runs - so a filter that cannot
be installed fails the LAUNCH and not the parent.

The descriptor is a `memfd`, not a pipe. libseccomp writes the program in one
go, and a pipe holds only a bounded amount: a filter larger than the pipe
buffer would block the export until somebody read the other end, and nobody
does before the launch. A seekable descriptor has no such bound, so a large
profile cannot deadlock the compilation. The descriptor is rewound to its
start before it is handed over, so the backend reads the whole program.

THE CALLER OWNS THE DESCRIPTOR. `compile_to_fd()` returns it and the caller
closes it - on success and on every failure - and passes it to the child with
`CommandSpec.pass_fds`.

THE ARCHITECTURE IS LIBSECCOMP'S, AND THE ABI IS A LIMIT OF EVERY FILTER.
libseccomp writes the filter for the architecture of THIS process, and a
process of another ABI - a 32-bit binary on an x86-64 kernel - is not filtered
by the rules that were written for the native one: it gets the filter's
DEFAULT action. So a deny-list is only as strong as its default, and a
profile that allows by default says so: it is a policy for the native ABI,
and not a policy for every ABI the kernel may run. Writing the per-ABI guard
by hand would be exactly the architecture-specific BPF the module refuses to
write.

FAIL CLOSED. Every failure here is an exception, never a silently weaker
filter: a syscall name libseccomp does not know, a rule it refuses, an
export that fails. And a profile that asks for a filter on a host where
libseccomp is not there is refused by `SeccompUnavailable` - the run does not
continue without the filter it was asked for.

The library is reached with `ctypes` and not with a Python binding: the
package has no runtime dependency, and `ctypes` is the standard library. It
is the same way the backend reaches `mount` and `prctl`.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import errno
import os
from dataclasses import dataclass

__all__ = [
    "ALLOW",
    "ERRNO",
    "KILL",
    "SeccompProfile",
    "SeccompUnavailable",
    "available",
    "compile_to_fd",
]


#: The libseccomp actions, as the library names them.
KILL = 0x00000000
"""Kill the process.  The safest default for a filter that only allows."""
ERRNO = 0x00050000
"""Return an errno instead of running the syscall - the errno is `| 1`."""
ALLOW = 0x7FFF0000
"""Run the syscall."""

#: The libseccomp constants the calls take.
_ACT_DEFAULT = ALLOW
_ERRNO_EPERM = ERRNO | errno.EPERM


class SeccompUnavailable(RuntimeError):
    """libseccomp is not on this host, and a filter that was asked for cannot be made.

    It is an exception and not a silent skip: a run that asked for a filter
    and got none would be a run with less isolation than it claims.
    """


@dataclass(frozen=True, slots=True)
class SeccompProfile:
    """A syscall filter, in words: a default action and the syscalls to deny.

    The profile says WHAT it wants and not how the BPF is written: the
    default action is what a syscall that is not named gets, and every
    syscall in `deny` gets `EPERM`. The names are the names of the syscalls -
    `mount`, `unshare`, `ptrace` - and libseccomp is what turns each of them
    into the number of the architecture, so the profile is not tied to one.

    A profile with an empty `deny` and `ALLOW` as its default is a filter
    that permits everything - useful as a measurement that the filter is
    installed, and not as a policy.
    """

    default: int = KILL
    deny: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.default not in (ALLOW, KILL, ERRNO):
            raise ValueError(f"the default action is not a seccomp action: {self.default!r}")
        if not isinstance(self.deny, tuple) or not all(isinstance(name, str) for name in self.deny):
            raise ValueError("the denied syscalls are a tuple of names")
        for name in self.deny:
            if not name or any(char.isspace() for char in name):
                raise ValueError(f"{name!r} is not a syscall name")


class _Library:
    """libseccomp, loaded once, with the signatures the calls need.

    The load is LAZY: a host that never asks for a filter never needs the
    library, and a host without it is told at the moment it is asked for one.
    """

    def __init__(self) -> None:
        name = ctypes.util.find_library("seccomp")
        if name is None:
            raise SeccompUnavailable("libseccomp is not on this host")
        try:
            self.lib = ctypes.CDLL(name, use_errno=True)
        except OSError as error:
            raise SeccompUnavailable(f"libseccomp could not be loaded: {error}") from error
        self.lib.seccomp_init.restype = ctypes.c_void_p
        self.lib.seccomp_init.argtypes = [ctypes.c_uint32]
        self.lib.seccomp_release.restype = None
        self.lib.seccomp_release.argtypes = [ctypes.c_void_p]
        self.lib.seccomp_rule_add.restype = ctypes.c_int
        self.lib.seccomp_rule_add.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_int,
            ctypes.c_uint,
        ]
        self.lib.seccomp_export_bpf.restype = ctypes.c_int
        self.lib.seccomp_export_bpf.argtypes = [ctypes.c_void_p, ctypes.c_int]
        self.lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
        self.lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]

    def resolve(self, name: str) -> int:
        """The number of a syscall on this architecture, or a refusal."""
        number = self.lib.seccomp_syscall_resolve_name(name.encode())
        if number < 0:
            raise SeccompUnavailable(f"libseccomp does not know the syscall {name!r} here")
        return number


_LIBRARY: _Library | None = None


def _library() -> _Library:
    global _LIBRARY
    if _LIBRARY is None:
        _LIBRARY = _Library()
    return _LIBRARY


def available() -> bool:
    """Is libseccomp on this host?"""
    try:
        _library()
    except SeccompUnavailable:
        return False
    return True


def compile_to_fd(profile: SeccompProfile) -> int:
    """Compile `profile` into a BPF program and return a descriptor holding it.

    The descriptor is a seekable in-memory file with the exported program in
    it, rewound to its start, ready for a backend that takes a filter by
    descriptor. The CALLER owns it and closes it: the program is already
    written, so it is closed when the backend has read it, and not before.

    A seekable descriptor is what keeps a LARGE filter from blocking: a pipe
    would hold only its buffer, and the export would wait for a reader that
    only starts at launch. Nothing waits here.

    Every error is a `SeccompUnavailable` with the reason: a name the library
    does not know, a rule it refuses, an export that fails. None of them is
    an empty filter - a filter that could not be built is a run that cannot
    start - and the descriptor is closed on every failure path.
    """
    library = _library()
    context = library.lib.seccomp_init(profile.default)
    if not context:
        error = ctypes.get_errno()
        raise SeccompUnavailable(f"libseccomp could not make a filter: {os.strerror(error)}")
    try:
        for name in profile.deny:
            number = library.resolve(name)
            answer = library.lib.seccomp_rule_add(context, _ERRNO_EPERM, number, 0)
            if answer != 0:
                raise SeccompUnavailable(
                    f"libseccomp refused the rule for {name!r}: {os.strerror(-answer)}"
                )
        fd = _memfd()
        try:
            answer = library.lib.seccomp_export_bpf(context, fd)
            if answer != 0:
                raise SeccompUnavailable(
                    f"libseccomp could not export the filter: {os.strerror(-answer)}"
                )
            # The backend reads the program from the start of the file, and
            # the export left the offset at its end.
            os.lseek(fd, 0, os.SEEK_SET)
        except BaseException:
            # The program was not written, and the descriptor would be one
            # nobody ever gets: a filter that could not be built is a run
            # that cannot start, and it does not leak on the way.
            os.close(fd)
            raise
        return fd
    finally:
        library.lib.seccomp_release(context)


def _memfd() -> int:
    """A seekable, anonymous descriptor for the exported program.

    `memfd_create` is the Linux interface for an in-memory file that needs no
    name and no cleanup on disk. A host without it is refused rather than
    quietly given a pipe, because a pipe is exactly the unbounded-write
    problem this replaces.
    """
    try:
        return os.memfd_create("process-kit-seccomp")
    except (AttributeError, OSError) as error:
        raise SeccompUnavailable(
            f"a seekable descriptor for the filter could not be made: {error}"
        ) from error
