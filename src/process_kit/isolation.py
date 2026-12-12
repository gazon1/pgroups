"""The isolation a run asks for, and the backend that delivers it.

This module is the boundary between what a caller WANTS isolated and the
mechanism that isolates it. An `IsolationProfile` names the capabilities -
which namespaces, which mounts, which filter - and a backend either delivers
the whole profile or refuses the run: there is no partial application and no
silent weakening, because a run that quietly dropped one layer would be a
run with less isolation than it claims.

THE MECHANISM IS NOT REIMPLEMENTED HERE. Bubblewrap (`bwrap`) already creates
the namespaces, builds the mount tree, sets the private propagation, mounts
`/proc` and `/dev`, and installs a seccomp filter handed to it by descriptor.
So the backend is a translation: a profile becomes `bwrap` arguments, and the
workload is `bwrap ... -- command`. A hand-written `unshare`/`mount`/`setns`
sequence would be a second sandbox implementation to keep in step with the
first - and the experiment in `experiments/namespaces` measured that it is
exactly the sort of code that is hard to get right.

WHAT THIS MODULE OWNS, AND WHAT IT DOES NOT:

- it owns the VOCABULARY of a profile (which capabilities exist, what each
  one means) and the BUILD of the backend's command line from it;
- it does NOT own the process lifecycle: `bwrap` is started by `run()` as an
  ordinary child, and the deadline, the cancellation, the capture, the group
  ownership and the reaping are the ones the package already promises. The
  isolation is a property of the COMMAND, not a second supervisor;
- it does NOT own the seccomp program: `seccomp.py` compiles a profile with
  libseccomp and hands over a descriptor, and the backend passes it on.

THE HOST PID IS THE ONE THE LIFECYCLE USES. The workload inside a PID
namespace has a local pid that is not a host pid, so nothing here ever
reports one: the child the package owns is `bwrap` itself, and its host pid
is the one `run()` already has. `--as-pid-1` is deliberately NOT passed: the
reaper bwrap installs as pid 1 in the namespace is what keeps the workload's
descendants from being reparented to the host's init, and it stays inside
bwrap's own process group, which the group strategy owns.

THE NAMESPACES ARE THE PROFILE'S, AND THE SANDBOX BRINGS ITS OWN BASELINE.
Bubblewrap always builds its sandbox with a MOUNT namespace, and on a host
where the caller is not privileged it must also make a USER namespace to be
allowed to make the others. That baseline is Bubblewrap's, not something
this profile can turn off, and it is reported rather than hidden:
`user_namespace=True` asks for an EXPLICIT user namespace (the one that
`uid`/`gid` are mapped in), and it is not a promise that no user namespace
is entered. The experiment measured why this distinction matters: on an
unprivileged host the other namespaces exist only INSIDE a user namespace,
and that says nothing about a root supervisor. Here the fact is simply
reported, and the ids inside are measured.

The mapping itself is Bubblewrap's handshake: `setgroups` is denied before
the gid map is written, and the maps are written before the workload is
exec'd, so no workload ever runs with a partial mapping. This module hands
Bubblewrap the ids and measures the result; it does not write a map of its
own, and it does not claim that an inner id 0 is host root.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass, field

__all__ = [
    "BindMount",
    "Bubblewrap",
    "BubblewrapCapabilities",
    "IsolationProfile",
    "NamespaceSet",
    "NotIsolatable",
]


class NotIsolatable(RuntimeError):
    """The profile cannot be delivered here, and the run must not proceed.

    It is raised BEFORE the workload is started: a profile that could not be
    applied is a launch that never happened, and not a workload that runs
    with less isolation than it asked for.
    """


@dataclass(frozen=True, slots=True)
class BubblewrapCapabilities:
    """What the installed Bubblewrap really offers, and what it does not.

    The two halves are kept apart on purpose, because one of them is MEASURED
    and the other is DECLARED:

    - `version` and `flags` are the installed binary's own answers - its
      `--version` line and the options its `--help` prints. They are what this
      backend may actually pass, and `command()` checks every flag it builds
      against `flags` before anything is started.
    - `limits` are the promises the backend does NOT keep, in words. They are
      not a capability detection and they are not presented as one: they say
      what the mechanism cannot do, whatever version of it is installed.

    A profile that needs something the binary does not have is refused by
    `command()` with `NotIsolatable` - the refusal is per PROFILE and not a
    line of this report - and nothing is ever run with a flag that was
    silently dropped.
    """

    version: str
    flags: frozenset[str]
    limits: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.version, str) or not self.version:
            raise ValueError("the version is a non-empty string")
        if not isinstance(self.flags, frozenset) or not all(
            isinstance(flag, str) and flag.startswith("--") for flag in self.flags
        ):
            raise ValueError("the flags are a set of long options")
        if not isinstance(self.limits, tuple) or not all(
            isinstance(limit, str) for limit in self.limits
        ):
            raise ValueError("the limits are a tuple of strings")

    def supports(self, *flags: str) -> bool:
        """Does the installed binary accept every one of `flags`?"""
        return all(flag in self.flags for flag in flags)


@dataclass(frozen=True, slots=True)
class NamespaceSet:
    """Which namespaces the run asks for. Every one of them is explicit.

    There is no "all" and no default: a profile that omits a namespace is a
    profile in which that namespace is the one the caller has, and the
    backend is told so one flag at a time. `user` is a separate field of the
    profile because it is the one namespace that is a privilege model rather
    than a view - and it is not implied by the others.

    The MOUNT namespace is special: Bubblewrap always creates one for its
    sandbox, whatever this profile says, so `mount=True` is the request to
    configure the mount tree (and to get the caller's root, read-only, when
    the tree is empty). A profile that asks for no namespace still runs
    under Bubblewrap's own mount namespace - the backend reports that, and
    no test claims the host's mount namespace was kept.

    The PID namespace is only meaningful with a procfs of its own: with the
    host's `/proc` bound into it, the workload reads the HOST's pids while it
    lives in the namespace, and a view that lies about what is inside it is
    not the isolation that was asked for. So `pid=True` requires
    `proc=True`, and the profile is refused otherwise.
    """

    mount: bool = False
    pid: bool = False
    network: bool = False
    ipc: bool = False
    uts: bool = False

    def asked(self) -> tuple[str, ...]:
        """The names of the namespaces that were asked for, in bwrap's words."""
        names = []
        if self.mount:
            names.append("mount")
        if self.pid:
            names.append("pid")
        if self.network:
            names.append("network")
        if self.ipc:
            names.append("ipc")
        if self.uts:
            names.append("uts")
        return tuple(names)


@dataclass(frozen=True, slots=True)
class BindMount:
    """One mount of the tree: a source on the host, a target in the sandbox.

    `read_only` is the whole difference between a view and a write: a bind
    that is not read-only is writable, and a profile that asked for one and
    got the other would have changed the workload's writes. Bubblewrap
    refuses a read-only bind it cannot make, and so does this profile: the
    guarantee is the backend's, and a host that cannot keep it fails the run.
    """

    source: str
    target: str
    read_only: bool = True

    def __post_init__(self) -> None:
        if not self.source or not self.target:
            raise ValueError("a bind mount has a source and a target")
        if not self.source.startswith("/") or not self.target.startswith("/"):
            raise ValueError("a bind mount is between absolute paths")


@dataclass(frozen=True, slots=True)
class IsolationProfile:
    """What a run wants isolated, in capabilities rather than in flags.

    Every field is a capability the caller names. The defaults ask for
    nothing: an empty profile is Bubblewrap's own sandbox with an empty tree,
    and the profile is what turns it into an isolated run.

    - `namespaces` - the namespaces to create. `user_namespace` is separate,
      and is the privilege model the others are created in.
    - `mounts` - the mount tree, in order. It needs a mount namespace. An
      empty tree under `mount=True` is the caller's root, read-only: a
      writable bind of the host's root is never made behind the caller's
      back. A tree that names its own mounts is the tree, and nothing else.
    - `proc` / `dev` - mount a fresh procfs and devtmpfs. A PID namespace
      requires `proc`, and both require a mount namespace to mount them in:
      `/proc` of the host shows the host's processes, and a pid namespace
      with the host's `/proc` is a view that lies about what is inside it.
    - `hostname` - the UTS name, which needs the UTS namespace.
    - `seccomp` - the compiled filter's descriptor, or None. The filter is
      compiled by `seccomp.py`; this profile only carries the descriptor,
      and the caller keeps ownership of it (and passes it to the child with
      `CommandSpec.pass_fds`).
    - `die_with_parent` - kill the workload when bwrap dies, so a supervisor
      that is killed does not leave the workload behind.
    - `uid` / `gid` - the identity inside the EXPLICIT user namespace, when
      one is asked for. `None` is bwrap's own mapping of the caller.
    """

    namespaces: NamespaceSet = field(default_factory=NamespaceSet)
    user_namespace: bool = False
    mounts: tuple[BindMount, ...] = ()
    proc: bool = False
    dev: bool = False
    hostname: str | None = None
    seccomp: int | None = None
    die_with_parent: bool = True
    uid: int | None = None
    gid: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.namespaces, NamespaceSet):
            raise ValueError("the namespaces are a NamespaceSet")
        if not isinstance(self.mounts, tuple):
            raise ValueError("the mounts are a tuple")
        for mount in self.mounts:
            if not isinstance(mount, BindMount):
                raise ValueError(f"{mount!r} is not a bind mount")
        if self.hostname is not None:
            if not self.namespaces.uts:
                raise ValueError("a hostname needs the UTS namespace")
            if not isinstance(self.hostname, str) or not self.hostname:
                raise ValueError("the hostname is a non-empty string")
        if self.seccomp is not None and (not isinstance(self.seccomp, int) or self.seccomp < 0):
            raise ValueError("the seccomp descriptor is a non-negative number")
        if (self.uid is None) != (self.gid is None):
            raise ValueError("the uid and the gid are given together")
        if self.uid is not None and not self.user_namespace:
            raise ValueError("a uid and a gid need a user namespace")
        if self.uid is not None and (
            isinstance(self.uid, bool)
            or isinstance(self.gid, bool)
            or not isinstance(self.uid, int)
            or not isinstance(self.gid, int)
            or not 0 <= self.uid < 2**32
            or not 0 <= self.gid < 2**32
        ):
            raise ValueError("the uid and the gid are numbers a kernel id can hold")
        if self.mounts and not self.namespaces.mount:
            raise ValueError("a bind mount needs a mount namespace")
        if self.proc and not self.namespaces.mount:
            raise ValueError("a fresh procfs needs a mount namespace to mount it in")
        if self.dev and not self.namespaces.mount:
            raise ValueError("a fresh /dev needs a mount namespace to mount it in")
        if self.namespaces.pid and not self.proc:
            raise ValueError(
                "a PID namespace needs a fresh procfs: the host's /proc would show "
                "the host's processes inside the namespace"
            )


class Bubblewrap:
    """The isolation backend: Bubblewrap, driven by a profile.

    The backend is a VALUE - the path of the executable - and its two
    operations are `capabilities()` (what this `bwrap` can really do) and
    `command()` (the argv that runs a command under a profile). Neither
    starts anything: the workload is started by `run()` like any other child,
    and the backend only says WHAT to start.
    """

    def __init__(self, executable: str | None = None) -> None:
        found = shutil.which(executable or "bwrap")
        if not found:
            raise NotIsolatable(
                f"{executable or 'bwrap'!r} is not an executable on this host: "
                "no isolation backend is available"
            )
        self.executable = found

    def supported_flags(self) -> set[str]:
        """Which options this `bwrap` accepts, read from its own `--help`.

        The version is not trusted to imply a flag: the binary is asked, and
        a profile that needs a flag it does not have is refused instead of
        being started with an option the binary would reject. This is the
        accessor `command()` checks against; the whole report, with the
        version and the limits, is `capabilities()`.
        """
        try:
            answer = _help(self.executable)
        except OSError as error:
            raise NotIsolatable(f"bwrap could not be asked about itself: {error}") from error
        flags: set[str] = set()
        for line in answer.splitlines():
            words = line.split()
            if words and words[0].startswith("--"):
                flags.add(words[0].split("=")[0])
        return flags

    def capabilities(self) -> BubblewrapCapabilities:
        """What the installed backend really offers, and what it does not.

        The version and the flags are the binary's own answers, measured now;
        the limits are the promises the mechanism does not keep, and they are
        kept apart from the measurement because they are not one. A caller
        that asks "can this host do X" reads `supports()`, and a caller that
        asks "what does X not protect me from" reads `limits`.
        """
        try:
            version = _version(self.executable)
        except OSError as error:
            raise NotIsolatable(f"bwrap could not be asked about itself: {error}") from error
        return BubblewrapCapabilities(
            version=version,
            flags=frozenset(self.supported_flags()),
            limits=self.limits(),
        )

    def limits(self) -> tuple[str, ...]:
        """The promises this backend does NOT keep, in words.

        These are the package's own limits: the isolation is a set of VIEWS
        and a filter, and the kernel is the boundary. They are reported
        rather than discovered by a caller after a run, and none of them is a
        silent fallback. They are not capability detection - see
        `capabilities()` for the measured half.
        """
        return (
            "a namespace isolates a view and not the kernel: a workload that "
            "finds a kernel bug is not stopped by it",
            "bwrap always creates a mount namespace for its sandbox, and on an "
            "unprivileged host it creates a user namespace of its own to make "
            "the others: the profile's user_namespace asks for an EXPLICIT one, "
            "and it is not a promise that no user namespace is entered",
            "an id 0 inside a user namespace is not host root: it is mapped to "
            "the caller's id, and the files it makes are owned on the host by "
            "the mapped id",
            "an empty network namespace is not a deny policy: it has a down "
            "loopback and no route, so egress fails for want of a route rather "
            "than by a rule, and the kernel refuses a reattach to the host's "
            "namespace only while that namespace is not owned",
            "seccomp filters the syscalls of the native ABI: a process of "
            "another ABI gets the filter's default action, so a deny-list is "
            "only as strong as its default",
            "cgroup v2 is a separate mechanism: this backend neither creates "
            "nor limits a cgroup, and a namespace is not a cgroup",
            "the LSM policy of the host is neither changed nor disabled: a "
            "refusal by SELinux or AppArmor stays a refusal",
            "the workload is bwrap's child: the package owns bwrap, and the "
            "processes inside the sandbox are reached through the group it leads",
            "a bind mount that is not read-only is writable: the profile says "
            "which one each mount is",
            "read_only is what the kernel enforces on the mount: a workload that "
            "may remount it needs CAP_SYS_ADMIN in the user namespace, which "
            "bwrap's own mapping does not give it over the host",
        )

    def command(self, profile: IsolationProfile, argv: list[str]) -> list[str]:
        """The argv that runs `argv` under `profile`, or a refusal.

        The profile is translated one capability at a time, and every flag is
        checked against the binary's own options first: a profile that needs
        an option this `bwrap` does not have is refused here, before anything
        is started. Nothing is silently dropped - a profile that asks for a
        namespace, a mount, a procfs or a filter gets it, or the run does not
        happen.
        """
        if not argv:
            raise ValueError("there is nothing to run")
        if not all(isinstance(arg, str) for arg in argv):
            raise ValueError("the command is a sequence of strings")
        if profile.seccomp is not None:
            # The descriptor is the caller's, and it is passed to the child by
            # `CommandSpec.pass_fds`: a descriptor that is already closed
            # could only fail the launch inside bwrap, and the profile that
            # names it is refused here, before anything is started.
            try:
                os.fstat(profile.seccomp)
            except OSError as error:
                raise NotIsolatable(
                    f"the seccomp descriptor {profile.seccomp} is not open: {error}"
                ) from error
        flags = self.supported_flags()
        args: list[str] = [self.executable]

        def want(flag: str) -> None:
            if flag not in flags:
                raise NotIsolatable(f"this bwrap does not support {flag}")

        namespaces = profile.namespaces
        if profile.user_namespace:
            want("--unshare-user")
            args.append("--unshare-user")
        if namespaces.ipc:
            want("--unshare-ipc")
            args.append("--unshare-ipc")
        if namespaces.pid:
            want("--unshare-pid")
            args.append("--unshare-pid")
        if namespaces.network:
            want("--unshare-net")
            args.append("--unshare-net")
        if namespaces.uts:
            want("--unshare-uts")
            args.append("--unshare-uts")
        # A mount namespace is not a flag of bwrap: every bind, proc and dev
        # option needs it, and bwrap makes it when the first one is given.
        if namespaces.mount and not (profile.mounts or profile.proc or profile.dev):
            # The namespace was asked for and nothing is put in it: the
            # caller's root is bound READ-ONLY, so the request is not dropped
            # and the sandbox is not a writable view of the host.
            want("--ro-bind")
            args += ["--ro-bind", "/", "/"]
        for mount in profile.mounts:
            flag = "--ro-bind" if mount.read_only else "--bind"
            want(flag)
            args += [flag, mount.source, mount.target]
        if profile.proc:
            want("--proc")
            args += ["--proc", "/proc"]
        if profile.dev:
            want("--dev")
            args += ["--dev", "/dev"]
        if profile.hostname is not None:
            want("--hostname")
            args += ["--hostname", profile.hostname]
        if profile.uid is not None:
            want("--uid")
            args += ["--uid", str(profile.uid)]
            want("--gid")
            args += ["--gid", str(profile.gid)]
        if profile.seccomp is not None:
            want("--seccomp")
            args += ["--seccomp", str(profile.seccomp)]
        if profile.die_with_parent:
            want("--die-with-parent")
            args.append("--die-with-parent")
        args.append("--")
        args += argv
        return args


def _help(executable: str) -> str:
    """The text `bwrap --help` prints, without a shell."""
    done = subprocess.run(  # noqa: S603 - an explicit argv of a resolved executable
        [executable, "--help"], capture_output=True, text=True, check=False
    )
    return done.stdout + done.stderr


def _version(executable: str) -> str:
    """The version line of `bwrap --version`, as the binary prints it.

    A binary that cannot say which version it is is not a backend whose
    options can be trusted, so the failure is the caller's to hear: the empty
    answer is refused by `BubblewrapCapabilities` and the OSError by
    `capabilities()`.
    """
    done = subprocess.run(  # noqa: S603 - an explicit argv of a resolved executable
        [executable, "--version"], capture_output=True, text=True, check=False
    )
    return (done.stdout + done.stderr).strip()
