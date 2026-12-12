"""The root Supervisor: the one that owns the workload cgroup.

The supervisor runs as root inside a systemd unit that delegated its
subtree (Delegate=yes), and it is the ONLY manager of the cgroups it
creates below that boundary.  systemd owns the unit, the supervisor owns
what is under it, and the two never write into the same cgroup.

The launch protocol is the one the issue names, and every step of it is
CHECKED and not believed:

1. the supervisor creates a fresh workload cgroup below the boundary it
   was given, and the cgroup is root-owned and not writable by the
   workload identity;
2. it forks a trusted bootstrap child that blocks on a private gate
   before it runs any instruction of the workload;
3. it attaches the child with the explicit fork-then-write path, and it
   verifies the membership from the host side before it goes on;
4. the child drops the credentials, and reports who it is;
5. the supervisor verifies that report - and it verifies the same facts
   from the host side, out of /proc;
6. only then does the child exec the requested argv.

Nothing is a silent fallback: a step that cannot be verified is a
refusal, and a refusal cleans up after itself and says what it proved.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import time
from dataclasses import dataclass, field, replace
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import bootstrap  # noqa: E402
import host  # noqa: E402
import workload  # noqa: E402
from bootstrap import (  # noqa: E402
    ATTACH_MESSAGE,
    EXEC_MESSAGE,
)

BOOTSTRAP = str(HERE / "bootstrap.py")
WORKLOAD = str(HERE / "workload.py")

FAULT_POINTS = (
    "before-cgroup",
    "after-cgroup",
    "after-fork",
    "after-attach",
    "during-drop",
    "before-gate",
    "during-kill",
    "during-empty-check",
)
"""The points at which the experiment may be told to fail.

A failure at any of them must fail CLOSED: no workload that is not
contained, and no cleanup that is reported without proof.
"""


class InjectedFailure(Exception):
    """The failure the experiment asked for, at the point it asked for."""


class Refused(Exception):
    """Something the experiment does not accept, with the reason."""


def _fault(name: str) -> None:
    """Fail here, if the experiment was told to fail here."""

    if os.environ.get("POC_FAULT") == name:
        raise InjectedFailure(f"the experiment was told to fail at {name}")


@dataclass
class Launch:
    """A workload that was launched, and everything the launch proved."""

    pid: int
    cgroup: Path
    identity: dict[str, object]
    host_evidence: dict[str, object] = field(default_factory=dict)
    membership: dict[str, object] = field(default_factory=dict)
    bootstrap_descriptors: dict[str, object] = field(default_factory=dict)


def _read_message(fd: int, timeout: float) -> bytes | None:
    """One framed message, or None when there is none.

    The framing has ONE implementation, and it is the one of the
    bootstrap: the two ends of the protocol must agree on the bytes
    of the wire, and a second implementation is a second thing that
    may drift away from the first.
    """

    return bootstrap.read_message(fd, timeout)


def _write_message(fd: int, payload: bytes) -> None:
    """One framed message, whole.  The framing is the bootstrap's."""

    bootstrap.write_message(fd, payload)


def kernel_path(directory: Path) -> str:
    """The path of a cgroup, as the kernel names it."""

    mount = host.mount_point()
    try:
        relative = directory.relative_to(mount)
    except ValueError:
        return str(directory)
    return "/" + str(relative)


def process_cgroup(pid: int) -> str:
    """The cgroup of a process, as the kernel names it.

    A reading that FAILED is not a reading: an empty path is a claim
    about the process, and a claim that could not be made is not a
    claim.  The one exception is a process that is GONE: a process
    that is not there has no cgroup, and that is not a failure of the
    reading.
    """

    try:
        for line in Path(f"/proc/{pid}/cgroup").read_text().splitlines():
            if line.startswith("0::"):
                return line[3:]
    except FileNotFoundError:
        return ""
    except OSError as exc:
        raise OSError(f"the cgroup of {pid} could not be read: {exc}") from exc
    return ""


def process_status(pid: int) -> dict[str, str]:
    """The status of a process, as the kernel has it."""

    found: dict[str, str] = {}
    try:
        text = Path(f"/proc/{pid}/status").read_text()
    except OSError:
        return found
    for line in text.splitlines():
        name, _, value = line.partition(":")
        if name:
            found[name] = value.strip()
    return found


def open_fds_of(pid: int) -> list[str]:
    """The descriptors a process has open, as the kernel names them.

    A listing that FAILS is not an empty listing: an empty list of
    descriptors is a claim about the process, and a claim that could
    not be made is an error.  The error is raised, and the caller
    refuses instead of reporting "nothing" about a process it could
    not look at.
    """

    found = []
    try:
        names = os.listdir(f"/proc/{pid}/fd")
    except OSError as exc:
        raise OSError(f"the descriptors of {pid} could not be listed: {exc}") from exc
    for name in names:
        try:
            found.append(os.readlink(f"/proc/{pid}/fd/{name}"))
        except OSError:
            continue
    return sorted(found)


def open_fd_targets(pid: int) -> dict[str, str]:
    """The descriptors of a process, and what EACH one is.

    The COUNT of the descriptors says little: the interpreter opens
    files of its own while it starts, and a snapshot taken in the
    middle of that startup says something different every time.  What
    matters is what the descriptors ARE: a descriptor of a cgroup is a
    door, and a descriptor of a pipe of the protocol is a way to talk
    to the supervisor, and neither of them may survive into the
    program.

    The listing of /proc/<pid>/fd opens a directory descriptor of its
    own, and that descriptor is inside the listing it returns.  It is
    an artifact of the MEASUREMENT and not a descriptor of the process,
    and it is told apart by its target: the artifact points at the
    directory that was listed, and a real descriptor points somewhere
    else.
    """

    found: dict[str, str] = {}
    try:
        names = os.listdir(f"/proc/{pid}/fd")
    except OSError as exc:
        raise OSError(f"the descriptors of {pid} could not be listed: {exc}") from exc
    listing = f"/proc/{pid}/fd"
    for name in names:
        try:
            target = os.readlink(f"/proc/{pid}/fd/{name}")
        except FileNotFoundError:
            # The descriptor was closed between the listing and the
            # reading: it is gone, and a descriptor that is gone is
            # not a door.
            continue
        except OSError as exc:
            raise OSError(f"the descriptor {name} of {pid} could not be read: {exc}") from exc
        if target == listing:
            continue
        found[name] = target
    return found


def _fd_target(fd: int) -> str:
    """What a descriptor of THIS process points at, as the kernel names it.

    A reading that FAILED is not a reading: an empty target is a
    claim about the descriptor, and a claim that could not be made is
    not a claim.  The error is raised, and the caller refuses: a
    descriptor that could not be looked at is a descriptor that is
    UNKNOWN, and an unknown is never a descriptor that is not there.
    """

    try:
        return os.readlink(f"/proc/self/fd/{fd}")
    except OSError as exc:
        raise OSError(f"the target of the descriptor {fd} could not be read: {exc}") from exc


def pipe_inode(target: str) -> str:
    """The inode of a pipe, as the kernel names it.

    Both ends of a pipe carry the SAME inode, which is what makes it
    possible to recognize a pipe of the protocol in the descriptor
    list of the child: the supervisor knows the inode of its own end,
    and the child's end of the same pipe is that inode.
    """

    if target.startswith("pipe:[") and target.endswith("]"):
        return target[len("pipe:[") : -1]
    return ""


def protocol_inodes(fds: tuple[int, ...]) -> set[str]:
    """The inodes of the pipes of the protocol, and nothing else.

    Every descriptor must name a pipe, and every pipe must name an
    inode: a descriptor that names something else is a descriptor the
    supervisor did not expect, and a descriptor that could not be
    read is not a descriptor that is not there.  Both are refusals.

    The inodes are what the protocol is recognized by later on: a
    pipe of the protocol that was not identified here cannot be
    recognized in the descriptor list of the program, and a leak
    that cannot be recognized is a leak that is not detected.
    """

    found: set[str] = set()
    for fd in fds:
        inode = pipe_inode(_fd_target(fd))
        if not inode:
            raise OSError(f"the descriptor {fd} does not name a pipe of the protocol")
        found.add(inode)
    return found


def process_environ(pid: int) -> dict[str, str]:
    """The environment of a process, as the kernel has it.

    /proc/<pid>/environ is the environment the process was STARTED
    with: it is the exec that sets it, and a program that changes its
    own environment afterwards does not change this file.
    """

    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes()
    except OSError as exc:
        raise OSError(f"the environment of {pid} could not be read: {exc}") from exc
    found = {}
    for item in raw.split(b"\0"):
        if not item:
            continue
        name, _, value = item.decode("utf-8", "replace").partition("=")
        if name:
            found[name] = value
    return found


def cgroup_procs(directory: Path) -> list[int]:
    """The pids in a cgroup, as the kernel lists them.

    A listing that FAILED is not an empty listing: an empty list of
    members is a claim about the cgroup, and a claim that could not be
    made is an error.  The one exception is a cgroup that is GONE: a
    removed cgroup has no members, and that is not a failure of the
    reading.
    """

    try:
        text = (directory / "cgroup.procs").read_text()
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise OSError(f"the members of {directory} could not be read: {exc}") from exc
    pids = []
    for line in text.split():
        try:
            pids.append(int(line))
        except ValueError:
            continue
    return pids


def cgroup_events(directory: Path) -> dict[str, str]:
    """The events of a cgroup, as the kernel has them.

    A reading that FAILED is not a reading: an empty dictionary says
    nothing about the events, and a cleanup that takes it for the
    events of an empty cgroup would call a failure a success.  The one
    exception is a cgroup that is GONE: a removed cgroup has no
    events, and that is not a failure of the reading.
    """

    found: dict[str, str] = {}
    try:
        text = (directory / "cgroup.events").read_text()
    except FileNotFoundError:
        return found
    except OSError as exc:
        raise OSError(f"the events of {directory} could not be read: {exc}") from exc
    for line in text.splitlines():
        name, _, value = line.partition(" ")
        if name:
            found[name] = value.strip()
    return found


def cgroup_is_populated(directory: Path) -> bool:
    """Whether the kernel says the cgroup holds anything."""

    return cgroup_events(directory).get("populated") == "1"


def cleanup_evidence(directory: Path) -> dict[str, object]:
    """The evidence that a workload cgroup is empty, and what is missing.

    EVERY reading is attempted, and a reading that FAILED is an error
    and not an absence: an unknown is never an empty cgroup.  The
    errors carry the path that could not be read, because "the cleanup
    was not proven" is not a diagnosis and the path is.
    """

    events: dict[str, str] | None = None
    members: list[int] | None = None
    errors: list[str] = []
    events_error = ""
    members_error = ""
    try:
        events = cgroup_events(directory)
    except OSError as exc:
        events_error = f"the events of {directory} could not be read: {exc}"
        errors.append(events_error)
    try:
        members = cgroup_procs(directory)
    except OSError as exc:
        members_error = f"the members of {directory} could not be read: {exc}"
        errors.append(members_error)
    return {
        "events": events,
        "members": members,
        "errors": errors,
        "events_error": events_error,
        "members_error": members_error,
    }


def cleanup_reason(facts: dict[str, object], errors: list[str]) -> str:
    """The reason of a cleanup, out of the facts that were measured.

    A cleanup that was not proven says WHICH part of it was not
    proven: "the cleanup failed" is not a diagnosis, and a reader
    that knows the parts can tell what happened.
    """

    parts: list[str] = []
    if not facts.get("evidence_complete"):
        parts.append("the evidence of the cleanup was not complete")
    if not facts.get("workload_empty"):
        parts.append("the workload cgroup was not proven empty")
    if not facts.get("bootstrap_child_gone"):
        parts.append("the bootstrap child was not proven gone")
    if not facts.get("bootstrap_child_reaped"):
        parts.append("the bootstrap child was not proven reaped")
    if not facts.get("cgroup_removed"):
        parts.append("the workload cgroup was not removed")
    if not facts.get("probe_children_gone"):
        parts.append("the children of the probes were not proven gone")
    if errors:
        parts.append("the errors are: " + "; ".join(errors))
    if not parts:
        return "the cleanup was proven: the cgroup was empty and removed, and the child was gone"
    return "the cleanup was NOT proven: " + "; ".join(parts)


CREDENTIAL_FIELDS = (
    ("uid", "Uid"),
    ("gid", "Gid"),
    ("groups", "Groups"),
    ("cap_inheritable", "CapInh"),
    ("cap_permitted", "CapPrm"),
    ("cap_effective", "CapEff"),
    ("cap_bounding", "CapBnd"),
    ("cap_ambient", "CapAmb"),
    ("no_new_privs", "NoNewPrivs"),
)
"""The credentials of the workload, and the fields of the kernel."""


def setpriv_parity(
    manual: dict[str, object],
    uid: int,
    gid: int,
    timeout: float = 30.0,
) -> dict[str, object]:
    """The manual drop and setpriv, on this host, and where they differ.

    The manual drop is the mechanism of this experiment, and this
    measurement does NOT replace it: the question is whether the two
    agree, and the record says where they do not.  A setpriv that is
    not on this host is a measurement that could not be taken, and it
    says so instead of pretending to be a parity.

    The comparison is over EVERY credential the boundary is made of:
    the four uids and the four gids, the supplementary groups, the
    five sets of capabilities and the flag that forbids the
    acquisition of new privileges.
    """

    program = shutil.which("setpriv")
    if program is None:
        return {
            "available": False,
            "reason": "there is no setpriv on this host",
            "differences": [],
            "parity": None,
        }
    wanted = tuple(name for _, name in CREDENTIAL_FIELDS)
    code = (
        "import json,pathlib;"
        "s={};"
        "[s.__setitem__(k,v.strip()) for line in pathlib.Path('/proc/self/status')"
        ".read_text().splitlines() for k,_,v in [line.partition(':')] if k];"
        f"print(json.dumps({{k:s.get(k,'') for k in {wanted!r}}}))"
    )
    argv = [
        program,
        "--reuid",
        str(uid),
        "--regid",
        str(gid),
        "--clear-groups",
        "--inh-caps=-all",
        "--ambient-caps=-all",
        "--bounding-set=-all",
        "--no-new-privs",
        sys.executable,
        "-I",
        "-c",
        code,
    ]
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "available": True,
            "reason": f"setpriv could not be run: {exc}",
            "differences": [],
            "parity": None,
        }
    if done.returncode != 0:
        return {
            "available": True,
            "reason": f"setpriv exited with the code {done.returncode}: {done.stderr.strip()}",
            "differences": [],
            "parity": None,
        }
    try:
        found = json.loads(done.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError) as exc:
        return {
            "available": True,
            "reason": f"the answer of setpriv could not be read: {exc}",
            "differences": [],
            "parity": None,
        }
    differences = []
    for manual_name, kernel_name in CREDENTIAL_FIELDS:
        left = str(manual.get(manual_name, "")).split()
        right = str(found.get(kernel_name, "")).split()
        if left != right:
            differences.append({"field": manual_name, "manual": left, "setpriv": right})
    return {
        "available": True,
        "manual": {name: str(manual.get(name, "")) for name, _ in CREDENTIAL_FIELDS},
        "setpriv": found,
        "differences": differences,
        "parity": not differences,
    }


class Supervisor:
    """The supervisor: it owns one workload cgroup at a time."""

    def __init__(self, identity: host.WorkloadIdentity, unit: str) -> None:
        self.identity = identity
        self.unit = unit
        self.boundary = host.cgroup_dir(host.self_cgroup())
        """The subtree systemd delegated: the boundary of the experiment."""
        self.workload_cgroup: Path | None = None
        self.sibling_cgroup: Path | None = None
        self.child_pid: int | None = None
        """The bootstrap child, when there is one."""
        self.launch: Launch | None = None
        self.steps: list[dict[str, object]] = []
        self._protocol_inodes: set[str] = set()
        """The inodes of the pipes of the protocol, read while they are open."""
        self.probe_children: list[int] = []
        """The children of the probes, and the duty they leave behind.

        A probe forks a child, and a child that did not exit is a
        child of the supervisor.  The supervisor owns it: it is
        killed and reaped with the rest of the cleanup, and a child
        that nobody owns would be a root process left behind.
        """

    # -- the steps of the experiment -----------------------------------

    def step(self, name: str, **facts: object) -> None:
        """Record what a step found, so that the record is a proof."""

        self.steps.append({"step": name, **facts})

    def create_workload_cgroup(self) -> Path:
        """Create the workload cgroup, and check who owns it.

        The cgroup is ROOT-OWNED and not writable by the workload
        identity: that is the whole point of the boundary, and it is
        checked here rather than assumed.
        """

        _fault("before-cgroup")
        directory = self.boundary / f"poc-workload-{os.getpid()}"
        # The cgroup is REGISTERED BEFORE it is created: the path the
        # supervisor owns is known before the mkdir, so a failure of
        # the mkdir itself is a failure the cleanup can account for.
        # A cgroup the supervisor does not know about is a cgroup that
        # stays behind.
        self.workload_cgroup = directory
        try:
            directory.mkdir()
        except OSError as exc:
            raise Refused(f"the workload cgroup {directory} could not be created: {exc}") from exc
        # The cgroup is REGISTERED as soon as it exists.  A failure
        # after this point has to be able to clean it up, and a cgroup
        # the supervisor does not know about is a cgroup that stays
        # behind: the registration comes before every operation that
        # may fail.
        self.workload_cgroup = directory
        try:
            info = directory.stat()
        except OSError as exc:
            raise Refused(f"the workload cgroup {directory} could not be read: {exc}") from exc
        if info.st_uid != 0:
            raise Refused(f"{directory} is not root-owned: it is owned by uid {info.st_uid}")
        writable_by_workload = self._writable_by_workload(info)
        self.step(
            "workload-cgroup-created",
            path=str(directory),
            owner_uid=info.st_uid,
            owner_gid=info.st_gid,
            mode=oct(info.st_mode & 0o777),
            workload_uid=self.identity.uid,
            workload_gid=self.identity.gid,
            writable_by_workload=writable_by_workload,
        )
        if writable_by_workload:
            raise Refused(
                f"{directory} is writable by the workload identity "
                f"{self.identity.uid}:{self.identity.gid}"
            )
        _fault("after-cgroup")
        return directory

    def _writable_by_workload(self, info: os.stat_result) -> bool:
        """Whether the workload identity may write in this cgroup.

        The question is about the WORKLOAD identity and not about the
        bits of the mode alone: a directory the owner may write is
        writable by the workload when the workload IS the owner, and a
        directory the group may write is writable by the workload when
        the workload is IN that group.  The supplementary groups of
        the workload are dropped, so the only group that counts is the
        gid the workload was given.
        """

        mode = info.st_mode
        if info.st_uid == self.identity.uid:
            return bool(mode & stat.S_IWUSR)
        if info.st_gid == self.identity.gid:
            return bool(mode & stat.S_IWGRP)
        return bool(mode & stat.S_IWOTH)

    def create_sibling_cgroup(self) -> Path:
        """Create a sibling workload cgroup: the other side of the move."""

        directory = self.boundary / f"poc-sibling-{os.getpid()}"
        # The sibling is REGISTERED before it is created, like the
        # workload cgroup: a failure of the mkdir is a failure the
        # cleanup can account for, and not a cgroup nobody knows about.
        self.sibling_cgroup = directory
        try:
            directory.mkdir()
        except OSError as exc:
            raise Refused(f"the sibling cgroup {directory} could not be created: {exc}") from exc
        self.step("sibling-cgroup-created", path=str(directory))
        return directory

    def launch_workload(self, argv: list[str], timeout: float = 30.0) -> Launch:
        """Start the workload, and prove that it is where it must be."""

        if self.workload_cgroup is None:
            raise Refused("there is no workload cgroup to launch into")
        ctrl_r, ctrl_w = os.pipe()
        report_r, report_w = os.pipe()
        # The inodes of the two pipes of the protocol, read while the
        # pipes are open: the descriptor of a closed pipe names
        # nothing, and the inode is what tells the child's end of a
        # pipe apart from any other pipe in the world.
        #
        # Both of them, or NEITHER: a pipe of the protocol whose inode
        # could not be read is a pipe that cannot be recognized in
        # the descriptor list of the program later on, and a leak
        # that cannot be recognized is a leak that is not detected.
        # The launch is refused here rather than measured in halves.
        try:
            self._protocol_inodes = protocol_inodes((ctrl_w, report_w))
        except OSError as exc:
            os.close(ctrl_r)
            os.close(ctrl_w)
            os.close(report_r)
            os.close(report_w)
            raise Refused(f"the pipes of the protocol could not be identified: {exc}") from exc
        if len(self._protocol_inodes) != 2:
            os.close(ctrl_r)
            os.close(ctrl_w)
            os.close(report_r)
            os.close(report_w)
            raise Refused(
                f"the pipes of the protocol are not two pipes: {sorted(self._protocol_inodes)}"
            )
        pid = -1
        try:
            pid = os.fork()
            if pid == 0:
                # The child: the trusted bootstrap, and nothing else.
                os.close(ctrl_w)
                os.close(report_r)
                # The two descriptors of the protocol have to SURVIVE
                # the exec of the bootstrap.  Python creates a pipe
                # with the close-on-exec flag, and a descriptor that the
                # exec closes is a descriptor the child does not have:
                # the bootstrap would come up without a protocol and
                # die without a word.  The child sets the flag back
                # before it runs the workload.
                os.set_inheritable(ctrl_r, True)
                os.set_inheritable(report_w, True)
                environment = {
                    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                    "POC_CTRL_FD": str(ctrl_r),
                    "POC_REPORT_FD": str(report_w),
                    "POC_WORKLOAD_UID": str(self.identity.uid),
                    "POC_WORKLOAD_GID": str(self.identity.gid),
                }
                fault = os.environ.get("POC_FAULT")
                if fault:
                    environment["POC_FAULT"] = fault
                try:
                    os.execve(
                        sys.executable,
                        [sys.executable, "-I", BOOTSTRAP],
                        environment,
                    )
                except BaseException as exc:
                    # The exec failed.  The parent is told WHY, over
                    # the pipe: a child that dies without a word is a
                    # bug that hides itself.
                    with contextlib.suppress(OSError):
                        _write_message(
                            report_w,
                            json.dumps({"event": "exec-failed", "error": repr(exc)}).encode(),
                        )
                    os._exit(70)
            # The parent.
            os.close(ctrl_r)
            os.close(report_w)
            self.child_pid = pid
            _fault("after-fork")

            ready = _read_message(report_r, timeout)
            if ready is None:
                raise Refused("the bootstrap child did not say that it was ready")
            try:
                greeting = json.loads(ready.decode("utf-8"))
            except ValueError as exc:
                raise Refused(f"the greeting of the child is not readable: {exc}") from exc
            if greeting.get("event") != "ready":
                raise Refused(f"the bootstrap child did not start: {greeting}")
            self.step("child-ready", pid=pid)

            # The descriptors of the CHILD are measured here, while
            # the child is still the child: the bootstrap closes every
            # descriptor it may not pass on BEFORE it says that it is
            # ready, and the claim "the bootstrap closed everything" is
            # measured on the host and not asserted in prose.
            #
            # The two pipes of the protocol are there on purpose - the
            # child needs them to report and to wait - and they are
            # made non-inheritable before the program is exec'd.  A
            # descriptor of a CGROUP would be a door, and a door in
            # the child is a refusal.
            bootstrap_descriptors = self.descriptors(pid)
            if bootstrap_descriptors["cgroup_descriptors"]:
                raise Refused(
                    f"the child {pid} holds a descriptor of a cgroup: "
                    f"{bootstrap_descriptors['cgroup_descriptors']}"
                )
            self.step("bootstrap-descriptors", **bootstrap_descriptors)

            self.attach(pid)
            _fault("after-attach")

            _write_message(ctrl_w, ATTACH_MESSAGE)

            report = _read_message(report_r, timeout)
            if report is None:
                raise Refused("the bootstrap child did not report its identity")
            try:
                answer = json.loads(report.decode("utf-8"))
            except ValueError as exc:
                raise Refused(f"the report of the child is not readable: {exc}") from exc
            if answer.get("event") != "identity":
                raise Refused(f"the child did not drop its credentials: {answer}")
            self.verify_identity(answer)
            # The HOST checks the child as well, and it checks it
            # BEFORE the gate is opened.  The report above is a claim
            # of the child, and a gate that is opened on a claim is a
            # gate that trusts a word; /proc/<pid>/status is the
            # kernel's own word about the same process, and the two
            # have to agree before any program runs.
            self.verify_identity_from_the_host(pid, answer)

            _fault("before-gate")
            _write_message(
                ctrl_w,
                EXEC_MESSAGE
                + json.dumps({"argv": argv, "env": self.workload_environment()}).encode(),
            )
            self.verify_running(pid, argv)
            # The descriptors are checked AFTER the program runs, not
            # before: the program is what holds them, and a check made
            # before the exec would be a check of the bootstrap.
            descriptors = self.verify_descriptors(pid)
            launch = Launch(
                pid=pid,
                cgroup=self.workload_cgroup,
                identity=answer,
                host_evidence=self.host_evidence(pid),
                membership=self.membership(pid),
                bootstrap_descriptors=bootstrap_descriptors,
            )
            self.step("descriptors-verified", **descriptors)
            self.launch = launch
            self.step("workload-launched", pid=pid, argv=argv)
            return launch
        finally:
            with contextlib.suppress(OSError):
                os.close(ctrl_r)
            with contextlib.suppress(OSError):
                os.close(ctrl_w)
            with contextlib.suppress(OSError):
                os.close(report_r)
            with contextlib.suppress(OSError):
                os.close(report_w)

    def attach(self, pid: int) -> None:
        """Put the child into the workload cgroup, and check that it is there.

        The path is the explicit one: fork, then write the pid into
        cgroup.procs.  There is no fallback to another way in - a
        kernel that refuses the write is a refusal, not a different
        launch.
        """

        target = self.workload_cgroup / "cgroup.procs"
        try:
            with open(target, "w") as handle:
                handle.write(str(pid))
        except OSError as exc:
            raise Refused(f"the child {pid} could not be attached: {exc}") from exc
        self.step("child-written", target=str(target), pid=pid)

        # The membership is asked of the KERNEL, from two sides: the
        # cgroup of the process, and the listing of the cgroup.
        expected = kernel_path(self.workload_cgroup)
        actual = process_cgroup(pid)
        members = cgroup_procs(self.workload_cgroup)
        if actual != expected:
            raise Refused(
                f"the child {pid} is in {actual!r} and not in {expected!r}: the "
                "attach did not do what it said"
            )
        if pid not in members:
            raise Refused(
                f"the child {pid} is not listed in {target}: the attach did not do what it said"
            )
        self.step("membership-verified", expected=expected, actual=actual, members=members)

    def verify_identity(self, answer: dict[str, object]) -> None:
        """Check what the child says against what the host says.

        The child reports what it believes about itself, and the host
        looks at the same process in /proc: two sources, and they have
        to agree, and both have to say what the supervisor asked for.
        """

        wrong: dict[str, object] = {}

        # The uid and the gid are four numbers each: real, effective,
        # saved and filesystem.  All four have to be the one that was
        # asked for.  The kernel writes them with tabs, so they are
        # compared as the lists they are.
        for name, wanted in (
            ("uid", str(self.identity.uid)),
            ("gid", str(self.identity.gid)),
        ):
            found = str(answer.get(name, "")).split()
            expected = [wanted] * 4
            if found != expected:
                wrong[name] = {"found": found, "expected": expected}

        # No supplementary groups: the workload has the one group it
        # was given and nothing else.
        groups = str(answer.get("groups", "")).split()
        if groups:
            wrong["groups"] = {"found": groups, "expected": []}

        # No capabilities: not in the effective set, not in the
        # permitted set, not in the ambient set, not in the bounding
        # set - the bounding set is the one that survives an exec -
        # and not in the inheritable set, which is the set that an
        # exec may hand to a program that asks for it.
        for name in (
            "cap_effective",
            "cap_permitted",
            "cap_ambient",
            "cap_bounding",
            "cap_inheritable",
        ):
            found = str(answer.get(name, "0"))
            try:
                value = int(found, 16)
            except ValueError:
                value = -1
            if value != 0:
                wrong[name] = {"found": found, "expected": "0"}

        if str(answer.get("no_new_privs")) != "1":
            wrong["no_new_privs"] = {"found": answer.get("no_new_privs"), "expected": "1"}
        if wrong:
            raise Refused(f"the child did not drop what it had to drop: {wrong}")
        if str(answer.get("cgroup", "")) != kernel_path(self.workload_cgroup):
            raise Refused(
                f"the child says it is in {answer.get('cgroup')!r} and not in "
                f"{kernel_path(self.workload_cgroup)!r}"
            )
        self.step("identity-verified", identity=answer)

    def verify_identity_from_the_host(self, pid: int, answer: dict[str, object]) -> None:
        """The host reads the identity of the child out of /proc.

        The child reports what it believes about itself and the
        supervisor checks that report - but a report is a CLAIM of
        the child, and the gate that releases the program would be
        opened on that claim alone.  So the host asks the kernel the
        same question, out of /proc/<pid>/status, and it asks it
        BEFORE the gate: a drop that failed silently is caught while
        nothing has run yet, and not afterwards.

        The fields that matter are the ones the boundary is made of:
        the four uids, the four gids, the supplementary groups, the
        five sets of capabilities and the flag that forbids the
        acquisition of new privileges.
        """

        status = process_status(pid)
        if not status:
            raise Refused(f"the host could not read the status of the child {pid}")
        # The fields of /proc are separated by TABS, and the four
        # uids and the four gids are four numbers each: they are
        # compared as numbers and not as a string of spaces.
        wanted_uid = [str(self.identity.uid)] * 4
        wanted_gid = [str(self.identity.gid)] * 4
        wrong: dict[str, object] = {}
        found_uid = str(status.get("Uid", "")).split()
        if found_uid != wanted_uid:
            wrong["uid"] = {"found": found_uid, "expected": wanted_uid}
        found_gid = str(status.get("Gid", "")).split()
        if found_gid != wanted_gid:
            wrong["gid"] = {"found": found_gid, "expected": wanted_gid}
        if str(status.get("Groups", "")).split():
            wrong["groups"] = {"found": status.get("Groups"), "expected": ""}
        for name, cap_field in (
            ("cap_effective", "CapEff"),
            ("cap_permitted", "CapPrm"),
            ("cap_ambient", "CapAmb"),
            ("cap_bounding", "CapBnd"),
            ("cap_inheritable", "CapInh"),
        ):
            found = str(status.get(cap_field, ""))
            if found != "0000000000000000":
                wrong[name] = {"found": found, "expected": "0000000000000000"}
        if str(status.get("NoNewPrivs", "")) != "1":
            wrong["no_new_privs"] = {"found": status.get("NoNewPrivs"), "expected": "1"}
        if wrong:
            raise Refused(f"the host does not see what the child says it is: {wrong}")
        self.step(
            "identity-verified-by-the-host",
            pid=pid,
            uid=found_uid,
            gid=found_gid,
            no_new_privs=status.get("NoNewPrivs"),
        )

    def protocol_pipe_inodes(self) -> set[str]:
        """The inodes of the pipes of the protocol, as the kernel names them.

        Both ends of a pipe carry the same inode, so the inode of the
        supervisor's own end identifies the child's end of the same
        pipe.  That is how a pipe of the protocol is recognized in the
        descriptor list of the running program: it is not a guess
        about the shape of a name, it is the inode of a pipe this
        supervisor is holding.

        The inodes are read while the pipes are OPEN: the descriptor
        of a closed pipe names nothing, so the reading has to happen
        at the moment the pipe exists.
        """

        return set(self._protocol_inodes)

    def descriptors(self, pid: int) -> dict[str, object]:
        """What the running program has open, and what each one is.

        The COUNT is not the claim, and the count is not stable: the
        interpreter opens files of its own while it starts, and a
        snapshot taken in the middle of that startup says something
        different every time.  The claim is about the KIND: no
        descriptor of a cgroup, and no descriptor of a pipe of the
        protocol.  Those two are a door and a way to talk to the
        supervisor, and neither of them may be in the list.
        """

        try:
            targets = open_fd_targets(pid)
        except OSError as exc:
            raise Refused(f"the descriptors of {pid} could not be read: {exc}") from exc
        protocol = self.protocol_pipe_inodes()
        if len(protocol) != 2:
            # The pipes of the protocol were not identified, and a
            # pipe that cannot be recognized is a leak that cannot be
            # detected: the claim is refused rather than made.
            raise Refused(f"the pipes of the protocol were not identified: {sorted(protocol)}")
        mount = str(host.mount_point())
        cgroup = sorted(t for t in targets.values() if t == mount or t.startswith(f"{mount}/"))
        pipes = sorted(t for t in targets.values() if pipe_inode(t) in protocol)
        return {
            "targets": targets,
            "count": len(targets),
            "cgroup_descriptors": cgroup,
            "protocol_descriptors": pipes,
            "protocol_inodes": sorted(protocol),
        }

    def verify_descriptors(self, pid: int) -> dict[str, object]:
        """The program holds no descriptor that is a door.

        A descriptor of a cgroup would let the program move itself
        into another cgroup, and a descriptor of a pipe of the protocol
        would let it talk to the supervisor.  Both are refusals, and
        the refusal names what was found.
        """

        found = self.descriptors(pid)
        if found["cgroup_descriptors"]:
            raise Refused(
                f"the program {pid} holds a descriptor of a cgroup: {found['cgroup_descriptors']}"
            )
        if found["protocol_descriptors"]:
            raise Refused(
                f"the program {pid} holds a descriptor of a pipe of the protocol: "
                f"{found['protocol_descriptors']}"
            )
        return found

    def host_evidence(self, pid: int) -> dict[str, object]:
        """What the host sees of the workload, out of /proc.

        The ENVIRONMENT is read out of /proc/<pid>/environ as well:
        the host has an opinion of what it gave to the workload, and
        the workload has an opinion of what it got, and the two are
        read out of two different places.
        """

        try:
            fds = open_fds_of(pid)
            fd_targets = open_fd_targets(pid)
            environment = process_environ(pid)
        except OSError as exc:
            raise Refused(f"the host could not read the evidence of {pid}: {exc}") from exc
        status = process_status(pid)
        return {
            "uid": status.get("Uid"),
            "gid": status.get("Gid"),
            "groups": status.get("Groups"),
            "cap_effective": status.get("CapEff"),
            "cap_permitted": status.get("CapPrm"),
            "cap_bounding": status.get("CapBnd"),
            "cap_ambient": status.get("CapAmb"),
            "cap_inheritable": status.get("CapInh"),
            "no_new_privs": status.get("NoNewPrivs"),
            "cgroup": process_cgroup(pid),
            "open_fds": fds,
            "open_fd_targets": fd_targets,
            "cmdline": _cmdline_of(pid),
            "environment": environment,
        }

    def control_setuid_probe(self, deadline: float = workload.PROBE_SECONDS) -> dict[str, object]:
        """The same exec WITHOUT no_new_privs: the control of the control.

        The workload cannot get root back, and the REASON is asked
        here: the exec of the very same setuid program, from a
        process that has the very same identity but NO no_new_privs.
        A control that was not run is not a control, and a README
        that claims a control is measuring it when the experiment does
        not is a claim nobody may rely on.

        The control cannot be the workload itself: no_new_privs
        cannot be taken back, so the process that HAS it can never
        become a process that has not.  The supervisor is root and has
        none, and it drops to the workload identity for the child.
        """

        binaries = workload.setuid_root_binaries()
        attempts = [self._control_exec_probe(binary, deadline) for binary in binaries]
        return {
            "identity": f"{self.identity.uid}:{self.identity.gid}",
            "no_new_privs": False,
            "binaries": binaries,
            "attempts": attempts,
            "any_elevation": any(bool(attempt["elevated"]) for attempt in attempts),
            "any_refused": any(bool(attempt.get("refused")) for attempt in attempts),
            "any_unmeasured": any(not bool(attempt.get("measured")) for attempt in attempts),
        }

    def control_capability_probe(self, deadline: float = 1.0) -> dict[str, object]:
        """The controls of the programs that carry FILE capabilities.

        The issue names file capabilities next to the set-user-ID bit,
        and the control of one is not the control of the other: a
        program with `cap_net_raw` gives a capability and not a uid.

        There are THREE controls, and each of them answers a question
        of its own:

        - the IDENTITY: the same identity, without `no_new_privs` and
          with the bounding set it was given.  It has to elevate: the
          programs of this host really do hand a capability to a
          program of this identity, and a refusal that is measured
          against nothing is a refusal of nothing;
        - the identity with `no_new_privs`: the same, with the bit the
          issue names.  It must NOT elevate;
        - the identity with an EMPTY bounding set: the same, without
          the bit, but with the bounding set the workload has.  It
          must NOT elevate either.

        The workload has BOTH of them, and the two controls say which
        of the two is enough on its own.

        The elevation of a control is read from the PERMITTED set as
        well as from the effective one: the iputils ping keeps
        CAP_NET_RAW in the permitted set and drops it from the
        effective one before it dies, and a control that looked at the
        effective set alone would call that a program that was
        refused.
        """

        entries = workload.file_capability_binaries()
        binaries = [str(entry["path"]) for entry in entries]
        # A program whose capabilities are INHERITABLE only gives
        # nothing to a program whose inheritable set is empty, and
        # the control is then expected NOT to elevate: the record says
        # what was expected, and the verdict asks for the fact and
        # not for the expectation.
        expect_elevation = any(int(entry.get("permitted", 0)) for entry in entries)
        variants: list[dict[str, object]] = []
        for name, no_new_privs, empty_bounding in (
            ("identity", False, False),
            ("no-new-privs", True, False),
            ("empty-bounding-set", False, True),
        ):
            attempts = [
                self._control_exec_probe(binary, deadline, no_new_privs, empty_bounding)
                for binary in binaries
            ]
            variants.append(
                {
                    "name": name,
                    "no_new_privs": no_new_privs,
                    "empty_bounding_set": empty_bounding,
                    "binaries": binaries,
                    "attempts": attempts,
                    "any_elevation": any(bool(attempt["elevated"]) for attempt in attempts),
                    # The refusals of the kernel are told apart from
                    # the elevations: a program that was not executed
                    # at all is an answer, and the answer has to be
                    # readable as an answer.
                    "any_refused": any(bool(attempt.get("refused")) for attempt in attempts),
                    "any_unmeasured": any(
                        not bool(attempt.get("measured")) for attempt in attempts
                    ),
                }
            )
        return {
            "identity": f"{self.identity.uid}:{self.identity.gid}",
            "binaries": binaries,
            "details": entries,
            "expect_elevation": expect_elevation,
            "variants": variants,
            "any_elevation": variants[0]["any_elevation"],
        }

    def _control_exec_probe(
        self,
        binary: str,
        deadline: float,
        no_new_privs: bool = False,
        empty_bounding: bool = False,
    ) -> dict[str, object]:
        """Exec a program as the workload identity, with no no_new_privs.

        The state of the child is read where it survives the exit: the
        zombie of the child holds the credentials of the process that
        exited, and a program that prints its usage and is gone in a
        millisecond cannot be sampled while it runs.
        """

        read_fd, write_fd = os.pipe()
        err_r, err_w = os.pipe()
        # ONE deadline for the WHOLE probe: the pipes and the child.
        # It is taken BEFORE the fork, so that the fork and the setup
        # of the child are part of the budget of the probe and not
        # something that is added to it.
        end = workload.probe_deadline(deadline)
        pid = os.fork()
        if pid == 0:
            try:
                os.close(read_fd)
                os.close(err_r)
                null = os.open("/dev/null", os.O_RDWR)
                os.dup2(null, 0)
                os.dup2(null, 1)
                os.dup2(null, 2)
                # The ORDER of these steps is the order the bootstrap of
                # the workload uses, and it is the order that WORKS:
                #
                # 1. the supplementary groups and the gid go first,
                #    while the child may still do them: they need
                #    CAP_SETGID, and a child that has no capability
                #    left may not call setgroups(2) at all;
                # 2. the capabilities are KEPT across the uid change,
                #    because the bounding set may only be dropped by a
                #    process that has CAP_SETPCAP in its EFFECTIVE
                #    set, and the effective set of a process that left
                #    root is empty;
                # 3. the uid changes;
                # 4. the bounding set is dropped LAST, and the drop
                #    empties the capability sets on its way;
                # 5. no_new_privs goes after that, if it is asked for.
                #
                # The order of the other way round was measured on this
                # host: the drop of the bounding set empties the
                # capability sets, so the setgroups(2) that came after
                # it failed with EPERM, the child died while it was
                # still root, and the record read that as a
                # privilege that was GAINED.  A measurement that
                # cannot tell a refusal from a broken probe is not a
                # measurement.
                os.setgroups([])
                os.setgid(self.identity.gid)
                if empty_bounding:
                    bootstrap.keep_capabilities()
                os.setuid(self.identity.uid)
                if empty_bounding:
                    bootstrap.drop_bounding_set()
                if no_new_privs:
                    bootstrap.set_no_new_privs()
                os.write(write_fd, json.dumps(workload.baseline_of_self()).encode())
                os.close(write_fd)
                os.execve(
                    binary,
                    [binary],
                    {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
                )
            except OSError as exc:
                # The errno is written down: a probe that failed is a
                # fact, and a record that says only "it did not run"
                # does not say what was wrong.  The number is written
                # in a form that a reader cannot misparse.
                with contextlib.suppress(OSError):
                    os.write(err_w, f"errno={exc.errno} {exc!r}".encode())
                os._exit(workload.EXEC_FAILED)
            os._exit(workload.EXEC_FAILED)
        os.close(write_fd)
        os.close(err_w)
        # The child of the probe is a child of the SUPERVISOR, and a
        # child that did not exit is a duty the supervisor owns: it
        # is registered here, and the cleanup kills and reaps it.
        self.probe_children.append(pid)
        outcome = workload.observe_probe(pid, err_r, read_fd, end)
        error = outcome.error_text
        baseline = outcome.baseline
        observed = outcome.observed
        # The errno of the exec that did not happen belongs to the
        # observation: the kernel refuses a program whose file
        # capabilities the bounding set does not hold with EPERM, and
        # that refusal is an ANSWER, not a broken probe.
        observed = replace(observed, exec_errno=workload.errno_of(error))
        # The descriptors of the parent are closed AFTER the evidence
        # has been collected: closing them earlier throws the
        # evidence away.
        os.close(err_r)
        os.close(read_fd)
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
            "baseline_complete": outcome.baseline_complete,
            "probe_complete": outcome.complete,
            "baseline": baseline,
            "no_new_privs": no_new_privs,
            "empty_bounding_set": empty_bounding,
            **workload.elevation(baseline, observed),
        }

    def membership(self, pid: int) -> dict[str, object]:
        """The membership of the workload, as the kernel has it."""

        return {
            "expected": kernel_path(self.workload_cgroup),
            "process_cgroup": process_cgroup(pid),
            "members": cgroup_procs(self.workload_cgroup),
            "events": cgroup_events(self.workload_cgroup),
        }

    def verify_running(self, pid: int, argv: list[str], timeout: float = 15.0) -> None:
        """Check that the program is really running, and not the bootstrap.

        The check is not a single read: the child is the bootstrap until
        it execs, and a read in between would see the bootstrap and call
        it a failure.  The bootstrap is waited for, and anything else is
        a refusal.
        """

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            cmdline = _cmdline_of(pid)
            if cmdline:
                if cmdline[-len(argv) :] == argv:
                    self.step("program-running", pid=pid, cmdline=cmdline)
                    return
                if not any(part.endswith("bootstrap.py") for part in cmdline):
                    raise Refused(f"the child {pid} runs {cmdline} and not {argv}")
            elif _state_of(pid) == "Z":
                raise Refused(f"the child {pid} died before the program ran")
            time.sleep(0.02)
        raise Refused(f"the child {pid} never ran the program")

    def workload_environment(self) -> dict[str, str]:
        """The environment the workload gets.

        The environment is NOT the environment of the supervisor: a
        privileged environment is a way in, and the workload gets a
        minimal one with no variable that names a path to write to.
        """

        return {
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOME": "/nonexistent",
            "LANG": "C",
            "LC_ALL": "C",
            "TZ": "UTC",
        }

    # -- the stop --------------------------------------------------------

    def stop_workload(self) -> dict[str, object]:
        """Stop the whole workload with one write, and prove it is gone.

        The proof is the kernel's own: cgroup.events says populated 0
        and the listing of the cgroup is empty.  The reap of the direct
        child is a separate thing and is done separately: a zombie is
        not a live member of the cgroup, and the emptiness of the
        cgroup does not wait for the reap.
        """

        if self.workload_cgroup is None:
            raise Refused("there is no workload cgroup to stop")
        directory = self.workload_cgroup
        # The state of the cgroup BEFORE the write: the claim of the
        # README is that ONE write stops the workload, and a claim
        # about one write needs the "before" that made the write
        # necessary.
        before = cgroup_events(directory)
        kill_writes = 0
        _fault("during-kill")
        with open(directory / "cgroup.kill", "w") as handle:
            handle.write("1")
        kill_writes += 1
        self.step("killed", path=str(directory))

        deadline = time.monotonic() + 10.0
        events = {}
        while time.monotonic() < deadline:
            events = cgroup_events(directory)
            if events.get("populated") == "0":
                break
            time.sleep(0.02)
        _fault("during-empty-check")
        members = cgroup_procs(directory)
        if events.get("populated") != "0" or members:
            raise Refused(
                f"the workload cgroup is still populated after the kill: {events} {members}"
            )
        self.step("empty-proven", events=events, members=members)

        # The kill of an already empty cgroup is safe and stays empty.
        # It is a SECOND write, and it is counted separately: the
        # claim is that ONE write stopped the workload, and the second
        # write is the proof that the cgroup stays empty, not a
        # second attempt at stopping it.
        empty_kill_writes = 0
        with open(directory / "cgroup.kill", "w") as handle:
            handle.write("1")
        empty_kill_writes += 1
        again = cgroup_events(directory)
        if again.get("populated") != "0":
            raise Refused(f"the second kill left the cgroup populated: {again}")
        self.step("second-kill-safe", events=again)
        return {
            "events": events,
            "members": members,
            "second_kill": again,
            "events_before_kill": before,
            "kill_writes": kill_writes,
            "empty_kill_writes": empty_kill_writes,
        }

    def reap(self, pid: int | None) -> dict[str, object]:
        """Reap the direct child, and say what the reap was.

        The reap is NOT the emptiness of the cgroup, and the emptiness
        is NOT the reap: a killed child is a corpse until somebody
        reaps it, and the corpse stays in the listing of the cgroup
        until the reap.  This host measured both halves of that: the
        listing of the cgroup held the corpse of a killed child, and
        the listing was empty once the child had been reaped.
        """

        if pid is None or pid <= 0:
            return {"reaped": False, "reason": "there was no direct child"}
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                done, status = os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                return {"reaped": True, "reason": "the child was already reaped"}
            if done == pid:
                return {
                    "reaped": True,
                    "exited": os.WIFEXITED(status),
                    "exit_code": os.WEXITSTATUS(status) if os.WIFEXITED(status) else None,
                    "signalled": os.WIFSIGNALED(status),
                    "signal": os.WTERMSIG(status) if os.WIFSIGNALED(status) else None,
                }
            time.sleep(0.02)
        return {"reaped": False, "reason": "the child did not become a corpse in time"}

    def _cleanup(self) -> dict[str, object]:
        """Clean up after a failure, and prove that it happened.

        A cleanup that cannot be proven is a cleanup that did not
        happen: the record says so, and says that the workload may be
        out there.

        Three things may be left behind, and all three are handled: the
        workload in the cgroup, the bootstrap child that may not have
        been attached yet, and the cgroup itself.

        EVERY READING of the cleanup is collected, and a reading that
        FAILED is an error and not an absence: an unknown is never an
        empty cgroup.  The cgroup is removed only on COMPLETE
        evidence, and the reason of the cleanup is built out of the
        independent facts, so that a reader knows WHICH part of the
        cleanup was not proven.

        The cleanup does not raise: an error of the cleanup must not
        destroy the reason of the failure that asked for it.
        """

        report: dict[str, object] = {"performed": False, "proven": False}
        # The children of the probes are the duty of the supervisor
        # too: a probe that could not kill its child leaves a root
        # process behind, and the cleanup is where it is taken care
        # of.
        report["probe_children"] = self._stop_the_probe_children()
        directory = self.workload_cgroup
        if directory is None or not directory.is_dir():
            # No cgroup was made, so there is no subtree to clean up.
            # The child is stopped anyway: a child that was forked
            # before the cgroup was made is a root process OUTSIDE
            # the boundary, and it must not be left behind.  The
            # cleanup is only PROVEN when nothing of it is alive, and
            # a cleanup that cannot prove that says so.
            report["child"] = self._stop_the_child()
            gone = _child_is_gone(report["child"])
            probes_gone = bool(report["probe_children"].get("proven"))
            report["proven"] = gone and probes_gone
            report["facts"] = {
                "workload_empty": True,
                "bootstrap_child_gone": gone,
                "bootstrap_child_reaped": bool(
                    (report["child"].get("reaped") or {}).get("reaped")
                    if isinstance(report["child"].get("reaped"), dict)
                    else True
                ),
                "cgroup_removed": True,
                "evidence_complete": True,
                "probe_children_gone": probes_gone,
            }
            report["reason"] = (
                "there was no workload cgroup to clean up: it was never created, "
                "or it is already gone"
                if gone
                else "there was no workload cgroup, and the bootstrap child was not gone"
            )
            return report
        report["performed"] = True
        # The kill is a FACT and not a hope: the write is recorded, and
        # the emptiness of the cgroup is observed INDEPENDENTLY of the
        # write, so a write that failed does not make the emptiness
        # unproven - and a write that succeeded does not prove it.
        kill: dict[str, object] = {"written": False, "error": ""}
        try:
            with open(directory / "cgroup.kill", "w") as handle:
                handle.write("1")
            kill["written"] = True
        except OSError as exc:
            kill["error"] = repr(exc)
            report["error"] = repr(exc)
        report["kill"] = kill
        # The bootstrap child is stopped AND REAPED before the cgroup is
        # looked at.  The order matters: a child that was killed but
        # not reaped is a corpse, and a corpse is not a running
        # process - but it is still a member of the cgroup, and a
        # cgroup that holds a corpse is not empty.  Looking at the
        # cgroup first would call that "the workload is still there",
        # and it would be a lie about what is running.
        report["child"] = self._stop_the_child()
        # The evidence is collected in ONE place, and every reading of
        # it is attempted: the events and the members of the cgroup.
        # A reading that failed is an error and not an empty cgroup,
        # and the cgroup is NOT removed on evidence that is not
        # complete.
        evidence = cleanup_evidence(directory)
        events = evidence["events"]
        members = evidence["members"]
        errors = list(evidence["errors"])
        report["events"] = events
        report["members"] = members
        report["errors"] = errors
        report["events_error"] = str(evidence["events_error"])
        report["members_error"] = str(evidence["members_error"])
        complete = not errors and events is not None and members is not None
        empty = complete and events.get("populated") == "0" and not members
        # The child has to be GONE and not merely DEAD: a corpse that
        # was not reaped is still a child of this process, and a
        # cleanup that leaves one behind has not cleaned up.
        child_gone = _child_is_gone(report["child"])
        child_reaped = bool(
            (report["child"].get("reaped") or {}).get("reaped")
            if isinstance(report["child"].get("reaped"), dict)
            else True
        )
        removed = False
        if empty:
            try:
                os.rmdir(directory)
            except OSError as exc:
                errors.append(f"the empty cgroup {directory} could not be removed: {exc}")
                report["errors"] = errors
            else:
                removed = True
        # The cleanup is proven only when EVERY part of it is proven:
        # the evidence was complete, the cgroup was empty, the child
        # was gone AND reaped, and the cgroup was removed.
        probes_gone = bool(report["probe_children"].get("proven"))
        report["proven"] = empty and not errors and child_gone and removed and probes_gone
        report["facts"] = {
            "workload_empty": bool(empty),
            "bootstrap_child_gone": child_gone,
            "bootstrap_child_reaped": child_reaped,
            "cgroup_removed": removed,
            "evidence_complete": complete,
            "probe_children_gone": probes_gone,
        }
        report["reason"] = cleanup_reason(report["facts"], errors)
        return report

    def cleanup(self) -> dict[str, object]:
        """Clean up after a failure, and never raise while doing it.

        The cleanup is what a failure record is built around, and an
        error of the cleanup that RAISED would take the record of the
        failure with it: the experiment would lose the very thing it
        was measuring.  An error here is an error of the cleanup, and
        it is in the record as one.
        """

        try:
            return self._cleanup()
        except Exception as exc:
            return {
                "performed": True,
                "proven": False,
                "error": repr(exc),
                "errors": [f"the cleanup could not be carried out: {exc}"],
                "facts": {
                    "workload_empty": False,
                    "bootstrap_child_gone": False,
                    "bootstrap_child_reaped": False,
                    "cgroup_removed": False,
                    "evidence_complete": False,
                    "probe_children_gone": False,
                },
                "reason": f"the cleanup could not be carried out: {exc}",
            }

    def _stop_the_probe_children(self) -> dict[str, object]:
        """Stop the children of the probes, and say what happened.

        A probe forks a child, and a child that did not exit is a
        child of the SUPERVISOR: it is a root process that nobody owns
        if the supervisor does not take it.  The kill is CHECKED, the
        corpse is reaped, and a child that could not be stopped is
        said, because a duty that was not done is not a duty that was
        done.
        """

        stopped: list[dict[str, object]] = []
        for pid in list(self.probe_children):
            state = _process_state(pid)
            if state == "alive":
                killed = True
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError as exc:
                    killed = False
                    stopped.append(
                        {"pid": pid, "killed": False, "error": repr(exc), "state": state}
                    )
                    continue
            else:
                killed = False
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                state = _process_state(pid)
                if state in ("gone", "zombie"):
                    break
                time.sleep(0.02)
            reaped = self.reap(pid)
            stopped.append(
                {
                    "pid": pid,
                    "killed": killed,
                    "state": state,
                    "reaped": reaped,
                    "gone": state in ("gone", "zombie") and bool(reaped.get("reaped")),
                }
            )
        self.probe_children = []
        left = [entry for entry in stopped if not entry.get("gone")]
        return {
            "children": stopped,
            "left": len(left),
            "proven": not left,
            "reason": (
                "every child of the probes was killed and reaped"
                if not left
                else f"{len(left)} children of the probes were left behind"
            ),
        }

    def _stop_the_child(self) -> dict[str, object]:
        """Stop the bootstrap child, if there is one, and say what happened.

        A child that was forked but not attached is a root process
        outside the workload cgroup: it is still waiting for a message
        that will never come, and it must not be left behind.
        """

        pid = self.child_pid
        if pid is None:
            return {"alive": False, "state": "gone", "reason": "there was no bootstrap child"}
        state = _process_state(pid)
        if state == "unknown":
            # An unknown is not a corpse: the state of the child could
            # not be read, and a cleanup that cannot see the child
            # cannot prove that it is gone.
            return {
                "alive": True,
                "pid": pid,
                "state": "unknown",
                "reason": "the state of the child could not be read",
            }
        if state == "alive":
            with contextlib.suppress(OSError):
                os.kill(pid, signal.SIGKILL)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            state = _process_state(pid)
            if state in ("gone", "zombie"):
                break
            time.sleep(0.02)
        # The corpse is reaped here: a child of this process that is
        # not reaped stays in the cgroup of the cgroup.procs listing,
        # and a cgroup that lists a corpse is not empty.
        reaped = self.reap(pid)
        # The child is GONE only when it is not there AND the reap of
        # the direct child was CONFIRMED: a corpse that nobody reaped
        # is still a child of this process, and a report that called
        # it gone would report a duty as a duty that was done.  The
        # reap is a fact of its own, and it is read as one.
        reaped_ok = bool(reaped.get("reaped"))
        gone = state in ("gone", "zombie") and reaped_ok
        return {
            "alive": not gone,
            "pid": pid,
            "state": "gone" if gone else state,
            "reaped": reaped,
            "reason": (
                "the child was killed and reaped"
                if gone
                else f"the child was not reaped: {reaped.get('reason', 'unknown')}"
            ),
        }

    def remove_cgroups(self) -> list[str]:
        """Remove the cgroups the supervisor created, and say what is left.

        A cgroup is removed with rmdir and not with a recursive delete:
        the control files of a cgroup are not files, and the kernel
        removes them when the cgroup goes.
        """

        left: list[str] = []
        removed: list[str] = []
        already_gone: list[str] = []
        for directory in (self.sibling_cgroup, self.workload_cgroup):
            if directory is None:
                continue
            try:
                os.rmdir(directory)
            except FileNotFoundError:
                # The cgroup was ALREADY gone: somebody else removed it,
                # and that is not the cleanup of the supervisor.
                already_gone.append(str(directory))
                continue
            except OSError as exc:
                left.append(f"{directory}: {exc}")
                continue
            removed.append(str(directory))
        # The absence is VERIFIED and not assumed: a cgroup that is
        # still there after the rmdir is a cgroup that is left behind,
        # and the proof of the cleanup needs it to be gone.
        for directory in (self.sibling_cgroup, self.workload_cgroup):
            if directory is None:
                continue
            if directory.exists():
                message = f"{directory}: the cgroup is still there"
                if message not in left:
                    left.append(message)
        self.step("cgroups-removed", removed=removed, already_gone=already_gone, left=left)
        return left


def _child_is_gone(child: dict[str, object]) -> bool:
    """Whether a child is really gone: not alive AND reaped.

    A child that was killed but not reaped is a corpse, and a corpse
    is still a child of this process: it is still in the cgroup
    listing of its cgroup, and it is still a duty.  "Not alive" is
    therefore not enough - the corpse has to have been reaped as
    well, and a child that was never forked is gone by definition.
    """

    if child.get("state") == "unknown":
        # An unknown is not a corpse: the state of the child could
        # not be read, and a child that cannot be seen is not a child
        # that is gone.
        return False
    if child.get("alive"):
        return False
    reaped = child.get("reaped")
    if isinstance(reaped, dict):
        return bool(reaped.get("reaped"))
    return True


def _state_of(pid: int) -> str:
    """The state of a process, as the kernel has it: R, S, Z, or nothing."""

    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return ""
    try:
        return raw[raw.rindex(")") + 2 :].split()[0]
    except (ValueError, IndexError):
        return ""


def _process_state(pid: int) -> str:
    """The state of a process: "alive", "zombie", "gone" or "unknown".

    A reading that FAILED is not a reading: an unreadable /proc says
    nothing about the process, and a cleanup that takes an unreadable
    file for a dead process would call a failure a success.  A CORPSE
    is not gone either: a zombie is still a task of its cgroup until
    somebody reaps it.  The four states are kept apart, and only a
    vanished entry is "gone".
    """

    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
    except FileNotFoundError:
        return "gone"
    except OSError:
        return "unknown"
    try:
        letter = raw[raw.rindex(")") + 2 :].split()[0]
    except (ValueError, IndexError):
        return "unknown"
    return "zombie" if letter == "Z" else "alive"


def _cmdline_of(pid: int) -> list[str]:
    """The command line of a process, as the kernel has it."""

    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return []
    return [part.decode("utf-8", "replace") for part in raw.split(b"\0") if part]


def signal_supervisor() -> None:
    """The supervisor is stopped the hard way, on purpose.

    This is what the crash scenario does: the supervisor gets a SIGKILL
    while the workload is still running, and the question is who cleans
    up after it.
    """

    os.kill(os.getpid(), signal.SIGKILL)


def write_all(path: str, text: str) -> None:
    """Write a file, and say when it could not be written."""

    Path(path).write_text(text)


def err_no(text: str) -> None:
    """Say what went wrong, on the standard error."""

    print(text, file=sys.stderr)


__all__ = [
    "FAULT_POINTS",
    "InjectedFailure",
    "Launch",
    "Refused",
    "Supervisor",
    "errno",
    "host",
]
