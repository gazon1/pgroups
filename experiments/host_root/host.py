"""The host this experiment needs: the facts, and the refusal.

The experiment asks the host three questions before it does anything:

- does this host have a cgroup v2 hierarchy, and may this process create a
  subtree in it (a delegated unit cgroup)?
- does this host have a systemd that delegated that subtree, and what is
  the unit policy that answers "who cleans up when the supervisor dies"?
- is there an unprivileged uid and gid for the workload?

A host that cannot answer one of these with a FACT is refused, and the
refusal says what is missing and what to do about it.  Nothing here is
guessed: the cgroup of the supervisor is read out of /proc/self/cgroup,
the unit policy is read out of systemd, and the uid is looked up in the
password database.
"""

from __future__ import annotations

import grp
import json
import os
import pwd
import subprocess
from dataclasses import dataclass, field
from pathlib import Path


class UnsupportedHost(Exception):
    """The host cannot do what this experiment needs, and says why."""

    def __init__(self, message: str, **detail: object) -> None:
        super().__init__(message)
        self.detail = detail
        """The facts behind the refusal - what was measured, not what is
        believed.  A caller that reports the refusal reports the
        evidence with it."""


def mount_point() -> Path:
    """The mount of the unified hierarchy, as the kernel has it."""

    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        head, _, tail = line.partition(" - ")
        if tail.split()[0] == "cgroup2":
            return Path(head.split()[4])
    raise UnsupportedHost(
        "cgroup v2 is not mounted: this host has no unified hierarchy to own a "
        "workload in.  Mount one with 'mount -t cgroup2 none /sys/fs/cgroup' or "
        "boot with systemd.unified_cgroup_hierarchy=1."
    )


def self_cgroup() -> str:
    """The cgroup of this process, as the kernel names it.

    The path is NEVER guessed: the supervisor runs inside a unit that
    systemd delegated, and the name of that unit's cgroup is what the
    kernel says here.
    """

    for line in Path("/proc/self/cgroup").read_text().splitlines():
        if line.startswith("0::"):
            return line[3:]
    raise UnsupportedHost(
        "this process is in no cgroup v2 group: /proc/self/cgroup names no unified "
        "hierarchy, and the supervisor must know the boundary it was given."
    )


def cgroup_dir(relative: str) -> Path:
    """The directory of a cgroup, given the path the kernel names."""

    relative = relative.lstrip("/")
    return mount_point() / relative


def kernel_release() -> str:
    """The release of the kernel, as the kernel says it."""

    return os.uname().release


def _run(argv: list[str]) -> tuple[int, str]:
    """Run a command and say what it said, without raising."""

    try:
        done = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, f"{exc}"
    return done.returncode, done.stdout.strip()


def systemd_version() -> str | None:
    """The version of the systemd of this host, or None when there is none."""

    code, out = _run(["systemctl", "--version"])
    if code != 0:
        return None
    first = out.splitlines()[0] if out else ""
    return first or None


def unit_properties(unit: str) -> dict[str, str]:
    """The properties of a systemd unit, as systemd reports them.

    An empty answer means the unit is not there, and not that the
    properties are empty: a unit that does not exist has no policy, and
    a policy that was never read is a policy nobody may rely on.
    """

    wanted = [
        "Delegate",
        "KillMode",
        "ActiveState",
        "SubState",
        "ControlGroup",
        "Result",
        "ExecMainStatus",
        "ExecMainCode",
    ]
    code, out = _run(["systemctl", "show", unit, *(f"-p{p}" for p in wanted)])
    if code != 0:
        return {}
    found: dict[str, str] = {}
    for line in out.splitlines():
        name, _, value = line.partition("=")
        if name:
            found[name] = value
    return found


def user_of(uid: int) -> str | None:
    """The name of a uid, or None when the uid has no name."""

    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return None


def group_of(gid: int) -> str | None:
    """The name of a gid, or None when the gid has no name."""

    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return None


@dataclass(frozen=True)
class WorkloadIdentity:
    """The uid and gid the workload runs under.

    A DEDICATED unprivileged identity: an identity that belongs to nobody
    else, that is not root, and that the kernel can name in a refusal.
    """

    uid: int
    gid: int

    @property
    def user(self) -> str | None:
        return user_of(self.uid)

    @property
    def group(self) -> str | None:
        return group_of(self.gid)

    @property
    def unprivileged(self) -> bool:
        return self.uid != 0 and self.gid != 0


@dataclass
class Prerequisites:
    """What the host can do, and what it cannot.

    The FACTS are what was measured.  The PROBLEMS are the things that
    make the experiment impossible here, each one with the way out of it.
    An empty list of problems means the experiment may run.
    """

    facts: dict[str, object] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)
    absent: list[str] = field(default_factory=list)
    """The prerequisites that are GENUINELY not here.

    A host that cannot do the experiment is a reason to SKIP the
    proof, and the reason says which prerequisite was missing.
    """

    broken: list[str] = field(default_factory=list)
    """The things of the EXPERIMENT itself that do not work.

    A configuration of the experiment that is broken is a reason to
    FAIL and not to skip: a test that skips when the thing it
    measures is broken measures nothing and hides the breakage.
    """

    @property
    def ok(self) -> bool:
        return not self.problems

    def refuse(self) -> None:
        """Refuse the host, with every reason at once.

        One reason at a time is a guessing game for the reader: the host
        that is missing two things is told about the first one, fixes
        it, and is told about the second one.
        """

        if self.ok:
            return
        raise UnsupportedHost(
            "this host cannot run the experiment:\n- " + "\n- ".join(self.problems),
            **self.facts,
        )


def detect(
    unit: str,
    identity: WorkloadIdentity | None = None,
    boundary: str | None = None,
) -> Prerequisites:
    """Ask the host everything the experiment needs to know.

    Nothing here starts a workload and nothing here changes the host: the
    questions are asked, and the answers are facts that a reader can
    check.

    The BOUNDARY is the cgroup the supervisor may create a subtree in.
    It defaults to the cgroup of this process - which is what the
    supervisor wants, because the supervisor runs inside the unit that
    delegated the subtree.  The driver asks about the unit's cgroup
    instead: the driver is not the supervisor, and the cgroup of the
    driver says nothing about the unit.
    """

    facts: dict[str, object] = {}
    problems: list[str] = []
    absent: list[str] = []
    broken: list[str] = []

    def note_absent(text: str) -> None:
        """A prerequisite of the host that is genuinely not here."""

        absent.append(text)
        problems.append(text)

    def note_broken(text: str) -> None:
        """A thing of the experiment itself that does not work here."""

        broken.append(text)
        problems.append(text)

    facts["kernel"] = kernel_release()
    facts["uid"] = os.geteuid()
    facts["unit"] = unit

    if os.geteuid() != 0:
        note_absent(
            "the supervisor must run as root: this process is uid "
            f"{os.geteuid()}, and a workload that drops to another uid can only be "
            "dropped by a process that may set that uid."
        )

    try:
        mount = mount_point()
    except UnsupportedHost as exc:
        facts["mount"] = None
        note_absent(str(exc))
        return Prerequisites(facts=facts, problems=problems, absent=absent, broken=broken)
    facts["mount"] = str(mount)

    try:
        relative = boundary if boundary is not None else self_cgroup()
    except UnsupportedHost as exc:
        note_absent(str(exc))
        return Prerequisites(facts=facts, problems=problems, absent=absent, broken=broken)
    facts["boundary_cgroup"] = relative
    boundary_dir = cgroup_dir(relative)
    facts["boundary"] = str(boundary_dir)
    if not boundary_dir.is_dir():
        note_absent(
            f"{boundary_dir} is not a cgroup directory: the supervisor is not in a "
            "cgroup it may work in."
        )
        return Prerequisites(facts=facts, problems=problems, absent=absent, broken=broken)

    # The delegation is measured by DOING it and undoing it: a probe
    # directory that is created and removed says more than a permission
    # bit, and it leaves nothing behind.
    probe = boundary_dir / f".poc-probe-{os.getpid()}"
    try:
        probe.mkdir()
    except OSError as exc:
        note_broken(
            f"{boundary_dir} is not delegated to this process ({exc.strerror}): the "
            "supervisor may not create a subtree there.  Run it in a systemd unit "
            "with Delegate=yes, as root."
        )
    else:
        probe.rmdir()
        facts["delegated"] = True

    # The issue asks for cgroup.subtree_control to stay EMPTY: the
    # resource controllers are not part of this proof, and a
    # controller that is on would put a policy into the measurement
    # that the measurement does not describe.  The file is read, and
    # not assumed.
    try:
        controllers = (boundary_dir / "cgroup.subtree_control").read_text().strip()
    except OSError as exc:
        controllers = ""
        note_broken(f"the subtree_control of {boundary_dir} could not be read: {exc}")
    facts["subtree_control"] = controllers
    if controllers:
        note_broken(
            f"the subtree_control of {boundary_dir} is {controllers!r}: the resource "
            "controllers are not part of this proof, and the issue asks for them to "
            "stay off."
        )

    facts["kill_supported"] = (boundary_dir / "cgroup.kill").exists()
    if not facts["kill_supported"]:
        note_absent(
            "cgroup.kill does not exist here (Linux 5.14 and later): the stop of a "
            "whole workload would have to be a kill per process, and this "
            "experiment measures the write that stops the whole subtree."
        )

    version = systemd_version()
    facts["systemd"] = version
    if version is None:
        note_absent(
            "there is no systemd on this host: the experiment measures a unit that "
            "delegates its subtree, and there is no unit here."
        )
    else:
        properties = unit_properties(unit)
        facts["unit_properties"] = properties
        if not properties:
            note_broken(
                f"the unit {unit} is not here: the supervisor must run in a unit "
                "systemd delegated (Delegate=yes), and this one is not."
            )
        else:
            if properties.get("Delegate") != "yes":
                note_broken(
                    f"the unit {unit} has Delegate={properties.get('Delegate')!r}: the "
                    "unit's subtree is not delegated to the supervisor, and the "
                    "supervisor may not create a subtree in it.  Set Delegate=yes."
                )
            facts["kill_mode"] = properties.get("KillMode")
            facts["unit_control_group"] = properties.get("ControlGroup")
            # The KillMode is the POLICY the crash is measured under:
            # the claim "systemd cleaned up after the workload" is a
            # claim about KillMode=control-group, and a drop-in that
            # changed it would leave the experiment measuring a
            # policy it does not describe.  The EFFECTIVE value is
            # asked of systemd, and a unit that says something else is
            # a broken configuration of the experiment.
            if facts["kill_mode"] != "control-group":
                note_broken(
                    f"the unit {unit} has KillMode={facts['kill_mode']!r}: the "
                    "cleanup of the crash is measured under KillMode=control-group, "
                    "and this unit would clean up under another policy."
                )

    if identity is not None:
        facts["workload_uid"] = identity.uid
        facts["workload_gid"] = identity.gid
        facts["workload_user"] = identity.user
        facts["workload_group"] = identity.group
        if not identity.unprivileged:
            note_broken(
                f"the workload identity {identity.uid}:{identity.gid} is not "
                "unprivileged: the workload must run as an identity that is not "
                "root, or the boundary it proves is not a boundary."
            )
        if identity.user is None:
            note_broken(
                f"uid {identity.uid} has no name in the password database: the "
                "workload identity must be a real host identity that the kernel "
                "can name in a refusal."
            )

    return Prerequisites(facts=facts, problems=problems, absent=absent, broken=broken)


def facts_as_json(facts: dict[str, object]) -> str:
    """The facts, as one line of JSON - the way the experiment writes them."""

    return json.dumps(facts, sort_keys=True, default=str)
