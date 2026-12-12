"""The scenarios of the experiment: what is proved, and what it is worth.

Every scenario returns a record - a dictionary of facts - and the tests read
the record.  A scenario never says what it means: it says what the kernel
did, and the test is what turns a fact into a proof.

The records are printed as one line of JSON, so that a test can read them and
a human can pipe them through jq.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from cgroup2 import UnsupportedHost, Workload, WorkloadRefused, cgroup_of, detect, take_down
from sandbox import cgroup_root, second_uid, systemd_scope, systemd_stop

CHILD = str(Path(__file__).resolve().parent / "child.py")

UNSUPPORTED_EXIT = 3
"""The exit code of a scenario that says: this host cannot do it.

The code is part of the protocol: a scenario that says "this host cannot
do it" and then fails is a failure, and a failure that is read as an
unsupported host hides the failures of the experiment behind the
failures of the host.
"""

REFUSED_EXIT = 4
"""The exit code of a scenario that says: the kernel said no."""


def _name(stem: str) -> str:
    """A name of the subtree that nobody else has.

    The pid of the supervisor is in the name: a run that crashes leaves its
    subtree behind, and the next run must not trip over it.  A subtree has
    exactly one manager, and the next run is NOT that manager.
    """

    return f"poc-{stem}-{os.getpid()}"


def _manifest(path: Path, expect: int = 1, timeout: float = 5.0) -> list[dict]:
    """Wait for the manifest to hold what it should hold, and read it."""

    deadline = time.monotonic() + timeout
    lines: list[dict] = []
    while time.monotonic() < deadline:
        if path.exists():
            lines = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
        if len(lines) >= expect:
            return lines
        time.sleep(0.02)
    return lines


class _Scratch:
    """The temporary files of one scenario, and their removal.

    Everything a scenario writes goes into a directory of its own, and
    the directory goes away when the scenario is over: a run that leaves
    its scratch behind is a run that fills the disk of the host.
    """

    def __init__(self) -> None:
        self.directory = Path(tempfile.mkdtemp(prefix="poc-scratch-"))
        try:
            # The directory is NOT sticky: a workload of another uid has to
            # be able to write the manifest, and a sticky directory (like
            # /tmp) refuses a write to a file of somebody else no matter what
            # the mode of the file says.
            self.directory.chmod(0o755)
        except OSError:
            # The directory was made and cannot be used: it goes away here,
            # and the removal does not hide the failure that brought it.
            shutil.rmtree(self.directory, ignore_errors=True)
            raise
        self._counter = 0

    def manifest(self) -> Path:
        """The file the workload writes what it saw into.

        A child that runs under another uid must be able to write it: the
        file is the only way the experiment learns what the kernel said
        to it.
        """

        path = self.directory / "manifest"
        path.write_text("")
        path.chmod(0o666)
        return path

    def marker(self) -> Path:
        """A path that does NOT exist yet.

        The marker is the writing: a file that is already there would say
        nothing about when the code of the workload ran.
        """

        self._counter += 1
        return self.directory / f"marker-{self._counter}"

    def child_script(self) -> str:
        """The child script, where a workload of another uid may read it.

        The checkout lives in the home directory of the supervisor, and a
        workload of another uid cannot walk into it.  The script is copied
        into a place everybody may read, and the copy is the same script.
        """

        target = self.directory / "child.py"
        target.write_text(Path(CHILD).read_text())
        target.chmod(0o755)
        return str(target)

    def close(self) -> str:
        """Remove the scratch, and say whether it went.

        The removal is done on every path out of the scenario, and a
        removal that fails is said so: a scratch that stays behind fills
        up the disk of the host.
        """

        try:
            shutil.rmtree(self.directory)
        except OSError as exc:
            return f"the scratch {self.directory} was not removed: {exc}"
        return ""


def _the_executable_that_others_may_run(path: str) -> str | None:
    """The file a process of another uid may run, or nothing at all.

    The file has to be executable for OTHERS, and every directory above it
    has to be walkable for others: the home directory of the supervisor is
    not, and an interpreter that lives in it cannot be run by a workload
    that is somebody else.  The path is RESOLVED first: the file that runs
    is the file the link points at, and the directories that matter are
    the ones above THAT file and not the ones above the link.  The path
    that is returned is the resolved one, so that the file that is run is
    the file that was looked at.
    """

    try:
        real = Path(path).resolve(strict=True)
    except OSError:
        # A link that points nowhere is a file nobody may run.
        return None
    try:
        if not os.stat(real).st_mode & 0o001:
            return None
    except OSError:
        return None
    directory = real.parent
    while True:
        try:
            if not os.stat(directory).st_mode & 0o001:
                return None
        except OSError:
            return None
        if directory == directory.parent:
            return str(real)
        directory = directory.parent


def _shared_interpreter() -> str:
    """An interpreter a workload of another uid may run.

    The interpreter of the supervisor is the first candidate: it is the
    one this experiment is written for.  A host whose interpreter lives
    where nobody else may go has no way to run the workload of another
    uid, and the experiment says so instead of pretending.
    """

    for candidate in (sys.executable, shutil.which("python3"), "/usr/bin/python3"):
        if not candidate:
            continue
        real = _the_executable_that_others_may_run(candidate)
        if real is not None:
            return real
    raise UnsupportedHost(
        "no interpreter that a workload of another uid may run: the boundary "
        "against a workload of another uid cannot be measured on this host."
    )


def _proc_stat(pid: int) -> dict[str, object]:
    """The fields of /proc/<pid>/stat that say who the process belongs to."""

    raw = Path(f"/proc/{pid}/stat").read_text()
    fields = raw[raw.rindex(")") + 2 :].split()
    return {
        "state": fields[0],
        "ppid": int(fields[1]),
        "pgrp": int(fields[2]),
        "session": int(fields[3]),
    }


def _alive(pid: int) -> bool:
    return Path(f"/proc/{pid}").exists()


def _state(pid: int) -> str:
    """The state of a process: R, S, Z, or gone."""

    try:
        return _proc_stat(pid)["state"]
    except (FileNotFoundError, ProcessLookupError):
        return "gone"


def _the_stop_reached_the_process(before: str, after: str) -> bool:
    """Whether the stop is what made the process end.

    A process that was already a corpse before the stop cannot be the
    proof that the stop reached it: the corpse would be there anyway.
    """

    return before not in ("Z", "gone") and after in ("Z", "gone")


def _wait_dead(pid: int, timeout: float = 2.0) -> str:
    """Wait until a process is dead, and say how it died.

    A killed child is a ZOMBIE until it is reaped.  The dying task stays
    associated with the cgroup it died in, but the kernel does not list
    it in `cgroup.procs` and does not count it as live, so the cgroup
    is empty before the reap.  So the state is looked at BEFORE the reap.
    """

    deadline = time.monotonic() + timeout
    state = _state(pid)
    while state not in ("Z", "gone") and time.monotonic() < deadline:
        time.sleep(0.01)
        state = _state(pid)
    return state


def _reap_bounded(pid: int, timeout: float = 2.0) -> str:
    """Wait for a child to end, without waiting forever.

    The wait is bounded: a child that does not end must not turn the
    scenario into a hang.  The answer says what happened: REAPED, GONE
    (the child is not there any more), TIMED OUT or UNKNOWN.
    """

    if pid <= 0:
        # A pid of zero is a group of processes and not a process.
        return "UNKNOWN"
    deadline = time.monotonic() + timeout
    while True:
        try:
            waited, _status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return "GONE"
        except OSError:
            return "UNKNOWN"
        if waited == pid:
            return "REAPED"
        if time.monotonic() >= deadline:
            return "TIMED OUT"
        time.sleep(0.01)


def _marker(marker: Path) -> dict:
    """What the child wrote down when its code ran."""

    try:
        return json.loads(marker.read_text())
    except (OSError, ValueError):
        return {}


def _optional(path: Path) -> str:
    """The content of a file the host may not have."""

    try:
        return path.read_text().strip()
    except OSError as exc:
        return f"<{exc.__class__.__name__}: {exc}>"


def _inside(cgroup: str, workload: Workload) -> bool:
    """Whether a cgroup path names the subtree of a workload.

    The path is the kernel's own name, and it depends on the view: inside a
    cgroup namespace the subtree is "/poc-..." and outside it is the whole
    path from the root of the hierarchy.  The NAME of the subtree is the
    same in both.
    """

    return cgroup.rstrip("/").endswith("/" + workload.path.name)


def scenario_host() -> dict:
    """What the host can do about a cgroup owned workload."""

    host = detect(root=cgroup_root())
    return {
        "kernel": os.uname().release,
        "mount": str(host.mount),
        "root": str(host.root),
        "delegated": host.delegated,
        "controllers": list(host.controllers),
        "kill_supported": host.kill_supported,
        # The version knows the flag or it does not; whether the call
        # WORKS here is measured by the spawn-race scenario, and this
        # report does not claim what it has not measured.
        "clone3_in_kernel": host.clone3_in_kernel,
        "clone3_available": host.clone3_available,
        "uid": os.getuid(),
        "self_cgroup": Path("/proc/self/cgroup").read_text().strip(),
    }


def scenario_ownership() -> dict:
    """The descendants stay owned after setsid, reparenting and the leader's end."""

    root = cgroup_root()
    workload = None
    scratch = None
    leader = 0
    record: dict = {}
    try:
        # The setup is inside the protection: a scratch that could not be
        # made must not leave the subtree of the workload behind.
        workload = Workload.create(root, _name("ownership"))
        scratch = _Scratch()
        manifest = scratch.manifest()
        leader = workload.spawn_attached([sys.executable, CHILD, "leader", str(manifest), "2"])
        notes = _manifest(manifest, expect=3)
        descendants = [note["pid"] for note in notes if note.get("role") == "descendant"]
        # The leader ends; the descendants are reparented.  The wait is
        # bounded: a leader that does not end must not hang the scenario.
        reaped = _reap_bounded(leader)

        members = workload.members()
        record = {
            "spawn": "attach+barrier",
            "leader": leader,
            "the_leader_was_reaped": reaped,
            "descendants": descendants,
            "members_after_leader_exit": list(members),
            "descendants_still_members": all(pid in members for pid in descendants),
            "survivor_stats": {str(pid): _proc_stat(pid) for pid in descendants if _alive(pid)},
            "leader_gone": not _alive(leader),
        }
    finally:
        if workload is not None:
            try:
                # The leader is a child of the supervisor: a killed child
                # is a zombie until it is reaped, and a zombie is a task
                # of its parent.
                record["cleanup"] = _cleanup(workload, (leader,))
            except Exception as exc:
                # A cleanup that fails must not hide the failure that
                # brought us here.
                record["cleanup"] = f"the cleanup of the workload failed: {exc}"
        if scratch is not None:
            record["scratch"] = scratch.close()
    return record


def scenario_spawn_race() -> dict:
    """The three ways in: the kernel places the child, or the child waits.

    The window of the attach path is measured, not assumed: the child runs
    user code at once, and the attachment is delayed on purpose.
    """

    root = cgroup_root()
    record: dict = {}
    scratch = _Scratch()
    try:
        record = _spawn_race(root, scratch)
    finally:
        # The scratch goes away whatever happens: a scenario that leaves
        # its files behind is a scenario that fills the disk of the host.
        record["scratch"] = scratch.close()
    return record


def _the_members_of_the_group(pgid: int) -> list[int]:
    """The pids in a process group, read out of /proc.

    The group is asked about and not signalled: a group whose leader is
    gone may name another group's processes by now, and a measurement
    that signals a number it does not own is not a measurement.
    """

    members: list[int] = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            stat = _proc_stat(pid)
        except (FileNotFoundError, ProcessLookupError, ValueError):
            continue
        if stat["pgrp"] == pgid:
            members.append(pid)
    return sorted(members)


def scenario_daemon() -> dict:
    """The daemon that leaves the group: the two stops are not the same stop.

    An invocation leads a process group of its own, a daemon it started
    leaves that group with setsid(2), and the invocation is over.  The
    daemon keeps running, and the two stops are measured on it: the stop
    of the GROUP the invocation owned, and the stop of the CGROUP the
    invocation was born in.  The first one has no member left; the second
    one reaches the daemon.
    """

    root = cgroup_root()
    workload = None
    scratch = None
    invocation = 0
    record: dict = {}
    try:
        workload = Workload.create(root, _name("daemon"))
        scratch = _Scratch()
        manifest = scratch.manifest()
        invocation = workload.spawn_attached([sys.executable, CHILD, "invocation", str(manifest)])
        notes = _manifest(manifest, expect=2)
        daemon = next((note["pid"] for note in notes if note.get("role") == "daemon"), 0)
        # The invocation is over: it is reaped, and its group is asked about.
        reaped = _reap_bounded(invocation)
        members = list(workload.members())
        stat = _proc_stat(daemon) if daemon else {}
        record = {
            "invocation": invocation,
            "the_invocation_was_reaped": reaped,
            "daemon": daemon,
            "the_daemon_is_a_member_of_the_workload": daemon in members,
            "the_members_of_the_workload": members,
            "the_daemon_leads_a_group_of_its_own": stat.get("pgrp") == daemon,
            "the_group_of_the_invocation_has_no_members": _the_members_of_the_group(invocation)
            == [],
            "the_members_of_the_group_of_the_invocation": _the_members_of_the_group(invocation),
            "the_daemon_is_alive_after_the_invocation": _alive(daemon),
            "the_state_of_the_daemon_before_the_stop": _state(daemon),
            "the_pid_of_the_daemon_is_the_host_pid": Path(f"/proc/{daemon}").exists(),
        }
        # The stop of the cgroup: the daemon is a member of it, and the
        # daemon is in a group of its own - so this is the stop that has to
        # reach it.
        workload.kill()
        record["the_state_of_the_daemon_after_the_cgroup_stop"] = _wait_dead(daemon)
        record["the_cgroup_stop_reached_the_daemon"] = _the_stop_reached_the_process(
            record["the_state_of_the_daemon_before_the_stop"],
            record["the_state_of_the_daemon_after_the_cgroup_stop"],
        )
        record["state_after_the_stop"] = workload.membership().state
        return record
    finally:
        if workload is not None:
            try:
                record["cleanup"] = _cleanup(workload, (invocation,))
            except Exception as exc:
                record["cleanup"] = f"the cleanup of the workload failed: {exc}"
        if scratch is not None:
            record["scratch"] = scratch.close()


def _spawn_race(root: Path, scratch: _Scratch) -> dict:
    """The three ways in, and the cleanup of each of them."""

    record: dict = {}

    # 1. clone3(CLONE_INTO_CGROUP): the kernel places the child - or refuses.
    workload = Workload.create(root, _name("race-clone3"))
    marker = scratch.marker()
    measured = scratch.marker()
    clone_pid = 0
    measured_pid = 0
    try:
        try:
            spawned = workload.spawn_clone3([sys.executable, CHILD, "marker", str(marker)])
            pid = spawned
            clone_pid = spawned
        except UnsupportedHost as exc:
            record["clone3"] = {
                "placed": False,
                "the_call_was_accepted": bool(exc.detail),
                "refused": str(exc),
                "the_call_was_refused": not exc.detail,
                "the_call_was_accepted_but_the_child_was_not_placed": bool(exc.detail),
                "evidence": exc.detail,
                "cgroup_of_the_code": _marker(marker).get("cgroup"),
            }
        else:
            deadline = time.monotonic() + 5
            while not marker.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            code_cgroup = str(_marker(marker).get("cgroup") or "")
            record["clone3"] = {
                # The placement is the CHILD's own answer: the syscall
                # was accepted is not the same fact as the child being
                # in the subtree when its code ran.
                "placed": _inside(code_cgroup, workload),
                "the_call_was_accepted": True,
                "the_call_was_refused": False,
                "the_call_was_accepted_but_the_child_was_not_placed": False,
                "pid": pid,
                "in_cgroup_when_the_code_ran": workload.contains(pid),
                "marker_written": marker.exists(),
                "cgroup_of_the_code": code_cgroup,
                # The placement is told apart: PLACED is a child that is
                # in the subtree, EXITED is a child that had already left
                # when the placement was checked, and MISPLACED is a child
                # that is alive somewhere else.  An EXITED placement is a
                # run only when the program proved that it ran - the marker
                # is the proof.
                "placement": spawned.placement.state,
                "the_workload_is_running": spawned.running,
                "the_program_ran": marker.exists(),
            }
        # The MEASUREMENT: the same call, with nobody verifying it.  The
        # child is given the time to say where IT is, so that the answer
        # does not depend on the parent reading a file in a hurry.
        try:
            measured_child = workload.clone3_into([sys.executable, CHILD, "marker", str(measured)])
            measured_pid = measured_child
        except UnsupportedHost as exc:
            record["clone3_measured"] = {
                "the_call_was_refused": True,
                "refused": str(exc),
            }
        else:
            deadline = time.monotonic() + 5
            while not measured.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            record["clone3_measured"] = {
                "the_call_was_refused": False,
                "pid": measured_pid,
                "in_the_subtree": workload.contains(measured_pid),
                "cgroup_of_the_child": cgroup_of(measured_pid),
                "cgroup_of_the_code": _marker(measured).get("cgroup"),
                # The measurement is not refused: the placement is said,
                # and a child that is alive outside the subtree is
                # MISPLACED rather than a failure of the measurement.
                "placement": measured_child.placement.state,
            }
            # The child is stopped AND reaped here, and the answer says
            # whether it went: a child that is not reaped is a zombie,
            # and a zombie is a task of its parent.
            record["clone3_measured"]["taken_down"] = take_down(measured_pid)
        workload.kill()
        workload.wait_empty(5.0)
    finally:
        # Both children are ours: the one that was verified and the one
        # that was not.  The cleanup reaps whatever is left.
        record["cleanup_clone3"] = _cleanup(workload, (clone_pid, measured_pid))

    # 2. fork and attach, with the attachment delayed: the code runs first.
    workload = Workload.create(root, _name("race-attach"))
    marker = scratch.marker()
    pid = 0
    try:
        pid = workload.spawn_attached(
            [sys.executable, CHILD, "marker", str(marker)],
            barrier=False,
            attach_delay=0.5,
        )
        deadline = time.monotonic() + 5
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        ran = _marker(marker)
        record["attach_without_barrier"] = {
            "pid": pid,
            "code_ran_before_the_attachment": marker.exists(),
            "in_cgroup_now": workload.contains(pid),
            "cgroup_of_the_code": ran.get("cgroup"),
            "code_ran_inside_the_workload": _inside(str(ran.get("cgroup", "")), workload),
        }
        workload.kill()
        workload.wait_empty(5.0)
    finally:
        record["cleanup_attach"] = _cleanup(workload, (pid,))

    # 3. fork and attach behind a barrier: the code waits for the attachment.
    #    The gate is opened BY HAND, so the window is looked at WHILE it is
    #    open: the marker must not be there yet, and the child must not be in
    #    the subtree yet.
    workload = Workload.create(root, _name("race-barrier"))
    marker = scratch.marker()
    gate_pid = 0
    try:
        gate = workload.spawn_gated([sys.executable, CHILD, "marker", str(marker)])
        gate_pid = gate.pid
        time.sleep(0.5)  # the window is open, and the child is waiting
        during = {
            "marker_written_during_the_window": marker.exists(),
            "in_cgroup_during_the_window": workload.contains(gate.pid),
        }
        workload.attach(gate.pid)
        gate.open()
        deadline = time.monotonic() + 5
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        ran = _marker(marker)
        record["attach_with_barrier"] = {
            "pid": gate.pid,
            **during,
            "marker_written_after_the_gate": marker.exists(),
            "in_cgroup_when_the_code_ran": workload.contains(gate.pid),
            "cgroup_of_the_code": ran.get("cgroup"),
            "code_ran_inside_the_workload": _inside(str(ran.get("cgroup", "")), workload),
        }
        workload.kill()
        workload.wait_empty(5.0)
    finally:
        record["cleanup_barrier"] = _cleanup(workload, (gate_pid,))

    return record


def scenario_kill() -> dict:
    """The whole-workload stop, and the independent confirmation of it."""

    root = cgroup_root()
    workload = Workload.create(root, _name("kill"))
    record: dict = {}
    # Every child that was started is registered as it is started: a spawn
    # that fails must not hide the children that came before it.
    children: list[int] = []
    try:
        nested = workload.path / "nested"
        nested.mkdir()
        leader = workload.spawn_attached([sys.executable, CHILD, "ignore-term"])
        children.append(leader)
        member = workload.spawn_attached([sys.executable, CHILD, "ignore-term"])
        children.append(member)
        with open(nested / "cgroup.procs", "w") as handle:
            handle.write(str(member))
        record["members_before"] = list(workload.members())
        record["nested_members_before"] = list(
            int(part) for part in (nested / "cgroup.procs").read_text().split()
        )
        # The state BEFORE the stop: a process that is already a zombie
        # would make the stop look good without the stop doing anything.
        record["state_before_kill"] = {
            "leader": _state(leader),
            "nested_member": _state(member),
        }
        # The stop may only be credited with what it did: a leader that
        # was already a corpse before the stop would make the stop look
        # good without the stop having done anything.
        record["the_leader_was_alive_before_the_kill"] = record["state_before_kill"][
            "leader"
        ] not in ("Z", "gone")

        # The polite signal is ignored on purpose: the stop has to be the
        # hard one to be worth measuring.
        workload.kill()
        record["leader_state_after_kill"] = _wait_dead(leader)
        record["nested_member_state_after_kill"] = _wait_dead(member)
        record["stop_reached_the_ignoring_process"] = _the_stop_reached_the_process(
            record["state_before_kill"]["leader"],
            record["leader_state_after_kill"],
        )
        # A killed child is a zombie until it is reaped.  The dying task
        # stays associated with the cgroup, but the kernel does not list
        # it in `cgroup.procs` and does not count it as live.  This is
        # measured here and not assumed.
        record["the_state_of_the_subtree_before_the_reap"] = workload.membership().state
        record["the_members_before_the_reap"] = list(workload.members())
        record["the_children_were_zombies_before_the_reap"] = {
            str(pid): _state(pid) for pid in (leader, member)
        }
        # The reap is bounded as well: a member that does not end must
        # not hang the scenario, and a member that was not reaped is said
        # to be so.
        record["reaped_after_kill"] = {str(pid): _reap_bounded(pid) for pid in (leader, member)}
        answer = workload.wait_empty(5.0)
        record["state_after_kill"] = answer.state
        record["nested_state_after_kill"] = "populated 0" in (nested / "cgroup.events").read_text()
        record["members_after"] = list(workload.members())
        record["leader_gone"] = not _alive(leader)
        record["nested_member_gone"] = not _alive(member)

        # The stop is idempotent, and an empty workload is stopped again.
        workload.kill()
        workload.kill()
        record["repeated_kill"] = "accepted"
        record["state_after_repeated_kill"] = workload.membership().state
        return record
    finally:
        record["cleanup"] = _cleanup(workload, tuple(children))


def scenario_migration() -> dict:
    """Can the workload leave?  The answer is about the privilege model."""

    root = cgroup_root()
    record: dict = {}
    scratch = None
    # The workloads are made INSIDE the region that cleans up: a workload
    # that is made and then not made (the second one fails) must not be
    # left behind on the host.
    workload = None
    sibling = None
    # Every child that was started is registered as it is started: a spawn
    # that fails must not hide the children that came before it.
    children: list[int] = []
    try:
        workload = Workload.create(root, _name("migration"))
        sibling = Workload.create(root, _name("migration-target"))
        scratch = _Scratch()
        manifest = scratch.manifest()
        sibling_pid = workload.spawn_attached(
            [sys.executable, CHILD, "escape", str(sibling.path), str(manifest)]
        )
        children.append(sibling_pid)
        # The same attempt towards a cgroup this process does NOT own: the
        # root of the real hierarchy, which belongs to the superuser.  This
        # is the attempt that has to fail, and it is the one that proves the
        # boundary is a PERMISSION boundary.
        real_root = Path("/sys/fs/cgroup")
        root_pid = workload.spawn_attached(
            [sys.executable, CHILD, "escape", str(real_root), str(manifest)]
        )
        children.append(root_pid)
        notes = _manifest(manifest, expect=2)
        escapes = [n for n in notes if n.get("role") == "escape"]
        # The notes are matched by the DESTINATION and not by the order:
        # two children write two lines, and the order is a race.
        by_destination = {note.get("destination"): note for note in escapes}
        sibling_note = by_destination.get(str(sibling.path / "cgroup.procs"), {})
        root_note = by_destination.get(str(real_root / "cgroup.procs"), {})
        still_member = workload.contains(sibling_pid)
        record = {
            "pid": sibling_pid,
            "moved": sibling_note.get("moved"),
            "error": sibling_note.get("error"),
            "cgroup_of_the_workload_after_the_escape": sibling_note.get("own_cgroup"),
            "still_in_the_workload": still_member,
            "containment": "CONTAINED" if still_member else "ESCAPED",
            "workload_members": list(workload.members()),
            "sibling_members": list(sibling.members()),
            "root_owned_attempt": {
                "pid": root_pid,
                "destination": str(real_root),
                "destination_owner_uid": (real_root / "cgroup.procs").stat().st_uid,
                "moved": root_note.get("moved"),
                "error": root_note.get("error"),
                "errno": root_note.get("errno"),
                "refused": not root_note.get("moved", False),
                "cgroup_of_the_workload_after_the_attempt": root_note.get("own_cgroup"),
            },
        }
    finally:
        if workload is not None:
            record["cleanup"] = _cleanup(workload, tuple(children))
        if sibling is not None:
            record["cleanup_sibling"] = _cleanup(sibling)
        if scratch is not None:
            record["scratch"] = scratch.close()
    return record


def scenario_supervisor_death() -> dict:
    """The supervisor dies.  The workload is still there, and the cgroup owns it."""

    root = cgroup_root()
    workload = Workload.create(root, _name("supervisor"))
    member = workload.spawn_attached([sys.executable, CHILD, "ignore-term"])
    record = {
        "workload_name": workload.path.name,
        "member": member,
        "members": list(workload.members()),
        "sandboxed": bool(os.environ.get("POC_CGROUP_ROOT")),
    }
    print(json.dumps(record), flush=True)
    while True:  # the supervisor waits to be killed
        time.sleep(3600)


def scenario_containment() -> dict:
    """The workload of ANOTHER uid cannot leave the subtree.

    This is the other half of the migration scenario: there the workload
    had the same uid as the supervisor and it LEFT, and here the workload
    has another uid and the kernel refuses the very same write.
    """

    other = second_uid()
    if other is None:
        raise UnsupportedHost(
            "this host gives the sandbox no second uid: the boundary against a "
            "workload of another uid cannot be measured here.  A host with a "
            "subordinate id range (newuidmap) can."
        )
    root = cgroup_root()
    record: dict = {}
    scratch = None
    workload = None
    sibling = None
    children: list[int] = []
    try:
        workload = Workload.create(root, _name("containment"))
        sibling = Workload.create(root, _name("containment-target"))
        scratch = _Scratch()
        manifest = scratch.manifest()
        pid = workload.spawn_attached(
            [
                _shared_interpreter(),
                scratch.child_script(),
                "escape",
                str(sibling.path),
                str(manifest),
            ],
            uid=other,
        )
        children.append(pid)
        notes = _manifest(manifest, expect=1)
        note = next((n for n in notes if n.get("role") == "escape"), {})
        still_member = workload.contains(pid)
        record = {
            "uid_of_the_supervisor": os.getuid(),
            "uid_of_the_workload": note.get("uid"),
            "moved": note.get("moved"),
            "error": note.get("error"),
            "errno": note.get("errno"),
            "destination": note.get("destination"),
            "destination_owner_uid": note.get("destination_owner_uid"),
            "still_in_the_workload": still_member,
            "containment": "CONTAINED" if still_member else "ESCAPED",
            "sibling_members": list(sibling.members()),
            "workload_members": list(workload.members()),
        }
    finally:
        if workload is not None:
            record["cleanup"] = _cleanup(workload, tuple(children))
        if sibling is not None:
            record["cleanup_sibling"] = _cleanup(sibling)
        if scratch is not None:
            record["scratch"] = scratch.close()
    return record


def scenario_resources() -> dict:
    """Ownership and resource control are two things, and this is only one."""

    root = cgroup_root()
    workload = Workload.create(root, _name("resources"))
    record: dict = {}
    try:
        record = {
            "controllers_offered_to_the_workload": _optional(root / "cgroup.controllers").split(),
            "subtree_control_of_the_parent": _optional(root / "cgroup.subtree_control").split(),
            "controllers_of_the_workload": _optional(workload.path / "cgroup.controllers").split(),
            "subtree_control_of_the_workload": _optional(
                workload.path / "cgroup.subtree_control"
            ).split(),
            "pids_max": _optional(workload.path / "pids.max"),
            "memory_max": _optional(workload.path / "memory.max"),
            "cpu_max": _optional(workload.path / "cpu.max"),
        }
    finally:
        record["cleanup"] = _cleanup(workload)
    return record


def scenario_systemd() -> dict:
    """The scope the USER manager owns, beside the subtree we own ourselves."""

    unit = f"poc-scope-{os.getpid()}.scope"
    path, manager = systemd_scope([sys.executable, CHILD, "sleep", "60"], unit)
    record: dict = {}
    try:
        stat = path.stat()
        record = {
            "unit": unit,
            "cgroup": str(path),
            "owner_uid": stat.st_uid,
            "owner_gid": stat.st_gid,
            "members": [int(part) for part in (path / "cgroup.procs").read_text().split()],
            "populated": "populated 1" in (path / "cgroup.events").read_text(),
            "procs_mode": oct((path / "cgroup.procs").stat().st_mode & 0o777),
            "created_by_us": False,
        }
    finally:
        try:
            # The stop is part of the measurement: the scope is asked to
            # stop, and what the user manager did with it is what is
            # reported.
            record["stopped"] = json.loads(systemd_stop(unit))
        finally:
            # The manager is waited for WHATEVER the stop of the scope
            # did: a manager that is not reaped is a zombie of the
            # supervisor, and a scope that is not stopped is a scope that
            # outlives the experiment.
            try:
                manager.wait(timeout=10)
            except subprocess.TimeoutExpired:
                manager.kill()
                # The kill is a signal, not a reap: the manager is waited
                # for again, or it stays a zombie of the supervisor.
                try:
                    manager.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    record["the_manager_is_still_running"] = True
                else:
                    record["the_manager_is_still_running"] = False
            else:
                record["the_manager_is_still_running"] = False
            deadline = time.monotonic() + 5
            while path.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            record["the_scope_is_gone"] = not path.exists()
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and any(
                _alive(pid) and _state(pid) in ("S", "R") for pid in record.get("members", [])
            ):
                time.sleep(0.02)
            record["the_workload_is_running"] = any(
                _alive(pid) and _state(pid) in ("S", "R") for pid in record.get("members", [])
            )
    return record


def _the_cgroups_below(path: Path, problems: list[str]) -> list[Path]:
    """The cgroups below a path: the directories, and not the files.

    The list is in the order they may be removed in: a cgroup with a child
    cannot be removed, so the CHILD goes first and the list is DEEPEST
    first.  A hierarchy of any depth is walked all the way down.

    A directory that cannot be listed is reported: an enumeration that
    failed is not an empty hierarchy, and a cleanup that cannot tell the
    difference says nothing about what it left behind.
    """

    found: list[Path] = []
    try:
        entries = sorted(path.iterdir())
    except OSError as exc:
        problems.append(f"the cgroups below {path} could not be listed: {exc}")
        return found
    for entry in entries:
        try:
            mode = entry.stat().st_mode
        except OSError as exc:
            problems.append(f"the cgroup {entry} could not be read: {exc}")
            continue
        if not stat.S_ISDIR(mode):
            continue
        found.extend(_the_cgroups_below(entry, problems))
        found.append(entry)
    return found


def _cleanup(workload: Workload, pids: tuple[int, ...] = ()) -> str:
    """Stop the workload, reap its children, and remove the subtree.

    The children of the supervisor are reaped here: a killed child is a
    ZOMBIE until it is reaped, and a zombie is a task of its parent, so
    a supervisor that does not reap what it started leaves its children
    behind.  (The dying task stays associated with the cgroup, but the
    kernel does not list it in `cgroup.procs` and does not count it as
    live, so the subtree is empty before the reap.)

    The answer is what is left: an empty string when the subtree is
    gone, and the reason when it is not.  A cleanup that fails silently
    is a measurement that says nothing about what it left behind.
    """

    problems: list[str] = []
    try:
        workload.kill()
    except (UnsupportedHost, WorkloadRefused) as exc:
        # The stop of the workload was refused, and a refusal that is not
        # reported is a cleanup that looks better than it was.
        problems.append(f"the workload was not stopped: {exc}")
    except OSError as exc:
        # The kernel said no in another way, and the cleanup goes on: the
        # children are reaped and the subtree is removed all the same.
        problems.append(f"the workload was not stopped: {exc}")
    for pid in pids:
        if pid <= 0:
            # The pid 0 means "any child of the supervisor" to waitpid,
            # and a child that was never started must not be waited for.
            continue
        answer = _reap(pid)
        if answer == "ALIVE":
            problems.append(f"the child {pid} is still running")
        elif answer == "UNKNOWN":
            # UNKNOWN is not ALIVE: the state of the child could not be
            # established, and it is not established that it runs.
            problems.append(f"the state of the child {pid} could not be established")
    try:
        workload.wait_empty(2.0)
    except (UnsupportedHost, WorkloadRefused) as exc:
        problems.append(f"the emptiness of the workload was not established: {exc}")
    except OSError as exc:
        problems.append(f"the emptiness of the workload was not established: {exc}")
    # The cgroups BELOW the workload are removed as well: a cgroup with a
    # child cannot be removed, and the child would stay on the host for
    # ever.
    for nested in _the_cgroups_below(workload.path, problems):
        try:
            nested.rmdir()
        except OSError as exc:
            problems.append(f"the nested cgroup {nested} was left behind: {exc}")
    try:
        workload.destroy()
    except (UnsupportedHost, WorkloadRefused) as exc:
        problems.append(str(exc))
    except OSError as exc:
        problems.append(f"the subtree of the workload was not removed: {exc}")
    return "; ".join(problems)


def _reap(pid: int, timeout: float = 1.0) -> str:
    """Wait for a child of the supervisor, and stop it if it does not die.

    A child of the supervisor is stopped by the stop of the subtree - but
    a child that walked out of the subtree is not.  It is our child all
    the same, so it is stopped here, and the answer says what happened.
    """

    if pid <= 0:
        # A pid of zero is a group of processes and not a process.
        return "UNKNOWN"
    deadline = time.monotonic() + timeout
    while True:
        try:
            waited, _status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return "GONE"
        except OSError:
            return "UNKNOWN"
        if waited == pid:
            return "GONE"
        if time.monotonic() >= deadline:
            break
        time.sleep(0.01)
    with contextlib.suppress(OSError):
        os.kill(pid, signal.SIGKILL)
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        try:
            waited, _status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return "GONE"
        except OSError:
            return "UNKNOWN"
        if waited == pid:
            return "GONE"
        time.sleep(0.01)
    return "ALIVE"


SCENARIOS = {
    "host": scenario_host,
    "ownership": scenario_ownership,
    "daemon": scenario_daemon,
    "spawn-race": scenario_spawn_race,
    "kill": scenario_kill,
    "migration": scenario_migration,
    "containment": scenario_containment,
    "supervisor-death": scenario_supervisor_death,
    "resources": scenario_resources,
    "systemd": scenario_systemd,
}


def main(argv: list[str]) -> int:
    if len(argv) != 1 or argv[0] not in SCENARIOS:
        print(f"usage: scenarios.py {{{'|'.join(SCENARIOS)}}}", file=sys.stderr)
        return 2
    try:
        record = SCENARIOS[argv[0]]()
    except UnsupportedHost as exc:
        print(json.dumps({"unsupported": str(exc)}), flush=True)
        return UNSUPPORTED_EXIT
    except WorkloadRefused as exc:
        print(json.dumps({"refused": str(exc)}), flush=True)
        return REFUSED_EXIT
    print(json.dumps(record), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
