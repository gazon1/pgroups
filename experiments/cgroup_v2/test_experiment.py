"""The proofs of the experiment, as tests.

Every test runs ONE scenario and reads the one line of JSON the scenario
prints.  The scenario says what the kernel did; the test says what it
means.  The two are apart on purpose: a scenario that says "it works" is
a scenario that cannot be wrong.

The tests skip, with a reason, on a host that cannot do the experiment: no
cgroup v2, no delegation, no namespaces.  They never skip on a host that
can do it and does not - that is a failure, and it is the whole point.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import json
import os
import select
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import cast

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import cgroup2  # noqa: E402
import child  # noqa: E402
import sandbox  # noqa: E402
import scenarios  # noqa: E402
from cgroup2 import (  # noqa: E402
    UnsupportedHost,
    Workload,
    WorkloadRefused,
    cgroup_dir,
    detect,
    self_cgroup_path,
)

RUNNER = str(HERE / "run_in_sandbox.py")
CHILD = str(HERE / "child.py")
TIMEOUT = 60
PR_SET_CHILD_SUBREAPER = 36
"""prctl(2): the setting that makes a process the reaper of the orphans
of its own children."""
RECORDS: dict[str, dict] = {}


def _a_directory(tmp_path: Path, name: str = "not-a-cgroup") -> Workload:
    """A handle for a directory that is NOT a cgroup.

    It is a real handle of a real directory that this process created,
    and the kernel is never asked about it: the tests that need a handle
    of their own make one the honest way.  The class of a handle may not
    be subclassed - a subclass could refuse the check that says who owns
    the subtree - so the stand-in is a directory, not a subclass.
    """

    return Workload.create(tmp_path, name)


def _probe_sandbox() -> tuple[bool, str]:
    """Whether the namespaces of the privilege model can be had here.

    The probe is done in a child, because the namespaces cannot be undone:
    a probe that unshared in the test process would take the test process
    with it.  A cgroup namespace is the sign of a real sandbox: the path of
    the cgroup of the child is the root of the namespace, and not the whole
    path from the root of the hierarchy.

    A host that says it cannot do it is a fact and not a failure: the
    namespaces are not there, or the host says so itself.  A runner that
    fails for any other reason is a failure, and it must not turn the
    sandbox off silently - a broken sandbox that nobody looks at is a
    suite that measures nothing.
    """

    result = subprocess.run(
        [sys.executable, RUNNER, "host"],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    if not lines:
        pytest.fail("the sandbox said nothing")
    try:
        said = json.loads(lines[-1])
    except ValueError:
        # A sandbox that says something that is not JSON has broken the
        # protocol, and a broken protocol is not an answer: it is a
        # failure, and it may not turn the sandbox off silently.
        pytest.fail(f"the sandbox said something that is not JSON: {lines[-1]!r}")
    if not isinstance(said, dict):
        pytest.fail(f"the sandbox said something that is not a record: {lines[-1]!r}")
    if (
        result.returncode == sandbox.SANDBOX_UNAVAILABLE_EXIT
        and said.get("sandbox") == "unavailable"
    ):
        # The runner said that the namespaces are not there: that is the
        # answer, and not a failure of the experiment.  The exit code
        # alone is not the answer: the record says it too.
        return False, str(said.get("reason", "the host gives no namespaces"))
    if result.returncode == sandbox.SANDBOX_BROKEN_EXIT and said.get("sandbox") == "broken":
        # The namespaces were entered and they cannot be used: the host
        # cannot give a sandbox that works, and the answer is the same.
        return False, f"the sandbox is broken: {said.get('reason', '')}"
    record, why = _the_record_of(result, "the sandbox runner")
    if why is not None:
        # The scenario said, in the protocol of the experiment, that this
        # host cannot do it.
        return False, why
    if record.get("self_cgroup", "").strip() != "0::/":
        return False, "the sandbox did not get a cgroup namespace"
    return True, ""


def _the_record_of(result: subprocess.CompletedProcess, what: str) -> tuple[dict, str | None]:
    """The record of a run, and the reason the host cannot do it, if so.

    The EXIT CODE is part of the answer: a run that says "this host
    cannot do it" and then fails has failed, and a failure that is read
    as an unsupported host hides the failures of the experiment behind
    the failures of the host.  Only the exit code that says "unsupported"
    together with a record that says it is an unsupported host.
    """

    lines = [line for line in result.stdout.splitlines() if line.strip()]
    if not lines:
        pytest.fail(f"the {what} said nothing: {result.stderr.strip()}")
    try:
        record = json.loads(lines[-1])
    except ValueError:
        # A scenario that says something that is not JSON has broken the
        # protocol, and a broken protocol is not a result.
        pytest.fail(f"the {what} said something that is not JSON: {lines[-1]!r}")
    if not isinstance(record, dict):
        pytest.fail(f"the {what} said something that is not a record: {lines[-1]!r}")
    if result.returncode == scenarios.UNSUPPORTED_EXIT and record.get("unsupported"):
        return record, str(record["unsupported"])
    if result.returncode == scenarios.REFUSED_EXIT and record.get("refused"):
        pytest.fail(record["refused"])
    if result.returncode != 0:
        pytest.fail(
            f"the {what} failed with the exit code {result.returncode}: {result.stderr.strip()}"
        )
    if record.get("unsupported") or record.get("refused"):
        # A record that says the host cannot do it, with an exit code that
        # says it did it anyway: the protocol is broken, and a broken
        # protocol cannot be read as a result.
        pytest.fail(
            f"the {what} reported a refusal with the exit code {result.returncode}: "
            f"{result.stderr.strip()}"
        )
    return record, None


def _the_systemd_record(result: subprocess.CompletedProcess) -> dict:
    """The record of the systemd scenario, and the skip of a host without one."""

    record, why = _the_record_of(result, "systemd scenario")
    if why is not None:
        pytest.skip(f"this host has no user manager to ask: {why}")
    return record


@pytest.fixture(scope="session")
def host():
    """What the host can do - or the reason it cannot."""

    try:
        return detect()
    except UnsupportedHost as exc:
        pytest.skip(str(exc))


@pytest.fixture(scope="session")
def mode(host) -> str:
    """How the scenarios are run here: in the namespaces, or plainly.

    The namespaces are the privilege model of the experiment: a supervisor
    that is not root needs them for clone3.  A host that does not give
    them cannot show that part of the model, and the scenarios say so
    instead of pretending.
    """

    available, _why = _probe_sandbox()
    if not available:
        return "plain"
    return "sandboxed"


def run(scenario: str, mode: str) -> dict:
    """Run one scenario and read the one line of JSON it prints."""

    key = f"{mode}:{scenario}"
    if key in RECORDS:
        return RECORDS[key]
    if mode == "sandboxed":
        argv = [sys.executable, RUNNER, scenario]
    else:
        argv = [sys.executable, str(HERE / "scenarios.py"), scenario]
    result = subprocess.run(argv, capture_output=True, text=True, timeout=TIMEOUT)
    record, why = _the_record_of(result, f"scenario {scenario}")
    if why is not None:
        # The scenario said, in the protocol of the experiment, that this
        # host cannot do it - and it said so with the exit code that says
        # it and with nothing else.
        pytest.skip(why)
    RECORDS[key] = record
    return record


def _state(pid: int) -> str:
    """The state of a process: R, S, Z, or gone.

    The state is what tells a living process from a corpse: a killed
    process that nobody reaped is still a ZOMBIE, and a zombie has a
    /proc entry that says it is still there.
    """

    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
    except (FileNotFoundError, ProcessLookupError):
        return "gone"
    return raw[raw.rindex(")") + 2 :].split()[0]


def _reap_within(pid: int, seconds: float = 10.0) -> int:
    """Wait for a child to end, with a deadline, and reap it.

    A test that waits without a deadline is a test that can hang the
    suite: a child that does not end is killed and reaped here, and the
    test fails instead of waiting.
    """

    deadline = time.monotonic() + seconds
    while True:
        try:
            waited, status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            # Nobody waits for the child any more: it is gone.
            return 0
        if waited == pid:
            return os.waitstatus_to_exitcode(status)
        if time.monotonic() >= deadline:
            with contextlib.suppress(OSError):
                os.kill(pid, 9)
            # The reap after the kill is bounded as well: a child that
            # cannot be reaped must not hang the suite, and a blocking
            # wait would be exactly that hang.
            end = time.monotonic() + 5
            while time.monotonic() < end:
                try:
                    waited, _status = os.waitpid(pid, os.WNOHANG)
                except (ChildProcessError, OSError):
                    break
                if waited == pid:
                    break
                time.sleep(0.02)
            pytest.fail(f"the child {pid} did not end")
        time.sleep(0.02)


def _read_within(fd: int, size: int, seconds: float = 10.0) -> bytes:
    """Read from a descriptor, with a deadline.

    A test that reads without a deadline is a test that can hang the
    suite: a child that does not answer must not hold the test for ever.
    """

    deadline = time.monotonic() + seconds
    left = deadline - time.monotonic()
    if left <= 0:
        pytest.fail("the pipe was not read at all")
    ready, _, _ = select.select([fd], [], [], left)
    if not ready:
        pytest.fail(f"the pipe said nothing in {seconds} seconds")
    return os.read(fd, size)


def _adopt_the_orphans() -> None:
    """Make this process the reaper of the orphans of its own children.

    A test that waits for a process it did not fork cannot reap it, and
    a corpse that nobody reaps is a corpse for ever.  The kernel has a
    setting for that: a subreaper adopts the orphans of its children.
    The setting is turned off again when the test is done.
    """

    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    if libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        pytest.fail("the kernel would not make this process a subreaper")


def _stop_adopting_the_orphans() -> None:
    """Stop adopting the orphans: the setting is per process."""

    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    if libc.prctl(PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0) != 0:
        pytest.fail("the kernel would not stop this process being a subreaper")


def _the_children_of_this_process() -> set[int]:
    """The children of this process, read from /proc.

    A child that is left behind is a child that is still there, and the
    test has to be able to say so.
    """

    children: set[int] = set()
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            raw = (entry / "stat").read_text()
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
        # The name of the process is in brackets, and the parent is the
        # field right after the state.
        fields = raw[raw.rindex(")") + 2 :].split()
        if len(fields) > 1 and fields[1] == str(os.getpid()):
            children.add(int(entry.name))
    return children


def _the_members_of(subtree: Path) -> set[int]:
    """The pids that are in a subtree, as the kernel says it.

    A subtree is owned by the process that created it, and the owner may
    ask the kernel who is in it.  The answer is the membership and not
    the state of a process: a process that is not a child of this one
    may not be reaped here, and the test does not pretend otherwise.
    """

    try:
        raw = (subtree / "cgroup.procs").read_text()
    except OSError:
        return set()
    return {int(part) for part in raw.split()}


def _the_child_is_reaped(pid: int, seconds: float = 10.0) -> str:
    """Reap a child of this process, with a deadline, and say what is left.

    The answer is an empty string when the child is gone, and the reason
    when it is not.
    """

    deadline = time.monotonic() + seconds
    while True:
        try:
            waited, _status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            return ""
        if waited == pid:
            return ""
        if time.monotonic() >= deadline:
            with contextlib.suppress(OSError):
                os.kill(pid, 9)
            # The kill is a signal and not a reap: the child is waited
            # for again, with a deadline of its own.
            end = time.monotonic() + 5
            while time.monotonic() < end:
                try:
                    waited, _status = os.waitpid(pid, os.WNOHANG)
                except ChildProcessError:
                    return ""
                if waited == pid:
                    return ""
                time.sleep(0.02)
            return f"the child {pid} was not reaped"
        time.sleep(0.02)


def _the_child_is_stopped(child: subprocess.Popen, seconds: float = 10.0) -> str:
    """Stop a child and reap it, with a deadline, and say what is left.

    The answer is an empty string when the child is gone, and the reason
    when it is not.  A child that did not end in the first wait is killed
    again and waited for with a deadline of its own: a child that is
    still there is said and not hidden.
    """

    if child.poll() is None:
        with contextlib.suppress(OSError):
            child.kill()
    try:
        child.wait(timeout=seconds)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            child.kill()
        try:
            child.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            return f"the child {child.pid} is still running and was not reaped"
        return f"the child {child.pid} was not reaped in the first wait"
    return ""


def _the_child_is_stopped_and_reaped(pid: int, seconds: float = 10.0) -> str:
    """Stop a child of this process and reap it, with a deadline.

    The answer is an empty string when the child is gone, and the reason
    when it is not.  The child is killed FIRST: a test that leaves a
    child running leaves a workload of nobody behind, and the cleanup
    of a test must not wait for a child that never ends.

    A pid that is not a child of this process is not killed and not
    reaped: it belongs to somebody else, and the answer is empty.
    """

    try:
        waited, _status = os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        # Not a child of this process: it is not ours to kill, and it is
        # not ours to reap either.
        return ""
    if waited == pid:
        return ""
    with contextlib.suppress(OSError):
        os.kill(pid, 9)
    return _the_child_is_reaped(pid, seconds)


def _the_adopted_child_is_stopped_and_reaped(pid: int, seconds: float = 10.0) -> str:
    """Stop a child that was ADOPTED, and reap it, with a deadline.

    A child of a child is not a child of this process - until this
    process is a subreaper, and then the orphan is adopted here.  The
    adoption happens when the parent is gone, so the wait for it is part
    of the wait: a pid that is not a child yet is not a failure.

    The answer is an empty string when the child is gone, and the reason
    when it is not.
    """

    try:
        waited, _status = os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        waited = 0
    if waited == pid:
        return ""
    if _state(pid) == "gone":
        # The descendant is already gone and reaped: the pid is not the
        # process any more, and it must not be signalled.
        return ""
    with contextlib.suppress(OSError):
        os.kill(pid, 9)
    deadline = time.monotonic() + seconds
    while True:
        try:
            waited, _status = os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            # The orphan is not adopted yet: the parent may still be
            # alive, and the wait for the adoption is bounded.
            waited = 0
        if waited == pid:
            return ""
        if _state(pid) == "gone":
            return ""
        if time.monotonic() >= deadline:
            return f"the adopted child {pid} was not reaped"
        time.sleep(0.02)


def test_the_host_says_what_it_can_do(host, mode):
    """The host is asked first, and the answer is a fact and not a hope."""

    record = run("host", mode)
    assert record["delegated"] is True
    assert record["kill_supported"] is True, "this kernel cannot stop a workload with one write"
    assert record["controllers"], "the host offers no controller at all"
    if mode == "sandboxed":
        assert record["uid"] == 0, "the sandbox is not the root of its own namespaces"


def test_the_descendants_stay_owned_after_the_leader_is_gone(host, mode):
    """The cgroup owns the WORKLOAD, not the process that started it.

    The leader exits, the descendants are reparented, and each of them
    leaves the session and the process group with setsid(2).  A process
    group would have lost them at the first of the three; the cgroup does
    not.
    """

    record = run("ownership", mode)
    assert record["leader_gone"] is True
    assert record["descendants"], "the leader left no descendants behind"
    assert record["descendants_still_members"] is True
    assert record["cleanup"] == "", (
        f"the subtree of the workload was not cleaned up: {record['cleanup']}"
    )
    stats = record["survivor_stats"]
    assert set(stats) == {str(pid) for pid in record["descendants"]}
    for pid, stat in stats.items():
        assert stat["state"] in ("S", "R"), "the descendant is not running"
        assert stat["session"] == int(pid), "the descendant is not in a session of its own"
        assert stat["pgrp"] == int(pid), "the descendant is not in a process group of its own"
        assert stat["ppid"] != record["leader"], "the descendant was not reparented"


def test_the_window_of_the_attach_path_is_open_and_the_barrier_closes_it(host, mode):
    """The race is measured, not assumed.

    Without a barrier the code of the workload runs BEFORE the attachment:
    the child is outside the subtree while it does its first thing.  With
    the barrier the child waits, the attachment happens, and only then does
    the code run - and by then the child is already inside the subtree.
    """

    record = run("spawn-race", mode)
    without = record["attach_without_barrier"]
    assert without["code_ran_before_the_attachment"] is True
    assert without["code_ran_inside_the_workload"] is False
    assert without["in_cgroup_now"] is True, "the attachment did not happen at all"

    with_barrier = record["attach_with_barrier"]
    assert with_barrier["marker_written_during_the_window"] is False
    assert with_barrier["in_cgroup_during_the_window"] is False
    assert with_barrier["marker_written_after_the_gate"] is True
    assert with_barrier["code_ran_inside_the_workload"] is True
    assert with_barrier["in_cgroup_when_the_code_ran"] is True


def test_the_kernel_places_the_child_or_the_workload_is_refused(host, mode):
    """clone3(CLONE_INTO_CGROUP) is never taken on faith.

    The kernel that knows the flag places the child before the child runs.
    A kernel that refuses the call is refused.  And a kernel that ACCEPTS
    the call and does not place the child is refused too: a workload that
    is not owned is not a workload.
    """

    clone3 = run("spawn-race", mode)["clone3"]
    measured = run("spawn-race", mode)["clone3_measured"]
    if "placement" in clone3:
        # The placement is one of the three answers, and an EXITED one
        # is a run only when the program proved that it ran.
        assert clone3["placement"] in ("PLACED", "EXITED"), clone3
        if clone3["placement"] == "EXITED":
            assert clone3["the_program_ran"] is True, clone3
    if "placement" in measured:
        assert measured["placement"] in ("PLACED", "EXITED", "MISPLACED"), measured
    if clone3["placed"]:
        assert clone3["in_cgroup_when_the_code_ran"] is True
        assert clone3["marker_written"] is True
        return
    if clone3["the_call_was_accepted_but_the_child_was_not_placed"]:
        evidence = clone3["evidence"]
        assert evidence["cgroup_of_the_child"] != evidence["cgroup_of_the_workload"]
        assert (
            not evidence["cgroup_of_the_child"]
            .rstrip("/")
            .endswith("/" + Path(evidence["cgroup_of_the_workload"]).name)
        ), "the child was in the workload after all"
        # The measurement agrees with the refusal: the child was NOT in
        # the subtree, and the child says so itself.
        assert measured["the_call_was_refused"] is False
        assert measured["in_the_subtree"] is False
        assert measured["cgroup_of_the_child"] == measured["cgroup_of_the_code"]
        return
    assert clone3["the_call_was_refused"], "the refusal was neither a refusal nor a placement"
    assert measured["the_call_was_refused"] is True


def test_the_stop_reaches_the_whole_workload(host, mode):
    """One write stops the workload, and the stop is idempotent.

    The members ignore SIGTERM on purpose: the stop that is worth
    measuring is the hard one.  The nested cgroup is there too, because a
    stop that only reaches the top of the subtree is not a whole workload.
    """

    record = run("kill", mode)
    before = record["state_before_kill"]
    assert before["leader"] in ("S", "R"), "the leader was not running before the stop"
    assert before["nested_member"] in ("S", "R"), "the member was not running before the stop"
    assert record["stop_reached_the_ignoring_process"] is True
    assert record["leader_state_after_kill"] in ("Z", "gone"), "the leader is still running"
    assert record["nested_member_state_after_kill"] in (
        "Z",
        "gone",
    ), "the member of the nested cgroup is still running"
    assert record["state_after_kill"] == "EMPTY"
    assert record["members_after"] == []
    assert record["nested_state_after_kill"] is True, "the nested cgroup was not emptied"
    assert record["leader_gone"] is True
    assert record["nested_member_gone"] is True
    assert record["repeated_kill"] == "accepted"
    assert record["state_after_repeated_kill"] == "EMPTY"
    assert record["cleanup"] == "", f"the subtree was left behind: {record['cleanup']}"


def test_the_daemon_that_left_the_group_is_reached_by_the_cgroup_and_not_by_the_group(host, mode):
    """The two stops are two sets of processes, and the daemon is in the second.

    The invocation leads a process group of its own, the daemon it started
    leaves that group with setsid(2), and the invocation is over.  The
    group the invocation owned has NO member left - the daemon is not in
    it - and the daemon keeps running.  The cgroup the invocation was
    born in still holds it, and the stop of that cgroup reaches it.

    This is the measurement a consumer's promise about a reusable helper
    rests on: a stop that owns a group cannot stop a helper that left the
    group, and a stop that owns a cgroup can.
    """

    record = run("daemon", mode)
    assert record["the_invocation_was_reaped"] == "REAPED"
    assert record["daemon"], "the invocation started no daemon"
    assert record["the_daemon_is_a_member_of_the_workload"] is True, (
        "the daemon left the cgroup of the invocation"
    )
    assert record["the_daemon_leads_a_group_of_its_own"] is True, (
        "the daemon did not leave the group of the invocation"
    )
    assert record["the_members_of_the_group_of_the_invocation"] == [], (
        "the group of the invocation still holds somebody"
    )
    assert record["the_daemon_is_alive_after_the_invocation"] is True
    assert record["the_state_of_the_daemon_before_the_stop"] in ("S", "R"), (
        "the daemon was not running before the stop"
    )
    assert record["the_cgroup_stop_reached_the_daemon"] is True, (
        "the stop of the cgroup did not reach the daemon"
    )
    assert record["the_state_of_the_daemon_after_the_cgroup_stop"] in ("Z", "gone")
    assert record["state_after_the_stop"] == "EMPTY"
    assert record["the_pid_of_the_daemon_is_the_host_pid"] is True
    assert record["cleanup"] == "", f"the subtree was left behind: {record['cleanup']}"


def test_the_boundary_is_a_permission_boundary_and_not_a_kinship_boundary(host, mode):
    """The honest answer about leaving.

    A workload of the SAME uid can move itself out of the subtree into a
    sibling subtree it owns: the cgroup boundary is a permission boundary,
    not a kinship boundary, and containment needs a uid the workload does
    not have.  The attempt towards a cgroup the workload does NOT own is
    refused by the kernel - and that refusal is what makes the boundary
    worth anything.
    """

    record = run("migration", mode)
    privileged = record["root_owned_attempt"]
    assert privileged["refused"] is True, "the root owned cgroup let the workload in"
    assert privileged["errno"] == 13, "the refusal was not a permission error"
    assert record["still_in_the_workload"] is False, "the workload did not leave"
    assert record["containment"] == "ESCAPED", "the same uid sibling did not let it out"
    assert record["sibling_members"], "the sibling did not take the workload"


def test_the_workload_of_another_uid_cannot_leave_the_subtree(host, mode):
    """The other half of the boundary: somebody else does not get out.

    The migration scenario shows a workload of the SAME uid walking out.
    This one is the same write, by a workload of another uid: the kernel
    refuses it with a permission error, and the workload stays.
    """

    record = run("containment", mode)
    assert record["uid_of_the_workload"] != record["uid_of_the_supervisor"], (
        "the workload ran as the supervisor, so nothing was proved"
    )
    assert record["moved"] is False, "the workload of another uid left the subtree"
    assert record["errno"] == 13, "the refusal was not a permission error"
    assert record["destination_owner_uid"] == record["uid_of_the_supervisor"], (
        "the refusal was not about the owner of the destination"
    )
    assert record["still_in_the_workload"] is True, "the workload is not in the subtree"
    assert record["containment"] == "CONTAINED"
    assert record["sibling_members"] == [], "the sibling took the workload"


def test_the_host_that_cannot_do_it_is_refused_with_a_reason(tmp_path, monkeypatch):
    """The fail-closed paths, and the reason each of them refuses.

    These are the refusals a host runs into, and each of them has to say
    what the host cannot do - a refusal without a reason is a guess.

    The mount table is faked, so the refusals are the same on every host:
    a host without cgroup v2 must not answer a different question.
    """

    monkeypatch.setattr(cgroup2, "_mount_points", list)
    with pytest.raises(UnsupportedHost) as refusal:
        detect()
    assert "cgroup v2 is not mounted" in str(refusal.value)

    monkeypatch.setattr(cgroup2, "_mount_points", lambda: [tmp_path])
    with pytest.raises(UnsupportedHost) as refusal:
        detect(root=tmp_path / "not-a-cgroup")
    assert "not a cgroup directory" in str(refusal.value)

    if os.getuid() != 0:
        readonly = tmp_path / "read-only"
        readonly.mkdir()
        readonly.chmod(0o555)
        with pytest.raises(UnsupportedHost) as refusal:
            detect(root=readonly)
        assert "not delegated" in str(refusal.value)

    with pytest.raises(UnsupportedHost) as refusal:
        _a_directory(tmp_path, "no-kill-here").kill()
    assert "cgroup.kill" in str(refusal.value)


def test_a_subtree_is_a_directory_of_its_parent_and_nothing_else(tmp_path):
    """The name of a subtree may not name a directory anywhere else.

    A subtree has exactly one manager, and the manager owns a directory
    of its parent.  A name that walks out of the parent would be a
    directory somewhere else, and the handle would be a lie.
    """

    for name in ("../elsewhere", "sub/child", "/absolute", ".", ".."):
        with pytest.raises(WorkloadRefused):
            Workload.create(tmp_path, name)
    assert list(tmp_path.iterdir()) == [], "a refused name left a directory behind"


def test_a_handle_is_made_by_creating_and_not_by_asking(tmp_path):
    """A handle may not be made for a subtree somebody else owns.

    A subtree has exactly one manager, and the manager is the process
    that created the subtree.  A handle that is made by hand is a handle
    for somebody else's subtree, and it is refused.

    """

    with pytest.raises(WorkloadRefused):
        Workload(path=tmp_path / "somebody-elses-subtree")
    with pytest.raises(WorkloadRefused):
        Workload(path=tmp_path / "somebody-elses-subtree", _ownership=object())


def test_the_ownership_token_is_not_in_the_namespace_of_the_module(tmp_path):
    """The token of the ownership is not something a caller can read.

    A caller that reads the module must not be able to forge a handle: the
    token lives in the closure that built the class, and the module does
    not have it.  The class may not be subclassed either - a subclass
    could refuse the check itself.
    """

    assert not hasattr(cgroup2, "_OWNERSHIP"), "the token is in the namespace of the module"
    assert not hasattr(cgroup2, "_TOKEN"), "the token is in the namespace of the module"
    with pytest.raises(WorkloadRefused):
        Workload(path=tmp_path / "somebody-elses-subtree", _ownership=object())

    def a_subclass() -> None:

        class _Forged(Workload):
            def __post_init__(self) -> None:
                pass

    with pytest.raises(TypeError):
        a_subclass()

    workload = Workload.create(tmp_path, "mine")
    assert workload.path == tmp_path / "mine", "the handle is not the one that was made"


def test_a_subtree_that_was_created_may_not_be_pointed_at_another_one(tmp_path):
    """A handle is frozen: a subtree that was created stays the one it is."""

    workload = _a_directory(tmp_path)
    with pytest.raises(FrozenInstanceError):
        workload.path = tmp_path / "somebody-elses-subtree"


def test_the_cleanup_says_what_it_knows_and_what_it_does_not(tmp_path, monkeypatch):
    """A cleanup that does not know is not a cleanup that succeeded.

    Three answers, three facts: a child that is gone, a child that is
    still running, and a child whose state could not be established.
    """

    unused = int(Path("/proc/sys/kernel/pid_max").read_text()) + 1
    assert cgroup2.take_down(unused) == "GONE", "a process that is not there is not running"
    assert cgroup2.take_down(os.getpid()) == "UNKNOWN", (
        "a process that exists and is not ours is not known to be gone"
    )

    marker = tmp_path / "marker"
    workload = _a_directory(tmp_path)
    gate = workload.spawn_gated([sys.executable, CHILD, "marker", str(marker)])
    try:
        gate.open()
        os.kill(gate.pid, 9)
        _reap_within(gate.pid)
        assert cgroup2.take_down(gate.pid) == "GONE", "a child that was reaped is gone"
    finally:
        # The child is stopped and reaped on every path out of the test:
        # a child that is left behind is a corpse of the supervisor.
        with contextlib.suppress(OSError):
            os.kill(gate.pid, 9)
        _reap_within(gate.pid)
        gate.close()

    def failing_waitpid(pid: int, flags: int = 0) -> tuple[int, int]:
        raise OSError(9, "bad file descriptor")

    monkeypatch.setattr(os, "waitpid", failing_waitpid)
    assert cgroup2.take_down(4242) == "UNKNOWN", "an error is not a proof of a stop"


def test_the_gate_does_not_leak_its_descriptor_when_the_child_is_gone(tmp_path):
    """A gate nobody reads any more is a gate that is closed and dropped."""

    before = len(os.listdir("/proc/self/fd"))
    workload = _a_directory(tmp_path)
    gate = workload.spawn_gated([sys.executable, CHILD, "marker", str(tmp_path / "marker")])
    try:
        os.kill(gate.pid, 9)
        _reap_within(gate.pid)  # the child is gone, and nobody reads the pipe
        with pytest.raises(WorkloadRefused):
            # The child was gone before it reached the program: the gate
            # opened nothing, and the parent says so instead of reporting
            # a workload that never ran.
            gate.open()
        assert len(os.listdir("/proc/self/fd")) == before, "the gate leaked its descriptor"
    finally:
        # The descriptor of the gate is closed on EVERY path out of the
        # test: a failed assertion must not leave a pipe behind either.
        gate.close()


def test_the_gate_is_written_again_when_the_write_is_interrupted(tmp_path, monkeypatch):
    """Half a token is a gate that stays shut: the write is done again."""

    marker = tmp_path / "marker"
    workload = _a_directory(tmp_path)
    gate = workload.spawn_gated([sys.executable, CHILD, "marker", str(marker)])
    real_write = os.write
    broken_once = {"done": False}

    def interrupted(fd: int, data: bytes) -> int:
        if not broken_once["done"] and data == cgroup2.GATE_TOKEN * 2:
            broken_once["done"] = True
            raise InterruptedError
        return real_write(fd, data)

    monkeypatch.setattr(os, "write", interrupted)
    try:
        gate.open()
        assert broken_once["done"], "the write was not interrupted"
        deadline = time.monotonic() + 5
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert marker.exists(), "the gate did not open: the child did not run"
    finally:
        # The child is stopped and reaped on EVERY path out of here: a
        # failed test must not leave a child on the host.
        with contextlib.suppress(OSError):
            os.kill(gate.pid, 9)
        _reap_within(gate.pid)


def test_a_gate_that_could_not_be_written_is_not_a_gate_that_opened(tmp_path, monkeypatch):
    """A write that failed is not an open gate, and the child is not left behind."""

    real_write = os.write

    def broken(fd: int, data: bytes) -> int:
        if data == cgroup2.GATE_TOKEN * 2:
            raise OSError(errno.EIO, "the gate could not be written")
        return real_write(fd, data)

    monkeypatch.setattr(os, "write", broken)
    workload = _a_directory(tmp_path)
    before = _the_children_of_this_process()
    with pytest.raises(OSError):
        workload.spawn_attached([sys.executable, CHILD, "sleep", "5"])
    after = _the_children_of_this_process()
    assert after == before, f"the child was left behind: {after - before}"


def test_the_descriptors_are_closed_even_without_proc(tmp_path, monkeypatch):
    """No /proc, no excuse: the descriptors are closed by range instead.

    The range is the WHOLE range: a descriptor above any bound a library
    would pick - 4096 is the bound everybody picks - must not survive
    into the workload either.
    """

    import fcntl

    opened = os.open(tmp_path / "sentinel", os.O_RDONLY | os.O_CREAT, 0o600)
    sentinel = fcntl.fcntl(opened, fcntl.F_DUPFD, 4200)
    os.set_inheritable(sentinel, True)
    os.close(opened)
    marker = tmp_path / "fds"
    script = (
        "import os, sys\n"
        "open(sys.argv[1], 'w').write(' '.join(sorted(os.listdir('/proc/self/fd'))))\n"
    )
    workload = _a_directory(tmp_path)
    real_listdir = os.listdir

    def no_proc(path, *args, **kwargs):
        if str(path) == "/proc/self/fd":
            raise OSError(2, "no such file or directory")
        return real_listdir(path, *args, **kwargs)

    gate = None
    try:
        monkeypatch.setattr(os, "listdir", no_proc)
        gate = workload.spawn_gated([sys.executable, "-c", script, str(marker)])
        gate.open()
        deadline = time.monotonic() + 10
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
    finally:
        monkeypatch.undo()
        os.close(sentinel)
        # The child is stopped AND reaped whatever happened: a child
        # that is still running is a workload of nobody.
        if gate is not None:
            problem = _the_child_is_stopped_and_reaped(gate.pid)
            if problem:
                if sys.exc_info()[0] is None:
                    pytest.fail(problem)
                print(problem)
    assert marker.exists(), "the workload said nothing about its descriptors"
    assert str(sentinel) not in marker.read_text().split(), "the workload inherited a descriptor"


def test_a_child_whose_gate_is_never_opened_does_not_run(tmp_path):
    """The gate is not a door the child walks through by itself.

    The supervisor may die before it opens the gate.  The child then sees
    the end of the pipe instead of the token, and it does not run: a
    workload that nobody owns must not start.
    """

    marker = tmp_path / "marker"
    workload = _a_directory(tmp_path)
    gate = workload.spawn_gated([sys.executable, CHILD, "marker", str(marker)])
    try:
        gate.close()
        assert _reap_within(gate.pid) == cgroup2.CHILD_FAILED_EXIT, "the child ran without the gate"
        assert not marker.exists(), "the code of the workload ran without the gate"
    finally:
        # The child is stopped and reaped on every path out of the test:
        # a child that ignores the end of the pipe must not survive it.
        problem = _the_child_is_stopped_and_reaped(gate.pid)
        if problem:
            if sys.exc_info()[0] is None:
                pytest.fail(problem)
            print(problem)


def _behind_a_gate(payload: bytes) -> subprocess.CompletedProcess:
    """Run the workload program behind a gate that says payload.

    The gate is closed right away: what the program gets is the payload
    and then the end of the pipe.
    """

    read_fd, write_fd = os.pipe()
    try:
        os.set_inheritable(read_fd, True)
        environment = dict(os.environ)
        environment["POC_GATE_FD"] = str(read_fd)
        environment["POC_GATE_TOKEN"] = cgroup2.GATE_TOKEN.decode()
        if payload:
            os.write(write_fd, payload)
        os.close(write_fd)
        write_fd = -1
        return subprocess.run(
            [sys.executable, CHILD, "sleep", "0.05"],
            env=environment,
            pass_fds=(read_fd,),
            capture_output=True,
            text=True,
            timeout=30,
        )
    finally:
        if write_fd >= 0:
            os.close(write_fd)
        os.close(read_fd)


def test_the_program_waits_for_the_whole_token():
    """The program waits for the token, and only for the whole token.

    A byte of the token, a wrong token and the end of the pipe are all no
    token at all, and a workload that nobody opened the gate for does not
    run.
    """

    assert _behind_a_gate(cgroup2.GATE_TOKEN).returncode == 0, "the token did not open the gate"
    assert _behind_a_gate(b"x" * len(cgroup2.GATE_TOKEN)).returncode == 127, (
        "a wrong token opened the gate"
    )
    assert _behind_a_gate(cgroup2.GATE_TOKEN[:2]).returncode == 127, "half a token opened the gate"
    assert _behind_a_gate(b"").returncode == 127, "the end of the pipe opened the gate"


def test_the_program_waits_for_a_token_that_is_not_there_yet():
    """A gate that is still shut keeps the workload out."""

    read_fd, write_fd = os.pipe()
    os.set_inheritable(read_fd, True)
    environment = dict(os.environ)
    environment["POC_GATE_FD"] = str(read_fd)
    environment["POC_GATE_TOKEN"] = cgroup2.GATE_TOKEN.decode()
    os.write(write_fd, cgroup2.GATE_TOKEN[:1])
    child = subprocess.Popen(
        [sys.executable, CHILD, "sleep", "0.05"],
        env=environment,
        pass_fds=(read_fd,),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        time.sleep(0.5)
        assert child.poll() is None, "the workload ran before the gate was opened"
    finally:
        os.close(write_fd)  # the end of the pipe: the gate is never opened
        try:
            child.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            # The child ignores the end of the pipe: it is stopped and
            # reaped here, and the failure of the test is not hidden by
            # the cleanup.
            problem = _the_child_is_stopped(child)
            pytest.fail(
                "the workload did not stop when the gate stayed shut"
                + (f": {problem}" if problem else "")
            )
        except BaseException:
            # The child is stopped and reaped on every path out of here.
            problem = _the_child_is_stopped(child)
            if problem:
                print(problem)
            raise
        finally:
            os.close(read_fd)
    assert child.returncode == 127, "the workload ran without the token"


def test_a_child_that_could_not_be_attached_is_stopped(tmp_path, monkeypatch):
    """A child that is not in the subtree does not go on running.

    The attachment fails here - the directory is not a cgroup - and the
    child must not survive as a workload of nobody.
    """

    marker = tmp_path / "marker"
    workload = _a_directory(tmp_path)
    seen: dict[str, int] = {}

    def failing_attach(self, pid: int) -> None:
        seen["pid"] = pid
        raise WorkloadRefused(f"{pid} could not be attached")

    monkeypatch.setattr(Workload, "attach", failing_attach)
    try:
        with pytest.raises(WorkloadRefused):
            workload.spawn_attached([sys.executable, CHILD, "marker", str(marker)])
        assert seen["pid"] != 0, "the child was never started"
        assert _state(seen["pid"]) == "gone", "the child that was not attached is still running"
        assert not marker.exists(), "the code of the workload ran outside the subtree"
    finally:
        # The child is stopped and reaped on every path out of the test:
        # a failed assertion must not leave the child that was started.
        if seen.get("pid"):
            problem = _the_child_is_stopped_and_reaped(seen["pid"])
            if problem:
                if sys.exc_info()[0] is None:
                    pytest.fail(problem)
                print(problem)


def test_the_workload_inherits_nothing_of_the_supervisor(tmp_path):
    """A descriptor of the supervisor does not cross into the workload.

    The workload is not the supervisor: a descriptor of the supervisor is
    a capability the workload must not get.  The sentinel here is marked
    inheritable on purpose - the default of Python is not to inherit.
    """

    import fcntl

    opened = os.open(tmp_path / "sentinel", os.O_RDONLY | os.O_CREAT, 0o600)
    # A high number, so that it cannot be confused with the transient
    # descriptors the workload itself opens while it reports.
    sentinel = fcntl.fcntl(opened, fcntl.F_DUPFD, 4200)
    os.close(opened)
    os.set_inheritable(sentinel, True)
    marker = tmp_path / "fds"
    script = (
        "import os, sys\n"
        "open(sys.argv[1], 'w').write(' '.join(sorted(os.listdir('/proc/self/fd'))))\n"
    )
    workload = _a_directory(tmp_path)
    gate = None
    try:
        gate = workload.spawn_gated([sys.executable, "-c", script, str(marker)])
        gate.open()
        deadline = time.monotonic() + 10
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert marker.exists(), "the workload said nothing about its descriptors"
        inherited = marker.read_text().split()
    finally:
        os.close(sentinel)
        # The child is stopped AND reaped whatever happened: a child
        # that is not reaped is a corpse of the supervisor, and a child
        # that is still running is a workload of nobody.
        if gate is not None:
            problem = _the_child_is_stopped_and_reaped(gate.pid)
            if problem:
                if sys.exc_info()[0] is None:
                    pytest.fail(problem)
                print(problem)
    assert str(sentinel) not in inherited, "the workload inherited a descriptor of the supervisor"


def test_a_fork_that_fails_leaves_no_descriptor_behind(tmp_path, monkeypatch):
    """A failed fork does not leak the pipe of a child that was never born."""

    workload = _a_directory(tmp_path)
    before = len(os.listdir("/proc/self/fd"))

    def failing_fork() -> int:
        raise OSError(11, "no more processes")

    monkeypatch.setattr(os, "fork", failing_fork)
    for _ in range(5):
        with pytest.raises(OSError):
            workload.spawn_gated([sys.executable, CHILD, "marker", str(tmp_path / "marker")])
    monkeypatch.undo()
    assert len(os.listdir("/proc/self/fd")) == before, "a failed fork leaked a descriptor"


def test_the_mapper_says_which_of_the_two_maps_failed(monkeypatch):
    """The two maps are written one after the other, and the answer says which."""

    monkeypatch.setattr(sandbox, "_subid_range", lambda path: (1000, 65536))

    def failing_gidmap(command, **kwargs):
        if command[0] == "newgidmap":
            return subprocess.CompletedProcess(command, 1, "", "boom")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(sandbox.subprocess, "run", failing_gidmap)
    answer = sandbox._run_mapper()
    assert answer.startswith("err:newgidmap"), answer
    # The uid map is committed by then: the single-uid fallback would try
    # to write a map that is already written.
    assert sandbox._fallback_is_possible(answer) is False

    def failing_uidmap(command, **kwargs):
        return subprocess.CompletedProcess(command, 1, "", "boom")

    monkeypatch.setattr(sandbox.subprocess, "run", failing_uidmap)
    answer = sandbox._run_mapper()
    assert answer.startswith("err:newuidmap"), answer
    # No map is committed by then: the single-uid fallback is still there.
    assert sandbox._fallback_is_possible(answer) is True


def test_the_supervisor_dies_and_the_cgroup_still_owns_the_workload(host, mode):
    """The death of the supervisor is not the death of the workload.

    The supervisor is killed with SIGKILL - no polite signal, no chance to
    clean up.  The workload is still there, in the subtree, and a DIFFERENT
    process - the one that owns the subtree - can still stop it.
    """

    argv = [sys.executable, RUNNER, "--supervisor", "supervisor-death"]
    subtree: Path | None = None
    # The supervisor is NOT a context manager here: leaving the block of a
    # Popen waits for it without a deadline, and a supervisor that cannot
    # be killed must not hang the suite.
    supervisor = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        line = _the_first_line(supervisor.stdout)
        if not line:
            # The supervisor is gone before it said anything: the host
            # does not give the namespaces, and the measurement needs
            # them.
            if supervisor.poll() is None:
                # The supervisor says nothing and stays alive: it is
                # stopped here, and the wait for it is bounded.
                supervisor.kill()
                supervisor.wait(timeout=10)
            said = _the_rest_of(supervisor.stderr)
            if supervisor.returncode == sandbox.SANDBOX_UNAVAILABLE_EXIT:
                pytest.skip(f"this host does not give the namespaces: {said.strip()}")
            pytest.fail(f"the supervisor said nothing: {said.strip()}")
        record = json.loads(line)
        member = record["member"]
        name = record["workload_name"]
        # The path of the subtree is known as soon as the name is: the
        # cleanup of the finally needs it, and it needs it even when an
        # assertion below fails.
        subtree = cgroup_dir(f"{self_cgroup_path()}/{name}")
        assert record["members"], "the supervisor had no workload"
        assert subtree.is_dir(), f"{subtree} is not there: the subtree was not ours"
        # The workload is a DESCENDANT of the supervisor and not a child
        # of the test: the test cannot reap it, and it does not pretend
        # to.  The subtree is what the test owns, and the membership of
        # the subtree is what the test can see.
        members = _the_members_of(subtree)
        assert member in members, "the workload is not in the subtree to begin with"

        supervisor.kill()
        supervisor.wait(timeout=10)

        # The workload outlived the supervisor.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and member not in _the_members_of(subtree):
            time.sleep(0.02)
        assert member in _the_members_of(subtree), "the workload died with its supervisor"

        # The owner of the subtree sees it from the outside, and recovers it.
        assert member in _the_members_of(subtree), "the workload is not in the subtree any more"

        with open(subtree / "cgroup.kill", "w") as handle:
            handle.write("1")
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and member in _the_members_of(subtree):
            time.sleep(0.02)
        # A member of the subtree that is gone from the listing is not
        # running in it any more: the kernel does not list a dead task
        # in cgroup.procs and does not count it as live, and the subtree
        # says so.  The dead task stays associated with the cgroup until
        # it is reaped, so the listing - and not the association - is
        # what this assertion reads.
        assert member not in _the_members_of(subtree), "the subtree could not stop the workload"
        _the_subtree_goes_away(subtree)
    finally:
        # The supervisor is stopped whatever happens: a supervisor that
        # is left running is a supervisor that is still there.
        if supervisor.poll() is None:
            supervisor.kill()
            try:
                supervisor.wait(timeout=10)
            except subprocess.TimeoutExpired:
                # The supervisor is a child of the test: a cleanup that
                # cannot stop it is a failure that is said, not hidden.
                if sys.exc_info()[0] is None:
                    pytest.fail("the supervisor was not stopped and reaped")
                print("the supervisor was not stopped and reaped")
        if subtree is not None:
            # The workload is stopped and the subtree is removed
            # whatever happens: a failed test must not leave a
            # workload on the host.
            problems = _the_workload_and_its_subtree_go(subtree)
            if problems:
                if sys.exc_info()[0] is None:
                    pytest.fail("the cleanup left something behind: " + "; ".join(problems))
                # The failure that brought us here is the one that
                # matters, and the leftover is said as well.
                print("the cleanup left something behind: " + "; ".join(problems))
        for stream in (supervisor.stdout, supervisor.stderr):
            if stream is not None:
                stream.close()


def _the_rest_of(stream, seconds: float = 5.0) -> str:
    """What a process said after its first line, with a deadline.

    A read that waits for the end of the pipe is a read that hangs the
    suite: another process may hold the write end of the pipe open, and
    the pipe is then closed when THAT process ends - or never.
    """

    if stream is None:
        return ""
    deadline = time.monotonic() + seconds
    fd = stream.fileno()
    data = b""
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        ready, _, _ = select.select([fd], [], [], left)
        if not ready:
            break
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        data += chunk
    return data.decode(errors="replace")


def _the_first_line(stream, seconds: float = 30.0) -> str:
    """The first line of the output of a process, with a deadline.

    A read that waits for the end of the pipe is a read that hangs the
    suite: the process may keep the pipe open for ever and say nothing.
    """

    deadline = time.monotonic() + seconds
    fd = stream.fileno()
    data = b""
    while b"\n" not in data:
        left = deadline - time.monotonic()
        if left <= 0:
            return ""
        ready, _, _ = select.select([fd], [], [], left)
        if not ready:
            return ""
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            return ""
        if not chunk:
            break
        data += chunk
    line, _, _rest = data.partition(b"\n")
    return line.decode(errors="replace")


def _the_workload_and_its_subtree_go(subtree: Path, seconds: float = 10.0) -> list[str]:
    """Stop the workload of a subtree, and remove the subtree.

    The answer is what is left: the problems, or nothing at all.
    """

    if not subtree.exists():
        # The subtree is already gone: there is nothing left to clean up.
        return []
    problems: list[str] = []
    try:
        with open(subtree / "cgroup.kill", "w") as handle:
            handle.write("1")
    except OSError as exc:
        problems.append(f"the workload was not stopped: {exc}")
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            members = (subtree / "cgroup.procs").read_text().split()
        except OSError:
            members = []
        if not members:
            break
        time.sleep(0.05)
    else:
        problems.append("the workload of the subtree is still running")
    try:
        subtree.rmdir()
    except OSError as exc:
        problems.append(f"the subtree {subtree} was left behind: {exc}")
    return problems


def _the_subtree_goes_away(subtree: Path, seconds: float = 10.0) -> None:
    """The subtree of the dead supervisor is removed, and it is said if it is not.

    The workload of the dead supervisor is left to whoever adopts it, and
    the removal of the subtree is not a thing that is swallowed: the
    subtree that is still busy is waited for, and the one that is not
    removed is a failure.
    """

    deadline = time.monotonic() + seconds
    while True:
        try:
            subtree.rmdir()
        except OSError as exc:
            if exc.errno not in (errno.EBUSY, errno.ENOTEMPTY):
                raise
            if time.monotonic() >= deadline:
                raise AssertionError(f"the subtree {subtree} was left behind: {exc}") from exc
            time.sleep(0.05)
            continue
        return


def test_the_ownership_and_the_resources_are_two_things(host, mode):
    """A subtree that is owned is not a subtree that is limited.

    The controllers are the parent's decision: the subtree we own has the
    controllers the parent gave it, and no limits of its own.  Ownership
    and resource control are two different things, and this experiment is
    about the first one.
    """

    record = run("resources", mode)
    if record["subtree_control_of_the_parent"] == []:
        assert record["controllers_of_the_workload"] == []
        assert record["pids_max"].startswith("<"), "the subtree has limits of its own"
    else:
        assert record["controllers_of_the_workload"], "the parent gave nothing"


def test_the_user_manager_owns_a_scope_and_stops_it(host):
    """The second manager: the scope belongs to the USER manager.

    The scope is asked for on the HOST, not in the namespaces: the user
    manager is out there, and the cgroup it makes is the one the host
    sees.  A host with no user manager has nothing to ask, and says so.

    A host that says so is skipped with that reason.  A scenario that
    fails for any other reason FAILS: a failure that is read as "this host
    cannot do it" hides the failures of the experiment behind the
    failures of the host.
    """

    result = subprocess.run(
        [sys.executable, str(HERE / "scenarios.py"), "systemd"],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    record = _the_systemd_record(result)
    assert record["populated"] is True, "the scope holds nothing"
    assert len(record["members"]) == 1, "the scope holds the wrong number of members"
    assert record["owner_uid"] == os.getuid(), "the scope is owned by somebody else"
    assert record["stopped"]["rc"] == 0, "the user manager refused to stop the scope"
    assert record["the_scope_is_gone"] is True, "the scope is still there after the stop"
    assert record["the_workload_is_running"] is False, "the workload runs after the stop"
    assert record["the_manager_is_still_running"] is False, "the manager is still running"


def test_the_measured_child_is_reaped_and_the_cleanup_is_empty(host, mode):
    """Every child the experiment starts is reaped, and the subtree goes.

    A child that nobody reaped is a zombie, and a zombie is a task of its
    parent: the scenario that leaves one behind has left a corpse of the
    supervisor on the host.
    """

    record = run("spawn-race", mode)
    measured = record["clone3_measured"]
    if not measured["the_call_was_refused"]:
        assert measured["taken_down"] == "GONE", "the measured child was not stopped and reaped"
    for key in ("cleanup_clone3", "cleanup_attach", "cleanup_barrier"):
        assert record[key] == "", f"the subtree of {key} was not cleaned up: {record[key]}"


def test_the_scratch_of_the_spawn_race_goes_away_even_when_it_fails(monkeypatch, tmp_path):
    """A scenario that fails in the middle does not leave its files behind."""

    before = set(Path("/tmp").glob("poc-scratch-*"))

    def failing(root, scratch):
        raise RuntimeError("the scenario failed in the middle")

    # The scratch is what this test is about, and the scratch does not
    # need a cgroup: the root of the subtree is a directory here, so the
    # test runs on every host - and a host that cannot do the experiment
    # does not have to skip it.
    monkeypatch.setattr(scenarios, "cgroup_root", lambda: tmp_path)
    monkeypatch.setattr(scenarios, "_spawn_race", failing)
    with pytest.raises(RuntimeError):
        scenarios.scenario_spawn_race()
    assert set(Path("/tmp").glob("poc-scratch-*")) == before, "the scratch was left behind"


def test_a_scratch_that_cannot_be_removed_is_reported(monkeypatch):
    """A removal that fails is said so, and not swallowed."""

    scratch = scenarios._Scratch()

    def failing_rmtree(path, **kwargs):
        raise OSError(13, "permission denied")

    monkeypatch.setattr(scenarios.shutil, "rmtree", failing_rmtree)
    try:
        assert "was not removed" in scratch.close(), "the failure of the removal was not reported"
    finally:
        monkeypatch.undo()
        shutil.rmtree(scratch.directory, ignore_errors=True)


class _StubWorkload:
    """A workload that refuses what it is told to do."""

    def __init__(self, kill_error: Exception | None = None, wait_error: Exception | None = None):
        self.kill_error = kill_error
        self.wait_error = wait_error
        # There is no subtree below this workload: the stub has nothing
        # under it.
        self.path = Path("/there-is-no-such-cgroup")

    def kill(self) -> None:
        if self.kill_error is not None:
            raise self.kill_error

    def wait_empty(self, timeout: float = 2.0) -> None:
        if self.wait_error is not None:
            raise self.wait_error

    def destroy(self) -> None:
        return None


def test_the_cleanup_reports_what_it_could_not_do():
    """A refusal during the cleanup is a problem of the cleanup."""

    refusal = WorkloadRefused("the kernel said no")
    problems = scenarios._cleanup(_StubWorkload(kill_error=refusal, wait_error=refusal))
    assert "the workload was not stopped" in problems, problems
    assert "the emptiness of the workload was not established" in problems, problems


def test_the_cleanup_does_not_call_an_unknown_child_running(monkeypatch):
    """UNKNOWN is not ALIVE: a state that is not known is not a state."""

    monkeypatch.setattr(scenarios, "_reap", lambda pid, timeout=1.0: "UNKNOWN")
    problems = scenarios._cleanup(_StubWorkload(), (4242,))
    assert "still running" not in problems, problems
    assert "could not be established" in problems, problems


def test_the_wait_for_a_child_is_bounded():
    """A child that does not end does not turn the scenario into a hang."""

    pid = os.fork()
    if pid == 0:  # pragma: no cover - the child never returns
        time.sleep(30)
        os._exit(0)
    try:
        assert scenarios._reap_bounded(pid, timeout=0.2) == "TIMED OUT"
    finally:
        os.kill(pid, 9)
        _reap_within(pid)


def test_the_enosys_refusal_does_not_name_a_cause_it_cannot_know(monkeypatch):
    """ENOSYS says the call is not there - and not WHY it is not there."""

    class _FakeLibc:
        def syscall(self, number: int, *args: object) -> int:
            ctypes.set_errno(errno.ENOSYS)
            return -1

    monkeypatch.setattr(cgroup2, "_libc", lambda: _FakeLibc())
    with pytest.raises(UnsupportedHost) as refusal:
        cgroup2._clone3_into_cgroup(3, ["/bin/true"])
    text = str(refusal.value)
    assert "filtered" in text, text
    assert "too old" in text, text


def test_the_host_report_does_not_claim_what_it_has_not_measured(host, mode):
    """The kernel KNOWS the flag; whether the call WORKS is measured."""

    record = run("host", mode)
    assert "clone3_in_kernel" in record, "the report does not say what the kernel knows"
    assert record["clone3_available"] is None, "the report claims an availability it never measured"
    assert "into_cgroup_supported" not in record, "the report claims what it cannot know"


def test_the_timeout_of_the_stop_must_be_a_wait():
    """A timeout that is not a timeout is refused before anything is done."""

    for timeout in (float("nan"), float("inf"), float("-inf"), -1.0):
        with pytest.raises(ValueError):
            cgroup2.take_down(os.getpid(), timeout=timeout)


def test_a_process_that_is_not_a_child_is_never_killed():
    """A pid that is not ours is not ours to kill, and not ours to report."""

    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:  # pragma: no cover - the child never returns
        os.close(read_fd)
        grandchild = os.fork()
        if grandchild == 0:
            os.close(write_fd)
            time.sleep(30)
            os._exit(0)
        os.write(write_fd, str(grandchild).encode())
        os._exit(0)
    os.close(write_fd)
    try:
        # The read and the wait have deadlines: a child that does not
        # answer must not hang the suite.
        grandchild = int(_read_within(read_fd, 32))
    finally:
        os.close(read_fd)
        # The child that told us the pid is reaped on every path out of
        # the test, even when the pid never arrived.
        _reap_within(pid)
    try:
        assert cgroup2.take_down(grandchild, timeout=0.2) == "UNKNOWN", (
            "a process that is not a child of this one was reported as gone"
        )
    finally:
        # The grandchild is a child of the child and not of the test: the
        # test cannot reap it, and it does not try.  It is stopped all
        # the same, so that the host is not left with a process that
        # sleeps for half a minute.
        with contextlib.suppress(OSError):
            os.kill(grandchild, 9)


class _Clock:
    """A clock that jumps: the discovery of the scope gives up at once."""

    def __init__(self) -> None:
        self.now = 0.0

    def monotonic(self) -> float:
        self.now += 20.0
        return self.now


def test_the_scope_is_stopped_before_the_output_of_the_client_is_taken(monkeypatch):
    """A workload that holds the pipe of the client must not keep the scope."""

    order: list[str] = []

    class _Client:
        pid = 4242
        stdout = None
        stderr = None
        returncode = -9

        def poll(self) -> int | None:
            return None

        def kill(self) -> None:
            order.append("kill")

        def wait(self, timeout: float | None = None) -> int:
            # The client that was killed is REAPED, and the reap has a
            # deadline of its own.
            order.append("wait")
            return -9

    monkeypatch.setattr(sandbox, "time", _Clock())
    monkeypatch.setattr(sandbox.shutil, "which", lambda name: "/usr/bin/systemd-run")
    monkeypatch.setattr(sandbox.subprocess, "Popen", lambda *a, **k: _Client())
    monkeypatch.setattr(sandbox, "systemd_stop", lambda unit: order.append("stop") or "{}")
    monkeypatch.setattr(
        sandbox, "_what_the_client_said", lambda result: order.append("collect") or ""
    )
    with pytest.raises(RuntimeError) as failure:
        sandbox.systemd_scope([sys.executable, "-c", "pass"], "poc-test.scope")
    assert order == ["kill", "wait", "stop", "collect"], order
    assert "unverified" in str(failure.value), str(failure.value)


def test_the_output_of_the_client_is_taken_without_waiting_for_the_end():
    """The pipe is held open: the collection of the output must not hang."""

    read_fd, write_fd = os.pipe()

    class _Client:
        stdout = os.fdopen(read_fd, "r")
        stderr = None

    client = _Client()
    try:
        started = time.monotonic()
        answer = sandbox._what_the_client_said(client, seconds=0.5)
        waited = time.monotonic() - started
    finally:
        client.stdout.close()
        os.close(write_fd)
    assert waited < 5.0, "the output was collected with a wait for an end that never came"
    assert answer == ""


def test_a_scope_that_was_never_seen_is_not_a_scope_that_is_gone():
    """Nothing was observed, and what was not observed is not known to be gone."""

    assert sandbox._the_scope_is_gone(None) == "unverified"


def test_the_stop_of_the_scope_has_a_deadline(monkeypatch):
    """A manager that does not answer is a timeout, and not a hang."""

    def hanging(*args: object, **kwargs: object) -> None:
        raise subprocess.TimeoutExpired(cmd="systemctl", timeout=5.0)

    monkeypatch.setattr(sandbox.subprocess, "run", hanging)
    answer = json.loads(sandbox.systemd_stop("poc.scope"))
    assert answer["rc"] is None, answer
    assert answer["timed_out"] is True, answer


def test_the_stop_of_the_scope_reports_what_the_manager_did(monkeypatch):
    """A stop that happened is told apart from a stop that timed out."""

    class _Done:
        returncode = 0
        stderr = ""

    monkeypatch.setattr(sandbox.subprocess, "run", lambda *a, **k: _Done())
    answer = json.loads(sandbox.systemd_stop("poc.scope"))
    assert answer["rc"] == 0, answer
    assert answer["timed_out"] is False, answer


def test_a_mapper_that_does_not_answer_is_an_uncertain_map(monkeypatch):
    """A mapper that hangs is not a map that was not written.

    The fallback writes the map of the own uid, and it may only be used
    when nothing was written at all.  A mapper that did not answer leaves
    that unknown, so the outcome is uncertain and the sandbox is broken.
    """

    monkeypatch.setattr(sandbox, "_subid_range", lambda path: (1000, 1))

    def hanging(*args: object, **kwargs: object) -> object:
        raise subprocess.TimeoutExpired(cmd="newuidmap", timeout=5.0)

    monkeypatch.setattr(subprocess, "run", hanging)
    answer = sandbox._run_mapper()
    monkeypatch.undo()
    assert answer.startswith("err:uncertain"), answer
    assert sandbox._fallback_is_possible(answer) is False, answer


def test_a_helper_that_was_given_up_does_not_map_anything(monkeypatch):
    """A helper that is not told to go does not run the mapper."""

    called: list[int] = []
    monkeypatch.setattr(sandbox, "_run_mapper", lambda: called.append(1) or "ok")
    pid, go_write, answer_read = sandbox._fork_mapper()
    try:
        os.close(go_write)  # the parent gives the mapping up without saying go
        go_write = -1
        # The read has a deadline: a helper that does not answer must not
        # hold the suite for ever.
        answer = _read_within(answer_read, 400)
    finally:
        # The descriptors and the helper go on every path out of the test.
        if go_write >= 0:
            with contextlib.suppress(OSError):
                os.close(go_write)
        with contextlib.suppress(OSError):
            os.close(answer_read)
        sandbox._stop_the_helper(pid)
        _reap_within(pid)
    assert b"abandoned" in answer, answer
    assert not called, "the mapper ran after the parent gave it up"


def test_the_helper_is_released_when_the_maps_cannot_be_written(monkeypatch):
    """A namespace that fails before the mapping must not leave the helper."""

    called: list[int] = []
    monkeypatch.setattr(sandbox, "_can_map_a_range", lambda: True)
    monkeypatch.setattr(sandbox, "_run_mapper", lambda: called.append(1) or "ok")
    helpers: list[tuple[int, int, int]] = []
    real_fork = sandbox._fork_mapper

    def recording_fork() -> tuple[int, int, int]:
        helper = real_fork()
        helpers.append(helper)
        return helper

    monkeypatch.setattr(sandbox, "_fork_mapper", recording_fork)

    class _Libc:
        def unshare(self, flags: int) -> int:
            return 0

    monkeypatch.setattr(sandbox, "_libc", lambda: _Libc())

    def failing_write(self: Path, *args: object, **kwargs: object) -> int:
        raise OSError(errno.EACCES, "permission denied")

    monkeypatch.setattr(Path, "write_text", failing_write)
    try:
        with pytest.raises(sandbox.SandboxBroken):
            sandbox.enter_namespace()
        assert helpers, "the helper was never forked"
        assert _state(helpers[0][0]) == "gone", "the helper was left behind"
        assert not called, "the mapper ran after the namespace failed"
    finally:
        # Every helper that was forked is stopped and reaped on every
        # path out of the test: a helper is a child of this process, and
        # a helper that is not reaped is a corpse of the supervisor.
        for helper_pid, _go_write, _answer_read in helpers:
            problem = _the_child_is_stopped_and_reaped(helper_pid)
            if problem:
                if sys.exc_info()[0] is None:
                    pytest.fail(problem)
                print(problem)


def test_the_setup_of_the_ownership_scenario_cleans_up_after_itself(monkeypatch, tmp_path):
    """A scratch that cannot be made must not leave the subtree behind."""

    created: list = []

    class _Stub:
        def __init__(self, root: Path, name: str) -> None:
            self.root = root
            self.name = name
            self.path = root / name
            self.killed = False
            self.destroyed = False

        @classmethod
        def create(cls, root: Path, name: str) -> _Stub:
            stub = cls(root, name)
            created.append(stub)
            return stub

        def kill(self) -> None:
            self.killed = True

        def wait_empty(self, timeout: float = 2.0) -> None:
            return None

        def destroy(self) -> None:
            self.destroyed = True

    def failing_manifest(self: object) -> Path:
        raise RuntimeError("the scratch could not be made")

    monkeypatch.setattr(scenarios, "cgroup_root", lambda: tmp_path)
    monkeypatch.setattr(scenarios, "Workload", _Stub)
    monkeypatch.setattr(scenarios._Scratch, "manifest", failing_manifest)
    with pytest.raises(RuntimeError):
        scenarios.scenario_ownership()
    assert created, "the workload was never created"
    assert created[0].killed, "the workload was left running"
    assert created[0].destroyed, "the subtree of the workload was left behind"


def _a_result(returncode: int, record: dict, stderr: str = "") -> subprocess.CompletedProcess:
    """The result of a run that says one thing and does another."""

    return subprocess.CompletedProcess(
        args=["whatever"],
        returncode=returncode,
        stdout=json.dumps(record),
        stderr=stderr,
    )


def test_a_scenario_that_fails_after_it_says_unsupported_is_a_failure(monkeypatch):
    """A record of an unsupported host cannot hide a failure."""

    monkeypatch.setattr(
        subprocess, "run", lambda *a, **k: _a_result(5, {"unsupported": "no cgroup v2"})
    )
    with pytest.raises(pytest.fail.Exception):
        run("not-a-scenario", "plain")


def test_a_scenario_that_says_unsupported_still_skips(monkeypatch):
    """The host that cannot do it is skipped, and it says why."""

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: _a_result(scenarios.UNSUPPORTED_EXIT, {"unsupported": "no cgroup v2"}),
    )
    with pytest.raises(pytest.skip.Exception):
        run("not-a-scenario-either", "plain")


def test_the_sandbox_probe_fails_when_the_runner_fails_after_it_says_unsupported(monkeypatch):
    """The probe cannot be turned off by a runner that failed."""

    monkeypatch.setattr(
        subprocess, "run", lambda *a, **k: _a_result(5, {"unsupported": "no namespaces"})
    )
    with pytest.raises(pytest.fail.Exception):
        _probe_sandbox()


def test_the_sandbox_probe_says_plain_when_the_host_has_no_namespaces(monkeypatch):
    """An explicit refusal of the host is a plain run, and not a failure."""

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: _a_result(scenarios.UNSUPPORTED_EXIT, {"unsupported": "no namespaces"}),
    )
    available, why = _probe_sandbox()
    assert available is False
    assert why == "no namespaces"


def test_the_systemd_scenario_fails_after_it_says_unsupported():
    """The systemd scenario cannot be read as an unsupported host."""

    with pytest.raises(pytest.fail.Exception):
        _the_systemd_record(_a_result(5, {"unsupported": "no user manager"}))


@pytest.mark.parametrize(
    "changes",
    [
        {"POC_GATE_FD": "0"},
        {"POC_GATE_TOKEN": "a-token"},
        {"POC_GATE_FD": "not-a-number", "POC_GATE_TOKEN": "a-token"},
    ],
)
def test_a_half_configured_gate_is_a_gate_that_is_shut(tmp_path, changes):
    """Half a gate is a gate that is shut, and a broken one is shut too."""

    marker = tmp_path / "marker"
    environment = {key: value for key, value in os.environ.items() if "POC_GATE" not in key}
    environment.update(changes)
    result = subprocess.run(
        [sys.executable, CHILD, "marker", str(marker)],
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 127, f"the gate was not shut: {result.stderr.strip()}"
    assert not marker.exists(), "the workload ran behind a gate that was never opened"


def test_a_pid_is_not_a_group_of_processes():
    """A pid of zero would take the whole process group with it."""

    for pid in (0, -1, -4242):
        with pytest.raises(ValueError):
            cgroup2.take_down(pid, timeout=0.1)


def test_the_client_that_is_gone_does_not_hold_the_report_back(monkeypatch):
    """The workload may hold the pipe of the client: the report must come."""

    read_fd, write_fd = os.pipe()
    # The stream of the client is made once, and it is closed here: a
    # descriptor that is left open is a descriptor that is leaked.
    stream = os.fdopen(read_fd, "r")

    class _Client:
        pid = 4242
        stdout = stream
        stderr = None

        def poll(self) -> int:
            return 0

        def kill(self) -> None:
            return None

    monkeypatch.setattr(sandbox.shutil, "which", lambda name: "/usr/bin/systemd-run")
    monkeypatch.setattr(sandbox.subprocess, "Popen", lambda *a, **k: _Client())
    started = time.monotonic()
    try:
        with pytest.raises(UnsupportedHost):
            sandbox.systemd_scope([sys.executable, "-c", "pass"], "poc-test.scope")
    finally:
        os.close(write_fd)
        stream.close()
    waited = time.monotonic() - started
    assert waited < 10.0, "the report waited for the end of a pipe that never came"


def test_a_scratch_that_cannot_be_made_does_not_leave_a_directory(monkeypatch, tmp_path):
    """The directory is made and cannot be used: it goes away again."""

    made = tmp_path / "poc-scratch-test"

    def fake_mkdtemp(**kwargs: object) -> str:
        made.mkdir(parents=True, exist_ok=True)
        return str(made)

    def failing_chmod(self: Path, mode: int, **kwargs: object) -> None:
        raise OSError(13, "permission denied")

    monkeypatch.setattr(scenarios.tempfile, "mkdtemp", fake_mkdtemp)
    monkeypatch.setattr(Path, "chmod", failing_chmod)
    with pytest.raises(OSError):
        scenarios._Scratch()
    assert not made.exists(), "the scratch directory was left behind"


def test_a_token_that_cannot_be_encoded_is_a_gate_that_is_shut(monkeypatch):
    """A token that is not a token the gate can read keeps the gate shut."""

    read_fd, write_fd = os.pipe()
    monkeypatch.setenv("POC_GATE_FD", str(read_fd))
    monkeypatch.setenv("POC_GATE_TOKEN", "\udcff")
    try:
        assert child.wait_for_the_gate() is False, "a broken token opened the gate"
    finally:
        os.close(write_fd)


def test_a_client_that_dies_while_it_is_killed_leaves_the_scope_stopped(monkeypatch):
    """The scope holds the workload, and not the client: it is stopped anyway."""

    order: list[str] = []

    class _Client:
        pid = 4242
        stdout = None
        stderr = None
        returncode = -9

        def poll(self) -> int | None:
            return None

        def kill(self) -> None:
            order.append("kill")
            raise ProcessLookupError("the client is gone")

        def wait(self, timeout: float | None = None) -> int:
            # The client that died between the poll and the kill is still
            # reaped: a child that is not reaped is a corpse.
            order.append("wait")
            return -9

    monkeypatch.setattr(sandbox, "time", _Clock())
    monkeypatch.setattr(sandbox.shutil, "which", lambda name: "/usr/bin/systemd-run")
    monkeypatch.setattr(sandbox.subprocess, "Popen", lambda *a, **k: _Client())
    monkeypatch.setattr(sandbox, "systemd_stop", lambda unit: order.append("stop") or "{}")
    monkeypatch.setattr(sandbox, "_what_the_client_said", lambda result: "")
    with pytest.raises(RuntimeError):
        sandbox.systemd_scope([sys.executable, "-c", "pass"], "poc-test.scope")
    assert order == ["kill", "wait", "stop"], order


class _StubWorkloadThatFailsTheSecondSpawn:
    """A workload whose second spawn fails, and whose first one succeeds."""

    def __init__(self, root: Path, name: str) -> None:
        self.path = root / name
        self.path.mkdir(parents=True, exist_ok=True)
        self.spawns = 0

    @classmethod
    def create(cls, root: Path, name: str) -> _StubWorkloadThatFailsTheSecondSpawn:
        return cls(root, name)

    def spawn_attached(self, argv: list[str], **kwargs: object) -> int:
        self.spawns += 1
        if self.spawns == 1:
            return 4321
        raise RuntimeError("the second spawn failed")

    def kill(self) -> None:
        return None

    def wait_empty(self, timeout: float = 2.0) -> None:
        return None

    def destroy(self) -> None:
        return None


def test_a_child_that_was_started_is_given_to_the_cleanup_when_the_next_one_fails(
    monkeypatch, tmp_path
):
    """A spawn that fails must not hide the children that came before it.

    What is proved here is the DELEGATION: the cleanup is given every pid
    that was started.  The cleanup itself is not run - it is replaced by a
    record of what it was asked to do.
    """

    cleaned: list[tuple[int, ...]] = []

    monkeypatch.setattr(scenarios, "cgroup_root", lambda: tmp_path)
    monkeypatch.setattr(scenarios, "Workload", _StubWorkloadThatFailsTheSecondSpawn)
    monkeypatch.setattr(
        scenarios, "_cleanup", lambda workload, pids=(): cleaned.append(tuple(pids)) or ""
    )
    with pytest.raises(RuntimeError):
        scenarios.scenario_kill()
    assert (4321,) in cleaned, cleaned


def test_a_child_that_was_started_is_given_to_the_cleanup_when_the_escape_fails(
    monkeypatch, tmp_path
):
    """The child of the migration is given to the cleanup when the second one fails.

    What is proved here is the DELEGATION: the cleanup is given the pid of
    the child that was started.  The cleanup itself is not run - it is
    replaced by a record of what it was asked to do.
    """

    cleaned: list[tuple[int, ...]] = []

    monkeypatch.setattr(scenarios, "cgroup_root", lambda: tmp_path)
    monkeypatch.setattr(scenarios, "Workload", _StubWorkloadThatFailsTheSecondSpawn)
    monkeypatch.setattr(
        scenarios, "_cleanup", lambda workload, pids=(): cleaned.append(tuple(pids)) or ""
    )
    with pytest.raises(RuntimeError):
        scenarios.scenario_migration()
    assert (4321,) in cleaned, cleaned


@pytest.mark.parametrize("token", ["", "\udcff"])
def test_the_descriptor_of_the_gate_is_closed_on_every_path(token):
    """The descriptor of the gate belongs to the child, and the child closes it.

    The check runs in a child of its own: the descriptor it closes must
    not be a descriptor of the test runner.
    """

    script = (
        "import os, sys\n"
        f"sys.path.insert(0, {str(HERE)!r})\n"
        "import child\n"
        "read_fd, write_fd = os.pipe()\n"
        "os.environ['POC_GATE_FD'] = str(read_fd)\n"
        f"os.environ['POC_GATE_TOKEN'] = {token!r}\n"
        "opened = child.wait_for_the_gate()\n"
        "try:\n"
        "    os.fstat(read_fd)\n"
        "    closed = False\n"
        "except OSError:\n"
        "    closed = True\n"
        "print(opened, closed)\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=30
    )
    assert result.stdout.split() == ["False", "True"], result.stdout + result.stderr


def test_the_probe_needs_the_record_and_not_only_the_exit_code(monkeypatch):
    """The exit code and the record of the protocol are the answer together."""

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: _a_result(
            sandbox.SANDBOX_UNAVAILABLE_EXIT, {"sandbox": "unavailable", "reason": "no namespaces"}
        ),
    )
    available, why = _probe_sandbox()
    assert available is False
    assert why == "no namespaces"


def test_the_probe_fails_when_the_exit_code_has_no_record(monkeypatch):
    """An exit code without the record of the protocol says nothing."""

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: _a_result(sandbox.SANDBOX_UNAVAILABLE_EXIT, {"something": "else"}),
    )
    with pytest.raises(pytest.fail.Exception):
        _probe_sandbox()


def test_the_probe_fails_when_the_runner_fails_with_a_word_in_stderr(monkeypatch):
    """A word in the stderr of a failure is not a record of the protocol."""

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: _a_result(1, {"unrelated": True}, stderr="sandbox: something went wrong"),
    )
    with pytest.raises(pytest.fail.Exception):
        _probe_sandbox()


def test_the_probe_says_plain_when_the_sandbox_is_broken(monkeypatch):
    """A sandbox that was entered and cannot be used is not a sandbox."""

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: _a_result(
            sandbox.SANDBOX_BROKEN_EXIT, {"sandbox": "broken", "reason": "no mount"}
        ),
    )
    available, why = _probe_sandbox()
    assert available is False
    assert "broken" in why


def test_the_timeout_of_the_wait_must_be_a_wait(tmp_path):
    """A timeout that is not a timeout is refused before anything is done."""

    workload = _a_directory(tmp_path)
    for timeout in (float("nan"), float("inf"), float("-inf"), -1.0):
        with pytest.raises(ValueError):
            workload.wait_empty(timeout)


def test_a_directory_that_is_not_a_cgroup_is_not_a_cgroup_root(tmp_path, monkeypatch):
    """An ordinary directory is not a root of the hierarchy, whatever it accepts."""

    monkeypatch.setattr(cgroup2, "_mount_points", lambda: [tmp_path / "the-mount"])
    (tmp_path / "the-mount").mkdir()
    ordinary = tmp_path / "ordinary"
    ordinary.mkdir()
    with pytest.raises(UnsupportedHost) as refusal:
        detect(root=ordinary)
    assert "not inside the cgroup v2 mount" in str(refusal.value)


def test_the_workload_that_was_made_before_the_one_that_failed_is_cleaned_up(monkeypatch, tmp_path):
    """A workload that was made and then not made is still cleaned up."""

    created: list = []

    class _Stub:
        def __init__(self, root: Path, name: str) -> None:
            self.root = root
            self.name = name
            self.path = root / name
            self.killed = False
            self.destroyed = False

        @classmethod
        def create(cls, root: Path, name: str) -> _Stub:
            if created:
                raise RuntimeError("the second workload could not be made")
            stub = cls(root, name)
            created.append(stub)
            return stub

        def kill(self) -> None:
            self.killed = True

        def wait_empty(self, timeout: float = 2.0) -> None:
            return None

        def destroy(self) -> None:
            self.destroyed = True

    monkeypatch.setattr(scenarios, "cgroup_root", lambda: tmp_path)
    monkeypatch.setattr(scenarios, "Workload", _Stub)
    with pytest.raises(RuntimeError):
        scenarios.scenario_migration()
    assert created, "the workload was never created"
    assert created[0].killed, "the workload was left running"
    assert created[0].destroyed, "the subtree of the workload was left behind"


def test_a_corpse_that_was_there_before_the_stop_is_not_the_proof_of_the_stop():
    """The stop is credited only with what it did."""

    assert scenarios._the_stop_reached_the_process("S", "Z") is True
    assert scenarios._the_stop_reached_the_process("S", "gone") is True
    assert scenarios._the_stop_reached_the_process("Z", "Z") is False
    assert scenarios._the_stop_reached_the_process("gone", "gone") is False
    assert scenarios._the_stop_reached_the_process("S", "S") is False


def test_the_manager_is_waited_for_even_when_the_scope_does_not_stop(monkeypatch, tmp_path):
    """The scope may fail to stop; the manager must still be waited for."""

    calls: list[str] = []

    class _Manager:
        def wait(self, timeout: float | None = None) -> int:
            calls.append("wait")
            return 0

        def kill(self) -> None:
            calls.append("kill")

    scope = tmp_path / "the-scope-that-is-not-there"
    monkeypatch.setattr(scenarios, "systemd_scope", lambda *a, **k: (scope, _Manager()))

    def failing_stop(unit: str) -> str:
        raise RuntimeError("the manager did not answer")

    monkeypatch.setattr(scenarios, "systemd_stop", failing_stop)
    with pytest.raises(RuntimeError):
        scenarios.scenario_systemd()
    assert "wait" in calls, "the manager was left behind"


def test_a_zombie_does_not_keep_the_cgroup_populated(host, mode):
    """An unreaped child does not keep the subtree busy.

    The dying task stays associated with the cgroup until it is reaped,
    but the kernel does not list it in `cgroup.procs` and does not count
    it as live, so the cgroup is empty before the reap.  The zombie is
    still a task of its parent, and the reap is still the right thing to
    do - it is not what makes the cgroup empty.
    """

    record = run("kill", mode)
    assert set(record["the_children_were_zombies_before_the_reap"].values()) == {"Z"}, record
    assert record["the_members_before_the_reap"] == [], record
    assert record["the_state_of_the_subtree_before_the_reap"] == "EMPTY", record


def test_the_cleanup_removes_the_cgroups_below_the_workload(tmp_path):
    """A cgroup with a child cannot be removed: the child goes first.

    The kill scenario makes a nested cgroup on purpose, and the subtree
    of the workload cannot be removed while that child is there.  The
    child is removed as well, or the host keeps the subtree for ever.
    """

    nested = tmp_path / "nested"
    nested.mkdir()

    class _Stub:
        path = tmp_path

        def kill(self) -> None:
            return None

        def wait_empty(self, timeout: float = 2.0) -> None:
            return None

        def destroy(self) -> None:
            try:
                tmp_path.rmdir()
            except OSError as exc:
                raise WorkloadRefused(f"{tmp_path} was not removed: {exc}") from exc

    problems = scenarios._cleanup(cast(Workload, _Stub()))
    assert problems == "", problems
    assert not nested.exists(), "the nested cgroup was left behind"
    assert not tmp_path.exists(), "the subtree of the workload was left behind"


def test_the_cleanup_goes_on_after_a_failure(tmp_path):
    """A failure in the middle of the cleanup does not stop the cleanup.

    The children are reaped and the subtree is removed even when the stop
    of the workload failed, and every failure is said.
    """

    calls: list[str] = []

    class _Stub:
        path = tmp_path

        def kill(self) -> None:
            calls.append("kill")
            raise OSError(errno.EIO, "the subtree is gone")

        def wait_empty(self, timeout: float = 2.0) -> None:
            calls.append("wait_empty")
            raise OSError(errno.EIO, "the subtree is gone")

        def destroy(self) -> None:
            calls.append("destroy")
            raise OSError(errno.EIO, "the subtree is gone")

    problems = scenarios._cleanup(cast(Workload, _Stub()))
    assert calls == ["kill", "wait_empty", "destroy"], calls
    assert "the workload was not stopped" in problems, problems
    assert "the emptiness of the workload was not established" in problems, problems
    assert "was not removed" in problems, problems


def test_a_child_that_is_gone_before_the_program_is_not_a_spawn(tmp_path):
    """The end of the pipe is not a proof that the program ran.

    A child that was killed before it reached the program says nothing at
    all, and the parent does not report a workload that never ran.
    """

    workload = _a_directory(tmp_path)
    gate = workload.spawn_gated([sys.executable, CHILD, "marker", str(tmp_path / "marker")])
    os.kill(gate.pid, 9)
    _reap_within(gate.pid)
    with pytest.raises(WorkloadRefused) as refusal:
        gate.open()
    assert "reached the program" in str(refusal.value), refusal.value


def test_a_child_that_was_killed_before_the_program_is_not_a_spawn():
    """A child that was killed before the exec is not a program.

    The end of the pipe says that the child said nothing, and a child
    that was killed says nothing at all.  The kernel is asked: the corpse
    of a child has a status, and a child that was killed has no program
    that ran.
    """

    read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
    pid = os.fork()
    if pid == 0:  # pragma: no cover - the child never returns
        os.close(read_fd)
        time.sleep(30)
        os._exit(0)
    os.close(write_fd)
    try:
        os.kill(pid, 9)
        with pytest.raises(WorkloadRefused) as refusal:
            cgroup2._the_child_must_have_run(read_fd, pid, ["the-program"])
        assert "killed before it reached the program" in str(refusal.value), refusal.value
    finally:
        # The refusal closed the descriptor of the answer already.
        with contextlib.suppress(OSError):
            os.close(read_fd)
        _reap_within(pid)


def test_a_reason_that_is_written_in_parts_is_written_whole(monkeypatch):
    """A reason that is cut in half is a reason the parent cannot read."""

    real_write = os.write

    def short_write(fd: int, data: bytes) -> int:
        return real_write(fd, data[:1])

    read_fd, write_fd = os.pipe()
    try:
        monkeypatch.setattr(os, "write", short_write)
        try:
            cgroup2._write_all(write_fd, b"a reason that is whole")
        finally:
            monkeypatch.undo()
        assert os.read(read_fd, 100) == b"a reason that is whole"
    finally:
        monkeypatch.undo()
        # BOTH descriptors are closed on every path out of the test: a
        # write that raises must not leave a pipe behind either.
        for fd in (read_fd, write_fd):
            with contextlib.suppress(OSError):
                os.close(fd)


def test_a_clone3_that_cannot_report_is_stopped_and_reaped(tmp_path, monkeypatch):
    """The measurement path must not leave a child behind.

    A child that dies before the program is refused, and the refusal
    takes the child down: the child of nobody is not left running.
    """

    workload = _a_directory(tmp_path)
    read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
    pids: list[int] = []

    def fake_clone3(cgroup_fd: int, argv: list[str]) -> tuple[int, int]:
        pid = os.fork()
        if pid == 0:  # pragma: no cover - the child never runs a program
            os.close(read_fd)
            os.kill(os.getpid(), 9)
            os._exit(0)
        os.close(write_fd)
        pids.append(pid)
        return pid, read_fd

    monkeypatch.setattr(cgroup2, "_clone3_into_cgroup", fake_clone3)
    try:
        with pytest.raises(WorkloadRefused):
            workload.clone3_into([sys.executable, CHILD, "marker", str(tmp_path / "marker")])
    finally:
        monkeypatch.undo()
        # The child is stopped and reaped on every path out of the test:
        # a failed assertion must not leave the child of the measurement
        # behind.
        for pid in pids:
            problem = _the_child_is_stopped_and_reaped(pid)
            if problem:
                if sys.exc_info()[0] is None:
                    pytest.fail(problem)
                print(problem)
    assert pids, "the child was never started"
    assert _state(pids[0]) == "gone", "the child was left behind"


def test_a_clone3_child_that_leaves_at_once_is_not_refused(tmp_path, monkeypatch):
    """A program that ran and left cannot be checked for its placement.

    The kernel places the child before it runs a single instruction, and
    a child that is gone is not a live member of the subtree any more:
    it is not listed in cgroup.procs and it is not counted as live.  The
    task itself stays associated with the cgroup until it is reaped.
    There is no workload to own, and nothing that could be verified.
    """

    workload = _a_directory(tmp_path)
    # The stand-in has a cgroup.procs of its own: the kernel is never
    # asked about it, and the file says that nobody is in it.
    (workload.path / "cgroup.procs").write_text("")
    read_fd, write_fd = os.pipe2(os.O_CLOEXEC)

    def fake_clone3(cgroup_fd: int, argv: list[str]) -> tuple[int, int]:
        pid = os.fork()
        if pid == 0:  # pragma: no cover - the child leaves at once
            os.close(read_fd)
            os._exit(0)
        os.close(write_fd)
        return pid, read_fd

    monkeypatch.setattr(cgroup2, "_clone3_into_cgroup", fake_clone3)
    try:
        pid = workload.spawn_clone3([sys.executable, CHILD, "marker", str(tmp_path / "marker")])
    finally:
        monkeypatch.undo()
    assert pid > 0, "the spawn did not happen"
    assert _reap_within(pid) == 0, "the child did not leave at once"


def test_a_program_that_is_not_a_program_is_refused(tmp_path):
    """An argv that is not one is refused before anything is made.

    The check is made before the descriptors and before the fork: a
    program that cannot be run is not a workload, and the caller hears
    about it instead of a child that fails in the middle of its own
    bootstrap.  Nothing is left behind either: a refused program does
    not leak a descriptor and does not start a child.
    """

    workload = _a_directory(tmp_path)
    before_fds = len(os.listdir("/proc/self/fd"))
    before_children = _the_children_of_this_process()
    for argv in ([], [""], [sys.executable, ""], [None]):
        for call in (
            lambda given=argv: workload.spawn_clone3(given),
            lambda given=argv: workload.clone3_into(given),
            lambda given=argv: workload.spawn_attached(given),
            lambda given=argv: workload.spawn_gated(given),
        ):
            with pytest.raises(ValueError):
                call()
    assert len(os.listdir("/proc/self/fd")) == before_fds, "a refused program left a descriptor"
    assert _the_children_of_this_process() == before_children, "a refused program started a child"


def test_a_spawn_is_the_pid_and_not_the_story_of_the_spawn():
    """The pid of a spawn is written down as the number.

    A pid goes into the listing of a cgroup and into the path of /proc,
    and a spawn that carries the placement must not change the way the
    pid is written: the story of the spawn is in the repr, and the pid
    is the pid everywhere else.
    """

    spawned = cgroup2.Spawned(4242, cgroup2.Placement("PLACED", 4242))
    assert str(spawned) == "4242", str(spawned)
    assert f"{spawned}" == "4242", f"{spawned}"
    assert int(spawned) == 4242, int(spawned)
    assert spawned + 1 == 4243, spawned + 1
    assert json.dumps({"pid": spawned}) == '{"pid": 4242}', json.dumps({"pid": spawned})
    assert "PLACED" in repr(spawned), repr(spawned)


def test_a_child_that_leaves_before_the_check_is_exited(tmp_path):
    """A child that has left is EXITED, and not a placement that failed.

    The kernel does not list a task that is dying in `cgroup.procs`, so a
    child that left cannot be looked for there: its absence is not a proof
    that the kernel did not place it.  The answer says EXITED, and it says
    it about a child that is really gone.
    """

    workload = _a_directory(tmp_path)
    # The stand-in has a cgroup.procs of its own: the kernel is never
    # asked about it, and the file says that nobody is in it.
    (workload.path / "cgroup.procs").write_text("")
    pid = os.fork()
    if pid == 0:  # pragma: no cover - the child leaves at once
        os._exit(0)
    try:
        deadline = time.monotonic() + 10
        while _state(pid) not in ("Z", "gone") and time.monotonic() < deadline:
            time.sleep(0.01)
        placement = workload.placement(pid)
    finally:
        problem = _the_child_is_stopped_and_reaped(pid)
        if problem:
            pytest.fail(problem)
    assert placement.state == "EXITED", placement
    assert placement.exited, placement
    assert not placement.placed, placement
    assert not placement.misplaced, placement


def test_a_spawn_that_leaves_at_once_says_that_it_left(tmp_path, monkeypatch):
    """The spawn of a child that had left is not a running workload.

    The placement travels with the pid, so a caller that needs a
    workload that is still there can tell the two apart: PLACED is a
    child in the subtree, and EXITED is a child that had already left
    when the placement was checked.
    """

    workload = _a_directory(tmp_path)
    (workload.path / "cgroup.procs").write_text("")
    read_fd, write_fd = os.pipe2(os.O_CLOEXEC)

    def fake_clone3(cgroup_fd: int, argv: list[str]) -> tuple[int, int]:
        pid = os.fork()
        if pid == 0:  # pragma: no cover - the child leaves at once
            os.close(read_fd)
            os._exit(0)
        os.close(write_fd)
        return pid, read_fd

    monkeypatch.setattr(cgroup2, "_clone3_into_cgroup", fake_clone3)
    try:
        spawned = workload.spawn_clone3([sys.executable, CHILD, "marker", str(tmp_path / "marker")])
    finally:
        monkeypatch.undo()
    assert spawned.placement.state == "EXITED", spawned.placement
    assert not spawned.running, "a child that had left is not a running workload"
    assert _reap_within(spawned) == 0, "the child did not leave at once"


def test_a_child_that_is_alive_outside_the_subtree_is_misplaced(tmp_path):
    """A live child that is not in the subtree is MISPLACED, and refused.

    This is the failure of the kernel that the experiment measures: the
    call was accepted, the child is alive, and the child is somewhere
    else.  The answer says MISPLACED, and a spawn that is asked to own
    such a child is refused with the evidence.
    """

    workload = _a_directory(tmp_path)
    (workload.path / "cgroup.procs").write_text("")
    pid = os.fork()
    if pid == 0:  # pragma: no cover - the child stays alive
        time.sleep(30)
        os._exit(0)
    try:
        placement = workload.placement(pid)
        assert placement.state == "MISPLACED", placement
        assert placement.misplaced, placement
        with pytest.raises(UnsupportedHost) as refusal:
            workload._require_placed(pid, "clone3(CLONE_INTO_CGROUP)")
    finally:
        problem = _the_child_is_stopped_and_reaped(pid)
        if problem:
            pytest.fail(problem)
    assert refusal.value.detail.get("pid") == pid, refusal.value.detail


def test_the_status_of_a_corpse_is_not_taken_away_from_the_caller():
    """The status is looked at and not taken: the caller may still reap."""

    pid = os.fork()
    if pid == 0:  # pragma: no cover - the child never returns
        time.sleep(30)
        os._exit(0)
    try:
        os.kill(pid, 9)
        deadline = time.monotonic() + 10
        fate = None
        while fate is None and time.monotonic() < deadline:
            fate = cgroup2._the_fate_of_the_child(pid)
            if fate is None:
                time.sleep(0.02)
        assert fate is not None, "the fate of the child was not established"
        left, code = fate
        assert left is False and code == 9, fate
        # The status is still there for the caller that reaps the child.
        waited, status = os.waitpid(pid, 0)
        assert waited == pid, waited
        assert os.WIFSIGNALED(status), status
    finally:
        with contextlib.suppress(ChildProcessError, OSError):
            os.waitpid(pid, os.WNOHANG)


def test_a_child_that_cannot_report_its_failure_is_not_a_spawn(tmp_path, monkeypatch):
    """A reason that could not be written is still a failure.

    The child leaves with the status that says it failed, and the parent
    refuses: the end of the pipe and a status of zero are the only two
    things that say the program ran.
    """

    real_write = os.write

    def failing_write(fd: int, data: bytes) -> int:
        if b"did not run" in data:
            raise OSError(32, "broken pipe")
        return real_write(fd, data)

    workload = _a_directory(tmp_path)
    monkeypatch.setattr(os, "write", failing_write)
    try:
        with pytest.raises(WorkloadRefused):
            workload.spawn_attached(["/nonexistent/poc-program"])
    finally:
        monkeypatch.undo()


def test_a_gate_that_was_given_up_does_not_leak_its_descriptor(tmp_path):
    """A gate nobody opens is a gate that is closed and dropped.

    The descriptor of the answer of the child goes with it: a gate that
    is given up must not leave a descriptor behind either.
    """

    before = len(os.listdir("/proc/self/fd"))
    workload = _a_directory(tmp_path)
    gate = workload.spawn_gated([sys.executable, CHILD, "marker", str(tmp_path / "marker")])
    try:
        gate.close()
        assert len(os.listdir("/proc/self/fd")) == before, "the gate leaked its descriptor"
        assert _reap_within(gate.pid) == cgroup2.CHILD_FAILED_EXIT, "the child ran without the gate"
    finally:
        # The child is reaped on every path out of the test: a failed
        # assertion must not leave the child behind.
        problem = _the_child_is_stopped_and_reaped(gate.pid)
        if problem:
            if sys.exc_info()[0] is None:
                pytest.fail(problem)
            print(problem)


def test_a_child_that_cannot_run_is_not_a_spawn(tmp_path):
    """A program that does not exist is not a workload.

    The child says why it did not run, and the parent refuses the spawn
    instead of reporting a child that is already gone.
    """

    workload = _a_directory(tmp_path)
    gate = workload.spawn_gated(["/nonexistent/poc-program"])
    try:
        with pytest.raises(WorkloadRefused) as refusal:
            gate.open()
    finally:
        with contextlib.suppress(OSError):
            os.kill(gate.pid, 9)
        _reap_within(gate.pid)
    assert "poc-program" in str(refusal.value), refusal.value


def test_a_child_that_cannot_change_its_uid_is_not_a_spawn(tmp_path, monkeypatch):
    """A setuid that failed is not a workload.

    The child says what the kernel said, and the parent refuses the spawn
    instead of reporting a child that never ran.
    """

    def failing_setuid(uid: int) -> None:
        raise PermissionError(errno.EPERM, "the uid could not be changed")

    monkeypatch.setattr(os, "setuid", failing_setuid)
    workload = _a_directory(tmp_path)
    gate = workload.spawn_gated([sys.executable, CHILD, "sleep", "5"], uid=1)
    try:
        with pytest.raises(WorkloadRefused) as refusal:
            gate.open()
    finally:
        with contextlib.suppress(OSError):
            os.kill(gate.pid, 9)
        _reap_within(gate.pid)
    assert "the uid could not be changed" in str(refusal.value), refusal.value


def test_a_child_that_cannot_close_its_descriptors_is_not_a_spawn(tmp_path, monkeypatch):
    """A descriptor that could not be closed must not reach the workload.

    The failure of the child is told to the parent, so the parent does
    not mistake the end of the pipe for a child that ran.
    """

    parent = os.getpid()
    real_close = os.close

    def failing_close(fd: int) -> None:
        if os.getpid() != parent and fd > 2:
            raise OSError(errno.EIO, "the descriptor is stuck")
        real_close(fd)

    monkeypatch.setattr(os, "close", failing_close)
    workload = _a_directory(tmp_path)
    gate = workload.spawn_gated([sys.executable, CHILD, "sleep", "5"])
    try:
        with pytest.raises(WorkloadRefused) as refusal:
            gate.open()
    finally:
        with contextlib.suppress(OSError):
            os.kill(gate.pid, 9)
        _reap_within(gate.pid)
    assert "the descriptor is stuck" in str(refusal.value), refusal.value


def test_a_child_that_cannot_run_is_refused_by_the_attach_path(tmp_path):
    """The attach path does not report a spawn that did not happen.

    The child is stopped and reaped on the way out, so the refusal does
    not leave a child behind either.
    """

    workload = _a_directory(tmp_path)
    before = _the_children_of_this_process()
    try:
        with pytest.raises(WorkloadRefused):
            workload.spawn_attached(["/nonexistent/poc-program"], barrier=False)
        after = _the_children_of_this_process()
        assert after == before, f"the child was left behind: {after - before}"
    finally:
        # A child that was created by the spawn is stopped and reaped on
        # every path out of the test: a failed assertion must not leave
        # the very process the test detected.
        for pid in _the_children_of_this_process() - before:
            problem = _the_child_is_stopped_and_reaped(pid)
            if problem:
                if sys.exc_info()[0] is None:
                    pytest.fail(problem)
                print(problem)


def test_a_mapper_does_not_outlive_the_helper_that_started_it(tmp_path, monkeypatch):
    """A mapper that is still running is still writing maps.

    The helper has a group of its own, so stopping the helper stops the
    mapper with it - and a mapper left behind is a process left behind.

    The mapper is a child of the helper and not of the test, so the test
    cannot reap it: the test makes itself a subreaper, and the orphan is
    adopted by the test and reaped by the test.  A corpse that nobody
    reaps is a corpse for ever, and the test waits for GONE and not for a
    state that says the mapper is not running any more.
    """

    started = tmp_path / "mapper.pid"

    def blocking_mapper() -> str:
        mapper = subprocess.Popen(["sleep", "30"])
        started.write_text(str(mapper.pid))
        mapper.wait()
        return "ok"

    monkeypatch.setattr(sandbox, "_run_mapper", blocking_mapper)
    helper_pid, go_write, answer_read = sandbox._fork_mapper()
    mapper_pid = 0
    _adopt_the_orphans()
    try:
        os.write(go_write, b"g")
        os.close(go_write)
        go_write = -1
        deadline = time.monotonic() + 5
        while not started.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        assert started.exists(), "the mapper did not start"
        mapper_pid = int(started.read_text())
        sandbox._stop_the_helper(helper_pid)
        # The mapper is ours now: the death of the helper made it an
        # orphan, and this process adopts the orphans of its children.
        deadline = time.monotonic() + 10
        while _state(mapper_pid) != "gone" and time.monotonic() < deadline:
            with contextlib.suppress(ChildProcessError, OSError):
                os.waitpid(mapper_pid, os.WNOHANG)
            time.sleep(0.02)
        assert _state(mapper_pid) == "gone", "the mapper outlived the helper"
    finally:
        if go_write >= 0:
            with contextlib.suppress(OSError):
                os.close(go_write)
        with contextlib.suppress(OSError):
            os.close(answer_read)
        with contextlib.suppress(OSError):
            os.kill(helper_pid, 9)
        _reap_within(helper_pid)
        if mapper_pid:
            # The mapper is stopped and reaped before the subreaper mode
            # is turned off: a corpse that nobody reaps is a corpse for
            # ever, and the mapper is a child of the test once it is
            # adopted.
            problem = _the_adopted_child_is_stopped_and_reaped(mapper_pid)
            if problem:
                if sys.exc_info()[0] is None:
                    pytest.fail(problem)
                print(problem)
        _stop_adopting_the_orphans()


def test_a_helper_that_does_not_answer_is_an_uncertain_map():
    """A helper that never answers must not hold the supervisor for ever.

    The wait for the answer has a deadline, the helper is stopped, and
    the map it was writing is UNCERTAIN - so the single-uid fallback is
    not possible either.
    """

    go_read, go_write = os.pipe()
    answer_read, answer_write = os.pipe()
    pid = os.fork()
    if pid == 0:  # pragma: no cover - the helper never returns
        os.close(go_write)
        os.close(answer_read)
        os.read(go_read, 1)
        time.sleep(30)
        os._exit(0)
    os.close(go_read)
    os.close(answer_write)
    try:
        started = time.monotonic()
        answer = sandbox._map_the_range((pid, go_write, answer_read), timeout=0.5)
        elapsed = time.monotonic() - started
        assert answer.startswith("err:uncertain"), answer
        assert sandbox._fallback_is_possible(answer) is False, answer
        assert elapsed < 10, f"the wait was not bounded: {elapsed}"
        assert _state(pid) == "gone", "the helper was left behind"
    finally:
        # The descriptors of the helper are closed and the helper is
        # stopped and reaped on every path out of the test: a helper
        # that is left behind is a corpse of the supervisor.
        for fd in (go_write, answer_read):
            with contextlib.suppress(OSError):
                os.close(fd)
        problem = _the_child_is_stopped_and_reaped(pid)
        if problem:
            if sys.exc_info()[0] is None:
                pytest.fail(problem)
            print(problem)


def test_the_cleanup_removes_a_hierarchy_of_any_depth(tmp_path):
    """A cgroup with a child cannot be removed: every child goes first.

    The list of the cgroups below the workload is DEEPEST first, so a
    hierarchy of three levels is removed as well as a hierarchy of one.
    """

    deep = tmp_path / "one" / "two"
    deep.mkdir(parents=True)

    class _Stub:
        path = tmp_path

        def kill(self) -> None:
            return None

        def wait_empty(self, timeout: float = 2.0) -> None:
            return None

        def destroy(self) -> None:
            try:
                tmp_path.rmdir()
            except OSError as exc:
                raise WorkloadRefused(f"{tmp_path} was not removed: {exc}") from exc

    problems = scenarios._cleanup(cast(Workload, _Stub()))
    assert problems == "", problems
    assert not deep.exists(), "the nested cgroup was left behind"
    assert not tmp_path.exists(), "the subtree of the workload was left behind"


def test_the_cleanup_reports_a_listing_that_failed(tmp_path, monkeypatch):
    """A hierarchy that cannot be listed is not an empty hierarchy.

    The enumeration that failed is said, and the cleanup goes on.
    """

    real_iterdir = Path.iterdir

    def failing_iterdir(self: Path) -> object:
        if self == tmp_path:
            raise OSError(errno.EACCES, "permission denied")
        return real_iterdir(self)

    monkeypatch.setattr(Path, "iterdir", failing_iterdir)

    class _Stub:
        path = tmp_path

        def kill(self) -> None:
            return None

        def wait_empty(self, timeout: float = 2.0) -> None:
            return None

        def destroy(self) -> None:
            return None

    problems = scenarios._cleanup(cast(Workload, _Stub()))
    assert "could not be listed" in problems, problems


def test_the_owner_of_a_destination_that_cannot_be_read(tmp_path, monkeypatch):
    """A stat that failed for another reason says nothing at all.

    An unknown is not a "no": a destination that cannot be read is not
    reported as a destination that is not there.
    """

    real_stat = Path.stat

    def failing_stat(self: Path, *args: object, **kwargs: object) -> object:
        if self == tmp_path / "there":
            raise PermissionError(errno.EACCES, "permission denied")
        return real_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", failing_stat)
    assert child._the_owner_of(tmp_path / "there") == (None, None)


def test_the_cleanup_reports_an_entry_that_cannot_be_read(tmp_path, monkeypatch):
    """An entry whose metadata cannot be read is not a file that is not there.

    The failure is said, and the cleanup does not claim that the hierarchy
    was empty.
    """

    nested = tmp_path / "nested"
    nested.mkdir()
    real_stat = Path.stat

    def failing_stat(self: Path, *args: object, **kwargs: object) -> object:
        if self == nested:
            raise PermissionError(errno.EACCES, "permission denied")
        return real_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", failing_stat)

    class _Stub:
        path = tmp_path

        def kill(self) -> None:
            return None

        def wait_empty(self, timeout: float = 2.0) -> None:
            return None

        def destroy(self) -> None:
            return None

    problems = scenarios._cleanup(cast(Workload, _Stub()))
    assert "could not be read" in problems, problems


def test_a_read_that_was_interrupted_is_read_again(monkeypatch):
    """An interrupted read is not a gate that was never opened.

    The gate is read again, and the token that arrives is the token.
    """

    read_fd, write_fd = os.pipe()
    real_read = os.read
    calls = {"n": 0}

    def interrupted(fd: int, size: int) -> bytes:
        if fd == read_fd and calls["n"] == 0:
            calls["n"] += 1
            raise InterruptedError
        return real_read(fd, size)

    monkeypatch.setattr(os, "read", interrupted)
    monkeypatch.setenv(child.GATE_FD_ENV, str(read_fd))
    monkeypatch.setenv(child.GATE_TOKEN_ENV, cgroup2.GATE_TOKEN.decode())
    os.write(write_fd, cgroup2.GATE_TOKEN)
    try:
        assert child.wait_for_the_gate() is True
    finally:
        for fd in (read_fd, write_fd):
            with contextlib.suppress(OSError):
                os.close(fd)


def test_a_leader_that_cannot_fork_stops_the_descendant_it_had(tmp_path):
    """A descendant that was already forked must not be left behind.

    It would run for ever, and nobody would know about it.  The
    descendant is a child of the leader and not of the test, so the test
    makes itself a subreaper: the orphan is adopted by the test, and the
    test reaps it instead of leaving a corpse behind.
    """

    manifest = tmp_path / "manifest"
    script = (
        "import os, sys\n"
        f"sys.path.insert(0, {str(HERE)!r})\n"
        "import child\n"
        "real_fork = os.fork\n"
        "calls = []\n"
        "def failing_fork():\n"
        "    calls.append(1)\n"
        "    if len(calls) > 1:\n"
        '        raise OSError(11, "cannot fork")\n'
        "    return real_fork()\n"
        "os.fork = failing_fork\n"
        f"child.mode_leader({str(manifest)!r}, 2)\n"
    )
    _adopt_the_orphans()
    descendants: list[int] = []
    try:
        result = subprocess.run(
            [sys.executable, "-c", script], capture_output=True, text=True, timeout=TIMEOUT
        )
        assert result.returncode == 1, result.stderr
        record = json.loads(manifest.read_text().splitlines()[-1])
        assert record["role"] == "leader", record
        assert "cannot fork" in record["error"], record
        descendant = record["descendants"][0]
        descendants.append(descendant)
        # The descendant is ours now: the leader left it behind and this
        # process adopts the orphans of its own children.
        deadline = time.monotonic() + 10
        while _state(descendant) != "gone" and time.monotonic() < deadline:
            with contextlib.suppress(ChildProcessError, OSError):
                os.waitpid(descendant, os.WNOHANG)
            time.sleep(0.02)
        assert _state(descendant) == "gone", "the descendant was left behind"
    finally:
        # Every descendant that was recorded is stopped and reaped before
        # the subreaper mode is turned off: a corpse that nobody reaps is
        # a corpse for ever.
        for descendant in descendants:
            problem = _the_adopted_child_is_stopped_and_reaped(descendant)
            if problem:
                if sys.exc_info()[0] is None:
                    pytest.fail(problem)
                print(problem)
        _stop_adopting_the_orphans()


def test_a_leader_that_cannot_write_its_manifest_stops_its_descendants(tmp_path):
    """The note of the leader may be the thing that fails.

    The descendants that were already forked must be stopped all the
    same, and the leader must not report a run that did not happen.
    """

    manifest = tmp_path / "manifest"
    pids_file = tmp_path / "pids"
    script = (
        "import os, sys\n"
        f"sys.path.insert(0, {str(HERE)!r})\n"
        "import child\n"
        "real_note = child.note\n"
        "real_fork = os.fork\n"
        "def failing_note(manifest, **fields):\n"
        "    if fields.get('role') == 'leader':\n"
        "        raise OSError(13, 'cannot write the manifest')\n"
        "    return real_note(manifest, **fields)\n"
        "def recording_fork():\n"
        "    pid = real_fork()\n"
        "    if pid > 0:\n"
        f"        open({str(pids_file)!r}, 'a').write(str(pid) + chr(10))\n"
        "    return pid\n"
        "child.note = failing_note\n"
        "os.fork = recording_fork\n"
        f"child.mode_leader({str(manifest)!r}, 2)\n"
    )
    _adopt_the_orphans()
    descendants: list[int] = []
    try:
        result = subprocess.run(
            [sys.executable, "-c", script], capture_output=True, text=True, timeout=TIMEOUT
        )
        assert result.returncode == 1, result.stderr
        descendants = [int(line) for line in pids_file.read_text().splitlines() if line.strip()]
        assert descendants, "the leader forked nothing"
        for pid in descendants:
            deadline = time.monotonic() + 10
            while _state(pid) != "gone" and time.monotonic() < deadline:
                with contextlib.suppress(ChildProcessError, OSError):
                    os.waitpid(pid, os.WNOHANG)
                time.sleep(0.02)
            assert _state(pid) == "gone", "the descendant was left behind"
    finally:
        # Every descendant that was recorded is stopped and reaped before
        # the subreaper mode is turned off: a corpse that nobody reaps is
        # a corpse for ever.
        for descendant in descendants:
            problem = _the_adopted_child_is_stopped_and_reaped(descendant)
            if problem:
                if sys.exc_info()[0] is None:
                    pytest.fail(problem)
                print(problem)
        _stop_adopting_the_orphans()


def test_the_interpreter_is_looked_at_where_it_really_is(tmp_path):
    """A link is not the file: the file the link points at is what runs."""

    if not os.stat("/tmp").st_mode & 0o001:
        pytest.skip("nobody else may go into /tmp on this host")
    root = Path(tempfile.mkdtemp(dir="/tmp"))
    try:
        root.chmod(0o755)
        secret = root / "secret"
        secret.mkdir(mode=0o700)
        program = secret / "python3"
        program.write_text("#!/bin/sh\n")
        program.chmod(0o755)
        link = root / "python3"
        link.symlink_to(program)
        shared = root / "shared"
        shared.write_text("#!/bin/sh\n")
        shared.chmod(0o755)
        assert scenarios._the_executable_that_others_may_run(str(link)) is None, (
            "a file under a secret directory was taken for a file of everybody"
        )
        assert scenarios._the_executable_that_others_may_run(str(program)) is None, (
            "a secret directory is not for others"
        )
        assert scenarios._the_executable_that_others_may_run(str(shared)) == str(shared), (
            "a program of everybody was refused"
        )
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_the_owner_of_a_destination_that_is_not_there(tmp_path):
    """The question is asked once: a destination that goes away is no crash.

    The write that failed is what the experiment has to report, and it
    must not be taken away by a second question about a file that is
    gone.
    """

    assert child._the_owner_of(tmp_path / "no-such-file") == (False, None)
    target = tmp_path / "there"
    target.write_text("")
    assert child._the_owner_of(target) == (True, os.getuid())
