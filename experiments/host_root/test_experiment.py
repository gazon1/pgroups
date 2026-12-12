"""The proofs of the host-root experiment, as tests.

Two kinds of test live here, and they are apart on purpose.

The FIRST kind needs nothing but the code: the framing of the private
protocol, the gate that stays shut, the environment the workload gets,
the unit that delegates and does not chown.  These run everywhere.

The SECOND kind needs a real host: a booted systemd, a cgroup v2
hierarchy, a unit with Delegate=yes and a root supervisor inside it.
These are the proofs the issue asks for, and they SKIP with a reason on
a host that cannot do the experiment.  They never skip on a host that
can do it and does not: that is a failure, and it is the whole point.

Run the second kind as root:

    sudo python3 -m pytest experiments/host_root
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE))

import bootstrap  # noqa: E402
import driver  # noqa: E402
import host  # noqa: E402
import scenarios  # noqa: E402
import supervisor as sup  # noqa: E402
import workload  # noqa: E402

UNIT_TEMPLATE = HERE / "poc-supervisor.service.in"
DRIVER = HERE / "driver.py"


# -- the parts that need nothing but the code ---------------------------


def test_the_unit_delegates_the_subtree_and_does_not_chown_it() -> None:
    """The unit is the boundary, and it says what it does."""

    text = UNIT_TEMPLATE.read_text()
    assert "Delegate=yes" in text
    assert "KillMode=control-group" in text
    # A User= that is not root makes systemd chown the delegated subtree
    # to that user, and a subtree the workload owns is not a boundary.
    for line in text.splitlines():
        if line.strip().startswith("User="):
            assert line.strip() == "User=root"


def test_the_unit_does_not_run_a_shell() -> None:
    """The ExecStart of the unit is a program, not a line of a shell."""

    text = UNIT_TEMPLATE.read_text()
    assert "/bin/sh" not in text
    assert "scenarios.py" in text


def test_the_protocol_is_framed() -> None:
    """A message is read whole, and a short message is not a message."""

    read_fd, write_fd = os.pipe()
    try:
        bootstrap.write_message(write_fd, b"hello")
        assert bootstrap.read_message(read_fd) == b"hello"
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_a_half_written_message_is_not_a_message() -> None:
    """The end of the pipe in the middle of a message is a refusal."""

    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, bootstrap.LENGTH.pack(64) + b"half")
        os.close(write_fd)
        write_fd = -1
        assert bootstrap.read_message(read_fd) is None
    finally:
        os.close(read_fd)
        if write_fd >= 0:
            os.close(write_fd)


def test_the_end_of_the_pipe_is_not_a_token() -> None:
    """A gate that nobody opens is a gate that is shut."""

    read_fd, write_fd = os.pipe()
    try:
        os.close(write_fd)
        assert bootstrap.read_message(read_fd) is None
    finally:
        os.close(read_fd)


def test_the_bootstrap_closes_every_descriptor_but_the_named_ones() -> None:
    """The workload inherits nothing but the protocol and the stdio.

    The closing happens in a forked child, and not in the test: the
    function closes EVERY descriptor above the standard ones, and the
    test runner has descriptors of its own that it needs.
    """

    read, write = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(read)
        try:
            extra = os.open("/dev/null", os.O_RDONLY)
            closed = bootstrap.close_everything((write,))
            os.write(
                write,
                json.dumps({"closed": closed, "extra": extra, "kept": write}).encode(),
            )
        finally:
            os._exit(0)
    os.close(write)
    raw = b""
    while True:
        piece = os.read(read, 65536)
        if not piece:
            break
        raw += piece
    os.close(read)
    os.waitpid(pid, 0)

    answer = json.loads(raw.decode("utf-8"))
    closed = list(answer["closed"])
    assert answer["extra"] in closed
    assert answer["kept"] not in closed
    assert 0 not in closed
    assert 1 not in closed
    assert 2 not in closed


def test_the_environment_of_the_workload_is_not_the_environment_of_the_supervisor() -> None:
    """The workload gets a minimal environment, and no privileged one."""

    environment = sup.Supervisor(
        host.WorkloadIdentity(uid=1000, gid=1000), "poc-supervisor.service"
    ).workload_environment()
    assert "LD_PRELOAD" not in environment
    assert "LD_LIBRARY_PATH" not in environment
    assert "PYTHONPATH" not in environment
    assert "PYTHONSTARTUP" not in environment
    assert environment["HOME"] == "/nonexistent"
    # The descriptors of the protocol are not in it: the workload must
    # not inherit the pipe the supervisor speaks on.
    assert "POC_CTRL_FD" not in environment
    assert "POC_REPORT_FD" not in environment


def test_the_host_refuses_a_root_workload_identity() -> None:
    """The workload identity must not be root: that is the whole point."""

    prerequisites = host.detect("poc-supervisor.service", host.WorkloadIdentity(uid=0, gid=0))
    assert not prerequisites.ok
    assert any("not" in problem and "unprivileged" in problem for problem in prerequisites.problems)


def test_the_fault_points_are_the_ones_the_issue_names() -> None:
    """The failure paths are the ones that are measured."""

    assert set(sup.FAULT_POINTS) == {
        "before-cgroup",
        "after-cgroup",
        "after-fork",
        "after-attach",
        "during-drop",
        "before-gate",
        "during-kill",
        "during-empty-check",
    }


def test_a_destination_that_does_not_exist_is_a_refusal_and_not_a_move() -> None:
    """The refusal of a write that could not happen at all.

    This test is about the ERROR HANDLING of the move, and not about
    the boundary: the destination here does not exist, so the kernel
    answered ENOENT, and the answer says what happened instead of
    saying "nothing".  A test that only checked that some write
    failed would pass for a reason that has nothing to do with the
    boundary, and the boundary itself is measured on the real host,
    where the three destinations are real cgroups (the migration
    scenario and its test).
    """

    answer = workload.try_to_move("/nonexistent-cgroup")
    assert answer["moved"] is False, answer
    assert answer["errno"] == errno.ENOENT, answer
    assert answer["permission"] is False, answer
    assert answer["cgroup_before"] == answer["cgroup_after"], answer


def test_the_capability_data_of_a_file_is_read_as_the_kernel_writes_it() -> None:
    """The capability xattr is a STRUCTURE, and it is read as one.

    The bytes below are the bytes of the kernel: the magic that names
    the revision and the flags, then the permitted and the inheritable
    sets in two halves of 32 bits each.  A data of an unknown revision
    is not parsed, because a guess about the bits of a capability is a
    guess about what a program may do.
    """

    blob = bytes.fromhex("0100000200200000000000000000000000000000")
    data = workload._parse_capability_data(blob)
    assert data["revision"] == 2, data
    assert data["effective_flag"] is True, data
    assert data["permitted_names"] == ["CAP_NET_RAW"], data
    assert data["inheritable_names"] == [], data
    # And a data of a revision the kernel does not have is a refusal.
    with pytest.raises(ValueError):
        workload._parse_capability_data(bytes.fromhex("0100000100200000000000000000000000000000"))


def test_the_state_of_a_child_is_read_where_it_survives_the_exit() -> None:
    """The credentials of a child are read from its ZOMBIE.

    A program that prints its usage and is gone within a millisecond
    cannot be sampled while it runs, and the zombie of the child holds
    the credentials of the process that exited.  The test forks a
    child of its own, lets it exit, and reads the state of the
    zombie: the uid columns, the capabilities and the exit status are
    all there.
    """

    pid = os.fork()
    if pid == 0:
        os._exit(3)
    observed = workload.observe_child(pid, deadline=workload.probe_deadline(5.0))
    assert observed.status_read is True, observed
    assert observed.exit_status == 3, observed
    assert observed.exec_failed is False, observed
    assert observed.final_state.startswith("Z"), observed
    assert len(observed.final_uid_columns) == 4, observed
    # The capabilities of the zombie are the capabilities of the
    # process that exited, and they are the capabilities of THIS
    # process: the test may run as root and it may not.
    assert observed.final_cap_effective == workload.baseline_of_self()["cap_effective"], observed


def test_a_child_that_could_not_exec_says_so() -> None:
    """A child that did not exec is not a child that ran and failed.

    The two say different things about the kernel, and the probe has
    to be able to tell them apart.
    """

    pid = os.fork()
    if pid == 0:
        os._exit(workload.EXEC_FAILED)
    observed = workload.observe_child(pid, deadline=workload.probe_deadline(5.0))
    assert observed.exit_status == workload.EXEC_FAILED, observed
    assert observed.exec_failed is True, observed


def test_a_probe_of_a_child_that_holds_the_pipe_open_is_bounded() -> None:
    """A child that does not close its pipe cannot hold the probe.

    The pipe of the error of the child is read to its end, and a child
    that hangs and holds the write end of that pipe open would hold
    the reader for ever.  The read is bounded, the deadline is the
    deadline of the WHOLE probe, and a probe that could not read its
    evidence to the end is not a measurement.
    """

    err_r, err_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(err_r)
        # The child holds the write end of the pipe open and does not
        # exit: the read of the pipe has to give up on its own.
        time.sleep(30.0)
        os._exit(0)
    os.close(err_w)
    try:
        started = time.monotonic()
        outcome = workload.observe_probe(pid, err_r, None, workload.probe_deadline(0.3))
        elapsed = time.monotonic() - started
        assert elapsed < 10.0, elapsed
        assert outcome.pipes_complete is False, outcome
        assert outcome.complete is False, outcome
    finally:
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)
        with contextlib.suppress(OSError):
            os.waitpid(pid, 0)
        os.close(err_r)


def test_a_probe_of_a_child_that_hangs_before_the_exec_is_bounded() -> None:
    """A child that hangs before its exec cannot hold the probe.

    The child writes nothing and hangs, and the pipes it holds open
    are read until the deadline passes.  The child is then killed, and
    the kill is checked: a kill that could not be sent is a kill that
    was not sent, and the record says so.
    """

    err_r, err_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(err_r)
        time.sleep(30.0)
        os._exit(0)
    os.close(err_w)
    try:
        started = time.monotonic()
        outcome = workload.observe_probe(pid, err_r, None, workload.probe_deadline(0.3))
        elapsed = time.monotonic() - started
        assert elapsed < 10.0, elapsed
        assert outcome.complete is False, outcome
        assert outcome.error_text == "", outcome
    finally:
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)
        with contextlib.suppress(OSError):
            os.waitpid(pid, 0)
        os.close(err_r)


def test_a_kill_that_could_not_be_sent_is_not_a_kill_that_was_sent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A kill that failed is said, and the child is not claimed dead.

    A child in a state of the kernel that SIGKILL does not end is a
    child that is still there, and a kill that could not be sent is
    not a kill that was sent.  The error is in the record, and the
    child that is left over is the duty of the supervisor and of the
    cgroup.
    """

    pid = os.fork()
    if pid == 0:
        time.sleep(30.0)
        os._exit(0)

    def broken(fd: int, sig: int) -> None:
        raise OSError(1, "the signal could not be sent")

    try:
        monkeypatch.setattr(os, "kill", broken)
        observed = workload.observe_child(pid, deadline=workload.probe_deadline(0.2))
    finally:
        monkeypatch.undo()
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)
        with contextlib.suppress(OSError):
            os.waitpid(pid, 0)
    assert observed.killed_by_the_probe is False, observed
    assert observed.kill_error, observed
    assert observed.did_not_exit is True, observed


def test_a_probe_that_holds_both_pipes_open_is_bounded_by_one_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The whole of a probe is ONE thing with ONE deadline.

    A child that hangs before its exec holds BOTH the pipe of its
    error and the pipe of its baseline open, and a probe that reads
    one of them and then gives the other a budget of its own is a
    probe of two budgets.  The pipes and the child are measured
    against the SAME moment, and the probe is over when that moment
    is.

    The kill of a child that does not end is faked here: the signal
    goes nowhere, and the child stays.  That is the case the old
    code waited for, a second and more, AFTER the deadline had
    passed.
    """

    err_r, err_w = os.pipe()
    base_r, base_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(err_r)
        os.close(base_r)
        # The child holds BOTH pipes open and does not exit.
        time.sleep(30.0)
        os._exit(0)
    os.close(err_w)
    os.close(base_w)
    real_kill = os.kill
    sent: list[tuple[int, int]] = []

    def a_kill_that_goes_nowhere(target: int, sig: int) -> None:
        sent.append((target, sig))

    budget = 0.3
    try:
        monkeypatch.setattr(os, "kill", a_kill_that_goes_nowhere)
        started = time.monotonic()
        outcome = workload.observe_probe(pid, err_r, base_r, workload.probe_deadline(budget))
        elapsed = time.monotonic() - started
    finally:
        monkeypatch.undo()
        with contextlib.suppress(OSError):
            real_kill(pid, signal.SIGKILL)
        with contextlib.suppress(OSError):
            os.waitpid(pid, 0)
        os.close(err_r)
        os.close(base_r)
    # The probe is over at the deadline, and not a second later.
    assert elapsed < budget + 0.5, elapsed
    assert sent, "the child of the probe was not killed"
    assert outcome.pipes_complete is False, outcome
    assert outcome.baseline_complete is False, outcome
    assert outcome.complete is False, outcome
    assert outcome.observed.did_not_exit is True, outcome


def test_a_child_that_did_not_end_at_the_deadline_is_not_a_measurement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A kill that was sent does not make a late end a measurement.

    The child was still there when the deadline passed, and the kill
    that was sent afterwards does not change that: the credentials
    of a process that was still there are not the credentials of the
    program that ran, and what happens after the deadline is not an
    answer of the kernel.  The observation says that the process did
    not exit, and the elevation says that nothing was measured.
    """

    pid = os.fork()
    if pid == 0:
        time.sleep(30.0)
        os._exit(0)
    real_kill = os.kill

    def a_kill_that_goes_nowhere(target: int, sig: int) -> None:
        return None

    try:
        monkeypatch.setattr(os, "kill", a_kill_that_goes_nowhere)
        started = time.monotonic()
        observed = workload.observe_child(pid, deadline=workload.probe_deadline(0.2))
        elapsed = time.monotonic() - started
    finally:
        monkeypatch.undo()
        with contextlib.suppress(OSError):
            real_kill(pid, signal.SIGKILL)
        with contextlib.suppress(OSError):
            os.waitpid(pid, 0)
    assert observed.killed_by_the_probe is True, observed
    assert observed.did_not_exit is True, observed
    assert elapsed < 0.7, elapsed
    answer = workload.elevation(workload.baseline_of_self(), observed)
    assert answer["measured"] is False, answer
    assert answer["elevated"] is False, answer
    assert answer["reason"] == "process-did-not-exit", answer


def test_an_exit_that_came_after_the_deadline_is_not_a_measurement(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The end of a child that died after the deadline says nothing.

    The child was still there when the deadline passed, and the exit
    that was found a moment later is written down for the record -
    but the observation is NOT a measurement, because the child did
    not exit before the deadline of the probe.
    """

    class _Exit:
        """The exit of a child that was killed, as the kernel says it."""

        si_status = -9
        si_code = 2

    pid = os.fork()
    if pid == 0:
        time.sleep(30.0)
        os._exit(0)
    seen: list[int] = []

    def an_exit_that_comes_late(target: int) -> object:
        seen.append(target)
        if len(seen) == 1:
            # The child is still there at the deadline.
            return None
        return _Exit()

    try:
        monkeypatch.setattr(workload, "_exit_of", an_exit_that_comes_late)
        observed = workload.observe_child(pid, deadline=workload.probe_deadline(0.2))
    finally:
        monkeypatch.undo()
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)
        with contextlib.suppress(OSError):
            os.waitpid(pid, 0)
    assert observed.killed_by_the_probe is True, observed
    assert observed.exit_status == -9, observed
    assert observed.did_not_exit is True, observed
    answer = workload.elevation(workload.baseline_of_self(), observed)
    assert answer["measured"] is False, answer
    assert answer["reason"] == "process-did-not-exit", answer


def test_a_child_that_a_probe_left_behind_is_the_duty_of_the_supervisor() -> None:
    """A child that the probe did not finish is the duty of the supervisor.

    The probe is bounded and the child is left, and the child is
    registered with the supervisor that owns it: the cleanup of the
    supervisor kills it and reaps it, and a probe that left a root
    process behind would leave it behind for ever.
    """

    supervisor = sup.Supervisor(host.WorkloadIdentity(uid=1000, gid=1000), "poc-supervisor.service")
    err_r, err_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(err_r)
        time.sleep(30.0)
        os._exit(0)
    os.close(err_w)
    try:
        outcome = workload.observe_probe(pid, err_r, None, workload.probe_deadline(0.2))
        assert outcome.complete is False, outcome
        # The child that the probe did not finish is registered, the
        # way the supervisor registers the children of its probes.
        supervisor.probe_children.append(pid)
        report = supervisor._stop_the_probe_children()
        assert report["left"] == 0, report
        assert report["proven"] is True, report
    finally:
        os.close(err_r)


def test_a_probe_of_a_fast_program_is_complete() -> None:
    """The ordinary case is measured, and it is measured whole.

    A program that runs and exits at once is the case the experiment
    measures every day: the pipes are at their end, the child exited,
    and the probe is complete.
    """

    answer = workload._exec_probe("/bin/true")
    assert answer["pipes_complete"] is True, answer
    assert answer["probe_complete"] is True, answer
    assert answer["did_not_exit"] is False, answer
    assert answer["measured"] is True, answer
    assert answer["elevated"] is False, answer


def test_a_probe_of_a_program_that_cannot_be_execed_says_the_errno() -> None:
    """A program that could not be execed is a refusal, and it says so.

    The errno of the exec that did not happen is in the record, and a
    refusal of the kernel is a MEASURED answer and not a broken
    probe.
    """

    answer = workload._exec_probe("/bin/this-program-is-not-there")
    assert answer["exec_failed"] is True, answer
    assert answer["exec_errno"] == errno.ENOENT, answer
    assert answer["exec_error"], answer
    assert answer["measured"] is False, answer


def _the_privilege_scenario(
    monkeypatch: pytest.MonkeyPatch,
    report: dict[str, object],
    host_view: dict[str, str] | None = None,
) -> dict[str, object]:
    """The privilege scenario, with everything around it faked.

    The scenario is what produces the verdict, and the test that
    reads the report is only a second pair of eyes: the scenario is
    exercised here with the report of the workload replaced, so that
    the verdict of the SCENARIO is the thing under test.
    """

    def fake_launch_and_stop(supervisor, argv, observe=None, after_stop=None):
        launch = sup.Launch(pid=os.getpid(), cgroup=Path("/"), identity={})
        observed = observe(launch) if observe is not None else {}
        return {"observed": observed, "state": "OK"}

    monkeypatch.setattr(scenarios, "scratch_for", lambda identity: Path("/tmp"))
    monkeypatch.setattr(scenarios, "_launch_and_stop", fake_launch_and_stop)
    monkeypatch.setattr(scenarios, "_wait_for", lambda path, timeout=0.0: None)
    monkeypatch.setattr(scenarios, "_read_report", lambda path: (report, []))
    monkeypatch.setattr(
        scenarios.sup, "setpriv_parity", lambda *args, **kwargs: {"available": False}
    )
    view = host_view or {
        "Uid": "1000 1000 1000 1000",
        "Gid": "1000 1000 1000 1000",
        "CapEff": "0000000000000000",
        "CapBnd": "0000000000000000",
        "NoNewPrivs": "1",
    }
    monkeypatch.setattr(scenarios.sup, "process_status", lambda pid: view)
    supervisor = sup.Supervisor(host.WorkloadIdentity(uid=1000, gid=1000), "poc-supervisor.service")
    # The controls look GOOD here, so that the only problem of the
    # scenario is the one under test: a scenario that fails for
    # another reason proves nothing about the setuid(0) verdict.
    monkeypatch.setattr(
        supervisor,
        "control_setuid_probe",
        lambda deadline=1.0: {"attempts": [{"elevated": True}], "any_elevation": True},
    )
    monkeypatch.setattr(
        supervisor,
        "control_capability_probe",
        lambda deadline=1.0: {"variants": [], "expect_elevation": False},
    )
    return scenarios.scenario_privilege(
        supervisor, host.WorkloadIdentity(uid=1000, gid=1000), "poc-supervisor.service"
    )


def _the_report_of_a_workload_that_was_refused() -> dict[str, object]:
    """The report of a workload that tried everything and got nothing."""

    return {
        "attempts": [{"path": "/usr/bin/su", "elevated": False, "measured": True}],
        "any_elevation": False,
        "any_unmeasured": False,
        "setuid_call": {
            "call": "setuid(0)",
            "succeeded": False,
            "errno": errno.EPERM,
            "error": "Operation not permitted",
            "permission": True,
        },
    }


def test_a_scenario_that_measured_a_refused_setuid_is_ok(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The ordinary case: the workload was refused, and the scenario says so."""

    record = _the_privilege_scenario(monkeypatch, _the_report_of_a_workload_that_was_refused())
    assert record["state"] == "OK", record


def test_a_scenario_that_measured_a_successful_setuid_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A setuid(0) that succeeded fails the scenario, and not the test alone.

    The test of the report checks the same thing, but the scenario is
    the thing that produces the verdict: a scenario that reported OK
    while the workload had got root back would be a scenario that
    measured nothing.
    """

    report = _the_report_of_a_workload_that_was_refused()
    report["setuid_call"] = {
        "call": "setuid(0)",
        "succeeded": True,
        "errno": 0,
        "error": "",
    }
    record = _the_privilege_scenario(monkeypatch, report)
    assert record["state"] == "FAILED", record
    problems = " ".join(str(problem) for problem in record["problems"])
    assert "setuid(0) unexpectedly succeeded" in problems, record


def test_a_scenario_that_measured_a_setuid_refused_with_another_errno_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A refusal that is not EPERM is a refusal that was not measured.

    The kernel refuses setuid(0) with EPERM, and a refusal with
    another errno is a different thing: the scenario has to say that
    it does not know what the kernel said.
    """

    report = _the_report_of_a_workload_that_was_refused()
    report["setuid_call"] = {
        "call": "setuid(0)",
        "succeeded": False,
        "errno": errno.EINVAL,
        "error": "Invalid argument",
    }
    record = _the_privilege_scenario(monkeypatch, report)
    assert record["state"] == "FAILED", record
    problems = " ".join(str(problem) for problem in record["problems"])
    assert "not refused with EPERM" in problems, record


def test_a_scenario_without_the_result_of_the_setuid_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A missing result is not a refusal that was measured."""

    report = _the_report_of_a_workload_that_was_refused()
    del report["setuid_call"]
    record = _the_privilege_scenario(monkeypatch, report)
    assert record["state"] == "FAILED", record
    problems = " ".join(str(problem) for problem in record["problems"])
    assert "the result of setuid(0) is missing" in problems, record


def test_a_scenario_whose_workload_changed_its_identity_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A workload that is not the identity it was given fails the scenario.

    The workload must still be the identity it was given at the end
    of the scenario: a workload that changed its own identity while
    it tried to get root back has changed the very thing the
    experiment measures.
    """

    record = _the_privilege_scenario(
        monkeypatch,
        _the_report_of_a_workload_that_was_refused(),
        {
            "Uid": "0 0 0 0",
            "Gid": "0 0 0 0",
            "CapEff": "0000000000000000",
            "CapBnd": "0000000000000000",
            "NoNewPrivs": "1",
        },
    )
    assert record["state"] == "FAILED", record
    problems = " ".join(str(problem) for problem in record["problems"])
    assert "not the uid it was given" in problems, record


def _the_state_of_the_unit(
    monkeypatch: pytest.MonkeyPatch, answer: str, code: int = 0
) -> dict[str, object]:
    """The state of the unit, as a manager that answers what it is told to."""

    def fake_run(argv: list[str], timeout: float = 60.0) -> tuple[int, str, str]:
        return code, answer, "" if code == 0 else "the manager could not be asked"

    monkeypatch.setattr(driver, "_run", fake_run)
    return driver.unit_active_state()


def test_a_unit_that_is_inactive_is_stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    """The state that says the unit is not running."""

    found = _the_state_of_the_unit(monkeypatch, "ActiveState=inactive\nSubState=dead\n")
    assert found["verdict"] == "stopped", found
    assert found["active_state"] == "inactive", found


def test_a_unit_that_failed_is_stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    """A unit that failed is not running."""

    found = _the_state_of_the_unit(monkeypatch, "ActiveState=failed\nSubState=failed\n")
    assert found["verdict"] == "stopped", found


def test_a_failed_unit_that_is_still_there_is_running(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed unit may still be there, and the substate says so."""

    for sub in ("running", "auto-restart"):
        found = _the_state_of_the_unit(monkeypatch, f"ActiveState=failed\nSubState={sub}\n")
        assert found["verdict"] == "running", found


def test_a_failed_unit_with_an_unknown_substate_is_not_a_stopped_unit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed unit with a substate nobody knows is an unknown.

    The old code read every substate that was not "running" and not
    "auto-restart" as a unit that is stopped.  An EMPTY substate, or
    one that this driver does not know, is not a proof of anything:
    an unknown state is never a unit that is stopped.
    """

    for answer in (
        "ActiveState=failed\nSubState=\n",
        "ActiveState=failed\nSubState=something-else\n",
    ):
        found = _the_state_of_the_unit(monkeypatch, answer)
        assert found["verdict"] == "unknown", found


def test_a_unit_that_is_active_is_running(monkeypatch: pytest.MonkeyPatch) -> None:
    """The states that say the unit is still there."""

    for state in ("active", "activating", "deactivating", "reloading"):
        found = _the_state_of_the_unit(monkeypatch, f"ActiveState={state}\nSubState=running\n")
        assert found["verdict"] == "running", found


def test_a_manager_that_could_not_be_asked_is_not_a_stopped_unit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An error of the manager is not a proof that the unit is stopped."""

    found = _the_state_of_the_unit(monkeypatch, "", 1)
    assert found["verdict"] == "unknown", found
    assert found["exit_code"] == 1, found
    assert found["stderr"], found


def test_a_manager_that_said_nothing_is_not_a_stopped_unit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An empty answer is not a proof that the unit is stopped."""

    found = _the_state_of_the_unit(monkeypatch, "")
    assert found["verdict"] == "unknown", found


def test_a_state_that_is_not_known_is_not_a_stopped_unit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A state the driver does not know is an unknown, and not a success."""

    found = _the_state_of_the_unit(monkeypatch, "ActiveState=something-else\n")
    assert found["verdict"] == "unknown", found


def _the_driver_with_a_manager_that_answers(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, answer: str, code: int = 0
) -> dict[str, object]:
    """The driver, with a systemctl that answers what it is told to."""

    def fake_run(argv: list[str], timeout: float = 60.0) -> tuple[int, str, str]:
        if "show" in argv and "ActiveState" in argv:
            return code, answer, "" if code == 0 else "the manager could not be asked"
        if "show" in argv:
            return 0, "ActiveState=inactive\n", ""
        return 0, "", ""

    monkeypatch.setattr(driver, "_run", fake_run)
    monkeypatch.setattr(driver, "RESULTS", tmp_path / "results.jsonl")
    monkeypatch.setattr(driver, "ENV_FILE", tmp_path / "poc-supervisor.env")
    monkeypatch.setattr(
        driver,
        "run_scenario",
        lambda scenario, uid, gid, fault="": {
            "scenario": scenario,
            "state": "OK",
            "facts": {},
            "absent": [],
            "broken": [],
            "problems": [],
        },
    )
    monkeypatch.setattr(driver, "crash_scenario", lambda uid, gid: {"state": "OK"})
    summary_path = tmp_path / "summary.json"
    driver.main(
        [
            "--uid",
            "1000",
            "--gid",
            "1000",
            "--summary",
            str(summary_path),
            "--skip-crash",
            "--skip-faults",
        ]
    )
    return json.loads(summary_path.read_text())


def test_a_shutdown_that_was_proven_is_ok(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """A unit that the manager says is inactive is a proven shutdown."""

    summary = _the_driver_with_a_manager_that_answers(
        monkeypatch, tmp_path, "ActiveState=inactive\nSubState=dead\n"
    )
    assert summary["unit_shutdown"]["proven"] is True, summary
    assert summary["states"]["shutdown"] == "OK", summary


def test_a_shutdown_that_was_not_proven_fails_the_experiment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A manager that could not be asked fails the shutdown.

    This is the case the old code read as a clean shutdown: the
    command failed, and the empty answer was read as a unit that was
    not running.  An unknown state is a failed shutdown.
    """

    summary = _the_driver_with_a_manager_that_answers(monkeypatch, tmp_path, "", 1)
    assert summary["unit_shutdown"]["proven"] is False, summary
    assert summary["states"]["shutdown"] == "FAILED", summary
    assert summary["unit_shutdown"]["verdict"] == "unknown", summary


def test_a_shutdown_of_a_failed_unit_with_an_unknown_substate_is_not_proven(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A failed unit whose substate is unknown did not shut down cleanly.

    The unit failed, and the substate that says whether something of
    it is still there was not understood.  The state of the unit is
    therefore unknown, and an unknown state is not a proven
    shutdown.
    """

    summary = _the_driver_with_a_manager_that_answers(
        monkeypatch, tmp_path, "ActiveState=failed\nSubState=\n"
    )
    assert summary["unit_shutdown"]["proven"] is False, summary
    assert summary["states"]["shutdown"] == "FAILED", summary
    assert summary["unit_shutdown"]["verdict"] == "unknown", summary


def test_the_read_of_a_pipe_that_cannot_be_read_is_not_a_reading() -> None:
    """A pipe that cannot be read is not a pipe that said nothing.

    The reading of the pipe failed, and the evidence of the probe is
    not complete: a probe whose evidence is not complete is not a
    measurement, and it says so instead of being read as a refusal.
    """

    err_r, err_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(err_r)
        os._exit(0)
    os.close(err_w)
    try:
        os.close(err_r)
        outcome = workload.observe_probe(pid, err_r, None, workload.probe_deadline(1.0))
    finally:
        with contextlib.suppress(OSError):
            os.waitpid(pid, 0)
    assert outcome.pipes_complete is False, outcome
    assert outcome.complete is False, outcome


def test_a_child_that_does_not_exit_is_not_a_measurement() -> None:
    """A child that did not exit says nothing about an exec.

    The observation of a child that is still there is not the
    credentials of a program that ran: the exec may have happened, or
    it may not, and a probe that cannot tell the two apart would read
    an unfinished probe as an answer of the kernel.  The observation
    says that the process did not exit, and the elevation says that
    nothing was measured.
    """

    pid = os.fork()
    if pid == 0:
        time.sleep(30.0)
        os._exit(0)
    try:
        observed = workload.observe_child(pid, deadline=workload.probe_deadline(0.2), kill=False)
        assert observed.did_not_exit is True, observed
        assert observed.exit_status is None, observed
        answer = workload.elevation(workload.baseline_of_self(), observed)
        assert answer["measured"] is False, answer
        assert answer["elevated"] is False, answer
        assert answer["reason"] == "process-did-not-exit", answer
        assert answer["refused"] is False, answer
    finally:
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)
        with contextlib.suppress(OSError):
            os.waitpid(pid, 0)


def test_the_observation_of_a_child_never_waits_for_ever() -> None:
    """Every path of the observation is bounded by a deadline.

    A child in a state of the kernel that SIGKILL does not end would
    hang a measurement that waits for it, and a measurement that hangs
    proves nothing at all.  The observation gives up, says that the
    child did not exit, and leaves the child to the supervisor and to
    the cgroup.
    """

    pid = os.fork()
    if pid == 0:
        time.sleep(30.0)
        os._exit(0)
    try:
        started = time.monotonic()
        observed = workload.observe_child(pid, deadline=workload.probe_deadline(0.2), kill=False)
        elapsed = time.monotonic() - started
        assert observed.did_not_exit is True, observed
        assert elapsed < 10.0, elapsed
    finally:
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)
        with contextlib.suppress(OSError):
            os.waitpid(pid, 0)


def test_a_child_of_a_probe_is_owned_by_the_supervisor() -> None:
    """A probe that leaves a child behind leaves a duty behind too.

    A child of a probe is a child of the SUPERVISOR, and a root
    process that nobody owns is a process that stays behind.  The
    supervisor registers the child of every probe, and the cleanup
    kills and reaps it, and a child that could not be stopped is
    said.
    """

    supervisor = sup.Supervisor(host.WorkloadIdentity(uid=1000, gid=1000), "poc-supervisor.service")
    pid = os.fork()
    if pid == 0:
        time.sleep(30.0)
        os._exit(0)
    supervisor.probe_children.append(pid)
    report = supervisor._stop_the_probe_children()
    assert report["left"] == 0, report
    assert report["proven"] is True, report
    assert supervisor.probe_children == [], supervisor.probe_children


def test_a_cleanup_that_left_a_child_of_a_probe_is_not_proven(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A leftover child of a probe is a cleanup that was not proven.

    The cleanup is proven when EVERY part of it is proven, and a child
    of a probe that is still there is a part that is not.
    """

    directory = tmp_path / "empty"
    directory.mkdir(parents=True, exist_ok=True)
    supervisor = sup.Supervisor(host.WorkloadIdentity(uid=1000, gid=1000), "poc-supervisor.service")
    supervisor.workload_cgroup = directory
    monkeypatch.setattr(sup.os, "rmdir", lambda path: None)
    monkeypatch.setattr(sup, "cgroup_events", lambda directory: {"populated": "0"})
    monkeypatch.setattr(sup, "cgroup_procs", lambda directory: [])
    monkeypatch.setattr(
        sup.Supervisor,
        "_stop_the_child",
        lambda self: {"alive": False, "state": "gone", "reaped": {"reaped": True}},
    )
    monkeypatch.setattr(
        sup.Supervisor,
        "_stop_the_probe_children",
        lambda self: {"children": [], "left": 1, "proven": False},
    )
    report = supervisor.cleanup()
    assert report["proven"] is False, report
    assert report["facts"]["probe_children_gone"] is False, report
    assert "children of the probes" in report["reason"], report


def test_the_cleanup_survives_a_failure_of_every_reading(tmp_path: Path) -> None:
    """A reading that failed is an error and not an empty cgroup.

    The cleanup reads the events and the members of the cgroup, and
    both of them may fail.  A failure of one of them must not throw
    the failure of the other away, and a cgroup whose emptiness was
    not proven must NOT be removed on evidence that is not complete.
    """

    def broken(directory: Path) -> None:
        raise OSError(f"the reading of {directory} failed")

    for events_broken, procs_broken, name in (
        (True, False, "events"),
        (False, True, "members"),
        (True, True, "both"),
    ):
        directory = tmp_path / name
        directory.mkdir(parents=True, exist_ok=True)
        supervisor = sup.Supervisor(
            host.WorkloadIdentity(uid=1000, gid=1000), "poc-supervisor.service"
        )
        supervisor.workload_cgroup = directory
        original_events = sup.cgroup_events
        original_procs = sup.cgroup_procs
        try:
            if events_broken:
                sup.cgroup_events = broken  # type: ignore[assignment]
            if procs_broken:
                sup.cgroup_procs = broken  # type: ignore[assignment]
            report = supervisor.cleanup()
        finally:
            sup.cgroup_events = original_events
            sup.cgroup_procs = original_procs
        assert report["proven"] is False, report
        assert report["errors"], report
        assert report["facts"]["evidence_complete"] is False, report
        # The cgroup is NOT removed on evidence that is not complete:
        # a removal on a guess is a removal of a cgroup that may
        # still hold a workload.
        assert directory.is_dir(), report
        assert "not proven" in report["reason"], report


def test_the_cleanup_says_which_part_of_it_was_not_proven(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The reason of a cleanup names the part that was not proven.

    "The cleanup failed" is not a diagnosis.  A cgroup that was empty
    and removed, with a child whose reap was not confirmed, has ONE
    part that is not proven, and the reason names it.
    """

    directory = tmp_path / "empty"
    directory.mkdir(parents=True, exist_ok=True)
    supervisor = sup.Supervisor(host.WorkloadIdentity(uid=1000, gid=1000), "poc-supervisor.service")
    supervisor.workload_cgroup = directory
    original_events = sup.cgroup_events
    original_procs = sup.cgroup_procs
    original_stop = sup.Supervisor._stop_the_child
    removed: list[str] = []
    try:
        # The removal of the cgroup is recorded and not performed: the
        # question of this test is the REASON of the cleanup and not
        # what the kernel does with a directory.
        monkeypatch.setattr(sup.os, "rmdir", lambda path: removed.append(str(path)))
        sup.cgroup_events = lambda directory: {"populated": "0"}  # type: ignore[assignment]
        sup.cgroup_procs = lambda directory: []  # type: ignore[assignment]
        sup.Supervisor._stop_the_child = lambda self: {  # type: ignore[assignment]
            "alive": True,
            "state": "alive",
            "reaped": {"reaped": False, "reason": "the child did not become a corpse"},
            "reason": "the child was not reaped",
        }
        report = supervisor.cleanup()
    finally:
        sup.cgroup_events = original_events
        sup.cgroup_procs = original_procs
        sup.Supervisor._stop_the_child = original_stop  # type: ignore[assignment]
    assert report["proven"] is False, report
    assert report["facts"]["workload_empty"] is True, report
    assert report["facts"]["cgroup_removed"] is True, report
    assert report["facts"]["bootstrap_child_reaped"] is False, report
    assert "child" in report["reason"], report
    assert removed == [str(directory)], report


def test_a_descriptor_that_could_not_be_read_is_not_a_descriptor_that_is_not_there(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The identification of the pipes of the protocol fails closed.

    An empty target is a claim about a descriptor, and a claim that
    could not be made is not a claim.  A pipe of the protocol whose
    inode could not be read is a pipe that cannot be recognized in the
    descriptor list of the program later on, and a leak that cannot
    be recognized is a leak that is not detected.
    """

    def broken(path: str) -> str:
        raise OSError(f"the reading of {path} failed")

    monkeypatch.setattr(sup.os, "readlink", broken)
    with pytest.raises(OSError):
        sup._fd_target(3)
    with pytest.raises(OSError):
        sup.protocol_inodes((3, 4))


def test_the_pipes_of_the_protocol_are_two_pipes_or_a_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Both pipes of the protocol are identified, or the launch is refused.

    A descriptor that does not name a pipe is a descriptor the
    supervisor did not expect, and two ends of the SAME pipe are not
    two pipes: the launch is refused rather than measured in halves.
    """

    monkeypatch.setattr(sup, "_fd_target", lambda fd: "pipe:[7]")
    assert sup.protocol_inodes((3, 4)) == {"7"}
    monkeypatch.setattr(sup, "_fd_target", lambda fd: "")
    with pytest.raises(OSError):
        sup.protocol_inodes((3, 4))


def test_a_pipe_of_the_protocol_that_is_not_there_is_not_a_pipe() -> None:
    """A descriptor that is closed is a refusal and not an empty pipe.

    The descriptor of a closed pipe names nothing, and a pipe whose
    inode is unknown is a pipe that cannot be recognized in the
    descriptor list of the program later on.
    """

    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    os.close(write_fd)
    with pytest.raises(OSError):
        sup.protocol_inodes((write_fd,))


def test_a_leak_of_one_of_the_pipes_of_the_protocol_is_a_refusal() -> None:
    """A pipe of the protocol in the program is a refusal.

    The check is by INODE: the supervisor knows the inode of its own
    end of the pipe, and the child's end of the same pipe carries
    that inode.  A program that holds it can talk to the supervisor,
    and that is a door out of the boundary.
    """

    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(write_fd)
        time.sleep(30.0)
        os._exit(0)
    os.close(read_fd)
    try:
        inode = sup.pipe_inode(os.readlink(f"/proc/self/fd/{write_fd}"))
        assert inode, "the pipe of the test has no inode"
        supervisor = sup.Supervisor(
            host.WorkloadIdentity(uid=1000, gid=1000), "poc-supervisor.service"
        )
        # BOTH pipes of the protocol are known here, so that the check
        # is not refused for a reason of its own: the refusal this
        # test wants is the refusal of the LEAK.
        supervisor._protocol_inodes = {inode, "999999999"}
        with pytest.raises(sup.Refused):
            supervisor.verify_descriptors(pid)
    finally:
        with contextlib.suppress(OSError):
            os.kill(pid, signal.SIGKILL)
        with contextlib.suppress(OSError):
            os.waitpid(pid, 0)
        with contextlib.suppress(OSError):
            os.close(write_fd)


def test_the_bootstrap_refuses_to_run_the_program_with_an_open_door() -> None:
    """The descriptors of the protocol are closed to the program, or the
    program does not run.

    A flag that could not be set is a descriptor the program may
    inherit, and a program that inherits the pipe of the protocol can
    talk to the supervisor.  The bootstrap does not run the program
    in that case, and it says so to the parent.
    """

    ctrl_r, ctrl_w = os.pipe()
    report_r, report_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(ctrl_w)
        os.close(report_r)
        os.environ[bootstrap.CTRL_FD_ENV] = str(ctrl_r)
        os.environ[bootstrap.REPORT_FD_ENV] = str(report_w)
        os.environ[bootstrap.UID_ENV] = "1000"
        os.environ[bootstrap.GID_ENV] = "1000"

        def broken(fd: int, inheritable: bool) -> None:
            raise OSError("the flag could not be set")

        os.set_inheritable = broken  # type: ignore[assignment]
        os._exit(bootstrap.main([]))
    os.close(ctrl_r)
    os.close(report_w)
    _, status = os.waitpid(pid, 0)
    answer = os.read(report_r, 4096)
    os.close(report_r)
    os.close(ctrl_w)
    assert os.WIFEXITED(status), status
    assert os.WEXITSTATUS(status) == bootstrap.CHILD_FAILED_EXIT, status
    assert b"exec-failed" in answer, answer


def test_the_scan_says_which_directories_it_walked() -> None:
    """The coverage of the scan of the privileged programs is named.

    The scan is NOT a scan of the whole host: it walks the listed
    directories and it does not walk into the subdirectories of them.
    A program of the host that lives somewhere else is not measured,
    and the record says what was measured instead of leaving the
    reader to guess.
    """

    scan = workload.scan_privileged_programs()
    assert scan["directories"] == list(workload.BINARY_DIRECTORIES), scan
    assert scan["recursive"] is False, scan
    assert scan["directories_scanned"], scan
    for directory in scan["directories_scanned"]:
        assert directory.startswith("/"), directory


def test_the_readme_does_not_claim_a_scan_of_the_whole_host() -> None:
    """The README says what the scan covered.

    A claim that is wider than the measurement is a claim nobody may
    rely on: the scan walks six directories and it does not walk into
    the subdirectories of them, and the README says so.
    """

    text = (HERE / "README.md").read_text()
    assert "all the privileged programs of the host" not in text
    for directory in workload.BINARY_DIRECTORIES:
        assert directory in text, directory


def _the_driver_without_systemd(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    start_code: int,
    active_state: str,
) -> list[list[str]]:
    """A driver whose systemctl is a fake, and the calls it made."""

    calls: list[list[str]] = []
    invocations = {"count": 0}

    def fake_run(argv: list[str], timeout: float = 60.0) -> tuple[int, str, str]:
        calls.append(list(argv))
        if "start" in argv:
            return start_code, "", "the unit did not start"
        if "stop" in argv:
            return 0, "", ""
        if "show" in argv and "InvocationID" in argv:
            invocations["count"] += 1
            return 0, f"InvocationID={invocations['count']}\n", ""
        if "show" in argv:
            return 0, f"ActiveState={active_state}\n", ""
        return 0, "", ""

    monkeypatch.setattr(driver, "_run", fake_run)
    monkeypatch.setattr(driver, "RESULTS", tmp_path / "results.jsonl")
    monkeypatch.setattr(driver, "ENV_FILE", tmp_path / "poc-supervisor.env")
    monkeypatch.setattr(driver, "STOP_TIMEOUT", 0.2)
    # The wait of the unit is a wait of the real manager, and the
    # manager of this test is a fake: the wait is answered at once.
    monkeypatch.setattr(
        driver, "wait_for_the_unit", lambda timeout=120.0: {"ActiveState": active_state}
    )
    return calls


def test_a_unit_that_did_not_start_is_stopped_before_the_next_scenario(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A start that failed leaves a unit that may still be running.

    The state of the unit is asked and the unit is stopped and
    verified, and only then does the driver go on.  A unit that is
    still running when the next scenario begins is a scenario that
    runs on top of a unit nobody measured.
    """

    calls = _the_driver_without_systemd(monkeypatch, tmp_path, 1, "inactive")
    record = driver.run_scenario("credentials", 1000, 1000)
    assert record["state"] == "FAILED", record
    assert record["unit_recovery"]["stopped"] is True, record
    assert "abort" not in record, record
    assert any("stop" in call for call in calls), calls


def test_a_unit_that_could_not_be_stopped_ends_the_experiment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A unit that is still running stops the experiment there.

    The next scenario would run on top of a unit that is still there,
    and the summary of an experiment that went on would be a summary
    of a host that nobody described.  The record says so, and the
    experiment stops.
    """

    _the_driver_without_systemd(monkeypatch, tmp_path, 0, "active")
    record = driver.run_scenario("credentials", 1000, 1000)
    assert record["state"] == "FAILED", record
    assert record.get("abort") is True, record
    assert record["unit_recovery"]["stopped"] is False, record


def test_the_experiment_does_not_go_on_after_an_aborted_scenario(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The scenarios after an aborted one do not run at all.

    The summary of the experiment says where it stopped, and the
    scenarios that did not run are not in it: a summary that looked
    complete would be a claim about measurements that were not taken.
    """

    called: list[str] = []

    def fake_run_scenario(scenario: str, uid: int, gid: int, fault: str = "") -> dict:
        called.append(scenario)
        if scenario == "host":
            return {
                "scenario": "host",
                "state": "OK",
                "facts": {},
                "absent": [],
                "broken": [],
                "problems": [],
            }
        return {"scenario": scenario, "state": "FAILED", "abort": True}

    monkeypatch.setattr(driver, "run_scenario", fake_run_scenario)
    monkeypatch.setattr(
        driver,
        "crash_scenario",
        lambda uid, gid: pytest.fail("the crash scenario ran after an aborted scenario"),
    )
    monkeypatch.setattr(driver, "_run", lambda argv, timeout=60.0: (0, "", ""))
    monkeypatch.setattr(driver, "RESULTS", tmp_path / "results.jsonl")
    monkeypatch.setattr(driver, "ENV_FILE", tmp_path / "poc-supervisor.env")
    summary_path = tmp_path / "summary.json"
    code = driver.main(["--uid", "1000", "--gid", "1000", "--summary", str(summary_path)])
    assert code == 1, code
    summary = json.loads(summary_path.read_text())
    assert summary["aborted"], summary
    assert called == ["host", "credentials"], called


def test_an_elevation_is_read_out_of_the_numbers_and_not_out_of_a_name() -> None:
    """The elevation is a DIFFERENCE between two states.

    The state before the exec and the state after it are both read out
    of the kernel, and the elevation is what the second has and the
    first did not: the effective uid of root, or a capability that was
    not in the effective set before the exec.
    """

    def observation(uid: int, caps: int, permitted: int = 0) -> workload.ChildObservation:
        return workload.ChildObservation(
            uid_columns_seen=[["999", str(uid), str(uid), str(uid)]],
            final_uid_columns=["999", str(uid), str(uid), str(uid)],
            final_cap_effective=caps,
            final_cap_permitted=permitted,
            final_state="Z (zombie)",
            killed_by_the_probe=False,
            exit_status=0,
            exit_code=workload.CLD_EXITED,
            exec_failed=False,
            status_read=True,
        )

    baseline = {"effective_uid": 999, "cap_effective": 0, "cap_permitted": 0}
    refused = workload.elevation(baseline, observation(999, 0))
    assert refused["elevated"] is False, refused
    assert refused["capabilities_gained"] == [], refused
    root = workload.elevation(baseline, observation(0, 0))
    assert root["elevated"] is True, root
    assert root["final_effective_uid"] == 0, root
    capable = workload.elevation(baseline, observation(999, 0x2000))
    assert capable["elevated"] is True, capable
    assert capable["capabilities_gained"] == ["CAP_NET_RAW"], capable
    # And a capability the parent already had is not an elevation.
    same = workload.elevation(
        {"effective_uid": 999, "cap_effective": 0x2000, "cap_permitted": 0},
        observation(999, 0x2000),
    )
    assert same["elevated"] is False, same
    # A capability in the PERMITTED set is an elevation as well: the
    # program may raise it into the effective set itself, and the
    # iputils ping does exactly that - it keeps CAP_NET_RAW in the
    # permitted set and drops it from the effective one before it
    # dies.  A measurement that looked at the effective set alone
    # would call that program a program that was refused.
    permitted_only = workload.elevation(baseline, observation(999, 0, 0x2000))
    assert permitted_only["elevated"] is True, permitted_only
    assert permitted_only["capabilities_gained"] == ["CAP_NET_RAW"], permitted_only
    assert permitted_only["effective_capabilities_gained"] == [], permitted_only
    assert permitted_only["permitted_capabilities_gained"] == ["CAP_NET_RAW"], permitted_only
    # And a capability the parent had in its permitted set is not an
    # elevation either.
    already = workload.elevation(
        {"effective_uid": 999, "cap_effective": 0, "cap_permitted": 0x2000},
        observation(999, 0, 0x2000),
    )
    assert already["elevated"] is False, already

    # A probe that did not MEASURE anything is not an elevation: a
    # child that could not exec kept the credentials of its parent,
    # and a child of the supervisor that died before its exec was
    # still root.  Counting that euid of root as a privilege that was
    # GAINED would call a broken probe a control that elevated.
    def broken(exec_failed: bool, status_read: bool) -> workload.ChildObservation:
        return workload.ChildObservation(
            uid_columns_seen=[["0", "0", "0", "0"]],
            final_uid_columns=["0", "0", "0", "0"],
            final_cap_effective=0,
            final_cap_permitted=0,
            final_state="Z (zombie)",
            killed_by_the_probe=False,
            exit_status=workload.EXEC_FAILED if exec_failed else 0,
            exit_code=workload.CLD_EXITED,
            exec_failed=exec_failed,
            status_read=status_read,
        )

    did_not_exec = workload.elevation(baseline, broken(True, True))
    assert did_not_exec["elevated"] is False, did_not_exec
    assert did_not_exec["measured"] is False, did_not_exec
    assert did_not_exec["reason"], did_not_exec
    unread = workload.elevation(baseline, broken(False, False))
    assert unread["elevated"] is False, unread
    assert unread["measured"] is False, unread
    # And a state before the exec that could not be read is not a
    # state: a difference cannot be computed out of one of its two
    # halves.
    no_baseline = workload.elevation(
        {"effective_uid": -1, "cap_effective": 0, "cap_permitted": 0},
        observation(999, 0x2000),
    )
    assert no_baseline["elevated"] is False, no_baseline
    assert no_baseline["measured"] is False, no_baseline


def test_a_refusal_of_the_kernel_is_an_answer_and_not_a_broken_probe() -> None:
    """EPERM on the exec is a MEASURED refusal, and the errno says which.

    The kernel refuses to execute a program whose file capabilities
    the bounding set does not hold, and that refusal is the answer to
    the question the probe asked: the program did not run, and nothing
    was gained.  A probe that BROKE is a different thing, and the
    record says which of the two it is.

    The errno has to be READ, and read out of the text a child wrote.
    A parser that did not know the shape of that text turned the
    refusal of the kernel into a refusal of nothing, and a record of a
    refusal that was never read is a record of a broken probe.
    """

    assert workload.errno_of("errno=1 PermissionError(1, 'Operation not permitted')") == 1
    assert workload.errno_of("PermissionError(1, 'Operation not permitted')") == 1
    assert workload.errno_of("[Errno 13] Permission denied") == 13
    assert workload.errno_of("something that says nothing at all") == 0

    def probe(exec_errno: int) -> workload.ChildObservation:
        return workload.ChildObservation(
            uid_columns_seen=[["999", "999", "999", "999"]],
            final_uid_columns=["999", "999", "999", "999"],
            final_cap_effective=0,
            final_cap_permitted=0,
            final_state="Z (zombie)",
            killed_by_the_probe=False,
            exit_status=workload.EXEC_FAILED,
            exit_code=workload.CLD_EXITED,
            exec_failed=True,
            status_read=True,
            exec_errno=exec_errno,
        )

    baseline = {"effective_uid": 999, "cap_effective": 0, "cap_permitted": 0}
    refused = workload.elevation(baseline, probe(errno.EPERM))
    assert refused["refused"] is True, refused
    assert refused["measured"] is True, refused
    assert refused["elevated"] is False, refused
    assert "kernel" in refused["reason"], refused
    # And a probe that broke for a reason of its own is still a probe
    # that measured nothing: the same child, without the errno of the
    # kernel, tells nothing about what an exec gives.
    broken = workload.elevation(baseline, probe(0))
    assert broken["refused"] is False, broken
    assert broken["measured"] is False, broken
    assert broken["elevated"] is False, broken
    assert broken["reason"], broken


def test_the_kernel_path_of_a_cgroup_is_the_path_the_kernel_names() -> None:
    """The path of a cgroup is not guessed: it is read out of the mount."""

    mount = host.mount_point()
    relative = host.self_cgroup()
    directory = mount / relative.lstrip("/")
    assert sup.kernel_path(directory) == "/" + relative.lstrip("/")


def test_the_readme_counts_the_tests_of_the_suite() -> None:
    """A number in a prose is a number that nobody checks.

    The README of the experiment tells how many of the tests need a
    root host and how many do not.  Those two numbers are counted OUT
    of this very module: a test that needs the root host is a test
    that asks for the `measured` fixture, and the fixture is what
    skips on a host that cannot do the experiment.  When the suite
    grows and the README is not corrected, this test fails and says
    what the suite is and what the README says.
    """

    import inspect

    module = sys.modules[__name__]
    tests = {
        name: function
        for name, function in vars(module).items()
        if name.startswith("test_") and callable(function)
    }
    needs_root = [
        name
        for name, function in tests.items()
        if "measured" in inspect.signature(function).parameters
    ]
    without_root = [name for name in tests if name not in needs_root]

    text = (HERE / "README.md").read_text()
    found = re.findall(r"(\d+) tests that need no root, (\d+) that need a root host", text)
    assert found, "the README does not name the count of the tests of the suite"
    assert found == [(str(len(without_root)), str(len(needs_root)))], (
        f"the suite has {len(without_root)} tests that need no root and "
        f"{len(needs_root)} that need a root host; the README says {found}"
    )
    # And the PROSE of the README names the same two numbers: a number
    # in a sentence drifts just as easily as a number in a table.
    prose = re.search(
        r"SKIPS the (\d+)\s+acceptance tests.*?the (\d+) tests that need no root",
        text,
        re.S,
    )
    assert prose, "the README does not name the counts of the tests in its prose"
    assert prose.group(1) == str(len(needs_root)), prose.group(0)
    assert prose.group(2) == str(len(without_root)), prose.group(0)


# -- the parts that need a real host ------------------------------------


def _the_workload_identity() -> tuple[int, int] | None:
    """The uid and gid of the workload identity, or None when there is none."""

    text = os.environ.get("POC_WORKLOAD_UID")
    if text:
        # An identity that was asked for EXPLICITLY and is broken is a
        # broken configuration of the experiment, not a host that
        # cannot do it: it fails, it does not skip.
        try:
            uid = int(text)
        except ValueError as exc:
            raise ValueError(f"POC_WORKLOAD_UID is {text!r} and not a number") from exc
        gid_text = os.environ.get("POC_WORKLOAD_GID")
        if gid_text:
            try:
                gid = int(gid_text)
            except ValueError as exc:
                raise ValueError(f"POC_WORKLOAD_GID is {gid_text!r} and not a number") from exc
        else:
            gid = uid
        return uid, gid
    import pwd

    try:
        entry = pwd.getpwnam("poc-workload")
    except KeyError:
        return None
    return entry.pw_uid, entry.pw_gid


@pytest.fixture(scope="session")
def measured() -> dict:
    """The measurement of the real host, run once.

    The driver is the thing that talks to systemd, and it is run as
    root: the experiment is a proof about a root supervisor, and a proof
    that needs a different privilege than the one it measures is a
    proof of nothing.
    """

    if os.geteuid() != 0:
        pytest.skip(
            "the host-root experiment needs root: this session is uid "
            f"{os.geteuid()}.  Run it as root on a host with systemd and cgroup v2."
        )
    try:
        identity = _the_workload_identity()
    except ValueError as exc:
        pytest.fail(f"the workload identity is broken: {exc}")
    if identity is None:
        pytest.skip(
            "there is no workload identity: run experiments/host_root/install.sh, or set "
            "POC_WORKLOAD_UID and POC_WORKLOAD_GID."
        )
    if host.systemd_version() is None:
        pytest.skip("there is no systemd on this host: there is no unit to delegate a subtree.")

    driver.install_unit(sys.executable, ROOT)
    summary_path = Path("/run/poc-host-root/summary.json")
    # The summary of an EARLIER run must not be read as the summary of
    # THIS run: it is removed before the driver starts, so a driver
    # that dies before writing a new one leaves NO summary, and the
    # suite fails instead of believing the measurements of the last
    # run.
    if summary_path.exists():
        summary_path.unlink()
    done = subprocess.run(
        [
            sys.executable,
            "-I",
            str(DRIVER),
            "--uid",
            str(identity[0]),
            "--gid",
            str(identity[1]),
        ],
        capture_output=True,
        text=True,
        timeout=900,
        check=False,
    )
    if done.returncode != 0:
        pytest.fail(
            f"the driver exited with the code {done.returncode}:\n{done.stdout}\n{done.stderr}"
        )
    if not summary_path.exists():
        pytest.fail(f"the driver wrote no summary: {done.stdout}\n{done.stderr}")
    summary = json.loads(summary_path.read_text())
    # A host that CANNOT do the experiment is a reason to skip, and
    # the reason says which prerequisite was missing.  A configuration
    # of the EXPERIMENT that is broken is a reason to fail: a test
    # that skips when the thing it measures is broken measures
    # nothing and hides the breakage.
    broken = [str(problem) for problem in (summary.get("broken") or [])]
    absent = [str(problem) for problem in (summary.get("absent") or [])]
    if broken:
        pytest.fail("the experiment itself is not configured on this host: " + "; ".join(broken))
    if absent:
        pytest.skip("this host cannot run the experiment: " + "; ".join(absent))
    if summary.get("problems"):
        pytest.fail("the host cannot run the experiment: " + "; ".join(summary["problems"]))
    return summary


def test_the_host_refused_nothing(measured: dict) -> None:
    """The host matrix is a set of facts, and no refusal was needed."""

    assert measured["problems"] == []
    facts = measured["host"]
    assert facts["uid"] == 0
    assert facts["kill_supported"] is True
    assert facts["delegated"] is True
    assert facts["unit_properties"]["Delegate"] == "yes"
    assert facts["kill_mode"] == "control-group"
    # The issue asks for cgroup.subtree_control to stay EMPTY: the
    # resource controllers are not part of this proof, and a controller
    # that is on would put a policy into the measurement that the
    # measurement does not describe.  The file is read, not assumed.
    assert facts["subtree_control"] == "", facts


def test_the_workload_ran_as_the_unprivileged_identity(measured: dict) -> None:
    """The workload ran as the identity, and it had nothing left of root."""

    record = measured["scenarios"]["credentials"]
    assert record["state"] == "OK", record
    identity = record["identity"]
    child = record["launch"]["identity"]
    host_view = record["launch"]["host_evidence"]

    assert child["uid"].split() == [str(identity["uid"])] * 4
    assert child["gid"].split() == [str(identity["gid"])] * 4
    assert child["groups"] == ""
    assert child["cap_effective"] == "0000000000000000"
    assert child["cap_permitted"] == "0000000000000000"
    assert child["cap_ambient"] == "0000000000000000"
    assert child["cap_bounding"] == "0000000000000000"
    # The inheritable set too: it is the set an exec may hand to a
    # program that asks for it, so a workload that kept one in it
    # would keep a door open.
    assert child["cap_inheritable"] == "0000000000000000"
    assert child["no_new_privs"] == "1"

    # The host says the same thing, out of /proc, about the same pid.
    assert host_view["uid"].split() == [str(identity["uid"])] * 4
    assert host_view["no_new_privs"] == "1"
    assert host_view["cap_effective"] == "0000000000000000"
    assert host_view["cap_bounding"] == "0000000000000000"
    assert host_view["cap_inheritable"] == "0000000000000000"
    assert host_view["groups"] == ""

    # And the workload itself says the same: three sources, one truth.
    own = record["observed"]["workload_report"]
    assert own["uid"].split() == [str(identity["uid"])] * 4
    assert own["no_new_privs"] == "1"
    assert own["cgroup"] == child["cgroup"]


def test_the_workload_inherited_no_privileged_descriptor(measured: dict) -> None:
    """The workload holds no descriptor that is a door.

    The COUNT of the descriptors is not the claim, and it is not
    stable: the interpreter opens files of its own while it starts,
    and a snapshot taken in the middle of that startup says something
    different every time.  The claim is about the KIND of the
    descriptors, and it is made from two sides: the host reads
    /proc/<pid>/fd, and the workload reads its own.

    A descriptor of a cgroup would be a door out of the boundary: it
    would let the program move itself into another cgroup.  A pipe of
    the protocol would be a way to talk to the supervisor.  Neither of
    them may be there.
    """

    record = measured["scenarios"]["credentials"]
    step = next(s for s in record["steps"] if s.get("step") == "descriptors-verified")
    assert step["cgroup_descriptors"] == [], step
    assert step["protocol_descriptors"] == [], step

    # The host's own reading of the same process says the same thing.
    # The mount of the hierarchy is READ OUT of the host and not
    # assumed: a host that mounts the hierarchy somewhere else has to
    # be asked, not told.
    mount = str(host.mount_point())
    targets = record["launch"]["host_evidence"]["open_fd_targets"]
    assert not [t for t in targets.values() if t == mount or t.startswith(f"{mount}/")], targets

    # And the program says it about itself: no cgroup, and no pipe of
    # the protocol.  The supervisor holds two pipes of its own, and
    # their inodes are known to the host; the program may hold neither.
    own = record["observed"]["workload_report"]["open_fd_targets"]
    assert not [t for t in own.values() if t == mount or t.startswith(f"{mount}/")], own
    protocol_inodes = set(step["protocol_inodes"])
    for target in own.values():
        if target.startswith("pipe:[") and target.endswith("]"):
            assert target[len("pipe:[") : -1] not in protocol_inodes, (target, own)


def test_the_workload_got_the_environment_it_was_promised(measured: dict) -> None:
    """The environment of the workload is the one of the supervisor's table.

    Two sources: the workload says what it sees in its own process, and
    the host says what the kernel wrote into /proc/<pid>/environ.  They
    have to agree, and neither of them may hold a variable that names
    a path to write to.
    """

    record = measured["scenarios"]["credentials"]
    expected = sup.Supervisor(
        host.WorkloadIdentity(uid=1000, gid=1000), "poc-supervisor.service"
    ).workload_environment()
    own = record["observed"]["workload_report"]["environment"]
    host_view = record["launch"]["host_evidence"]["environment"]
    assert own == expected, (own, expected)
    assert host_view == expected, (host_view, expected)
    for forbidden in ("LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONPATH", "PYTHONSTARTUP"):
        assert forbidden not in own, own
    # No variable of the protocol may reach the workload: the pipe of
    # the supervisor is not the workload's business.
    assert not any(name.startswith("POC_") for name in own), own


def test_the_workload_may_not_get_root_back(measured: dict) -> None:
    """Neither the exec of a setuid program nor setuid(2) gives root."""

    record = measured["scenarios"]["privilege"]
    assert record["state"] == "OK", record
    report = record["observed"]["workload_report"]
    assert report["setuid_root_binaries"], report
    for attempt in report["attempts"]:
        assert attempt["elevated"] is False, attempt
        assert 0 not in attempt["effective_uids_seen"], attempt
    assert report["any_elevation"] is False, report
    assert report["setuid_call"]["succeeded"] is False, report
    assert report["setuid_call"]["permission"] is True, report
    # The CONTROL is the reason: the very same setuid program, the
    # very same identity, and NO no_new_privs - and THAT one does get
    # root.  Without the control the refusal of the workload would be
    # a fact without a cause.
    control = record["observed"]["control"]
    assert control["no_new_privs"] is False, control
    assert control["binaries"], control
    assert control["any_elevation"] is True, control
    # The control must be the SAME programs: a control that elevated
    # with a different binary would prove nothing about the binaries
    # the workload was refused.
    assert set(control["binaries"]) == set(report["setuid_root_binaries"]), control
    # And the workload itself is still the identity it was given.
    host_view = record["observed"]["host_view"]
    assert host_view["no_new_privs"] == "1", host_view
    assert host_view["cap_effective"] == "0000000000000000", host_view


def test_the_workload_may_not_get_privilege_through_file_capabilities(measured: dict) -> None:
    """The file capabilities of the host are refused too.

    The issue names the set-user-ID bit AND file capabilities, and a
    measurement that looked at only the first of them would leave the
    second one unmeasured.  The control is measured as well: the very
    same programs, executed from the very same identity and WITHOUT
    no_new_privs, DO get their capabilities.
    """

    record = measured["scenarios"]["privilege"]
    report = record["observed"]["workload_report"]
    binaries = report["file_capability_binaries"]
    assert binaries, report
    # A scan that could not look at every file is not a scan that says
    # the host has nothing.
    assert report["scan_problems"] == [], report
    for attempt in report["capability_attempts"]:
        assert attempt["elevated"] is False, attempt
        assert attempt["capabilities_gained"] == [], attempt
        assert attempt["final_cap_effective"] == "0000000000000000", attempt
        assert attempt["final_cap_permitted"] == "0000000000000000", attempt
        # Every probe of the workload MEASURED an answer: either the
        # program ran and gained nothing, or the kernel refused to
        # execute it at all.  A probe that measured nothing is a
        # broken probe, and a broken probe is not a refusal.
        assert attempt["measured"] is True, attempt
        assert attempt["reason"], attempt
        if attempt["refused"]:
            # The refusal is the one of the kernel, and it carries
            # the errno that says so.
            assert attempt["exec_errno"] == errno.EPERM, attempt
    assert report["any_elevation"] is False, report
    assert report["any_unmeasured"] is False, report
    control = record["observed"]["capability_control"]
    assert set(control["binaries"]) == set(binaries), control
    variants = {str(variant["name"]): variant for variant in control["variants"]}
    assert set(variants) == {"identity", "no-new-privs", "empty-bounding-set"}, control
    # The control of the IDENTITY has to elevate: the programs of this
    # host really do hand a capability to a program of this identity,
    # and a refusal that is measured against nothing is a refusal of
    # nothing.
    if control["expect_elevation"]:
        assert variants["identity"]["any_elevation"] is True, control
        for attempt in variants["identity"]["attempts"]:
            assert attempt["elevated"] is True, attempt
            assert attempt["capabilities_gained"], attempt
    # And the two controls that hold ONE of the two protections of the
    # workload must NOT elevate: the refusal of the workload has a
    # measured cause, and the cause is named.
    for name in ("no-new-privs", "empty-bounding-set"):
        assert variants[name]["any_elevation"] is False, control
        for attempt in variants[name]["attempts"]:
            assert attempt["elevated"] is False, attempt
            assert attempt["capabilities_gained"] == [], attempt
            assert attempt["measured"] is True, attempt
    # And the control with the bounding set of the workload is
    # REFUSED BY THE KERNEL: the kernel does not execute a program
    # whose file capabilities the bounding set does not hold, and the
    # refusal of the workload has that cause and not another one.
    if control["expect_elevation"]:
        bounded = variants["empty-bounding-set"]
        assert bounded["any_refused"] is True, bounded
        for attempt in bounded["attempts"]:
            assert attempt["refused"] is True, attempt
            assert attempt["exec_errno"] == errno.EPERM, attempt
            assert "refused" in attempt["reason"], attempt
    # The controls are the ones they say they are: the bounding set of
    # the identity control is the one of a normal program of that user,
    # the second one has no_new_privs, and the third one has an empty
    # bounding set.
    identity = variants["identity"]["attempts"][0]["baseline"]
    assert identity["no_new_privs"] == 0, identity
    assert identity["cap_bounding"] != 0, identity
    with_nnp = variants["no-new-privs"]["attempts"][0]["baseline"]
    assert with_nnp["no_new_privs"] == 1, with_nnp
    assert with_nnp["cap_bounding"] != 0, with_nnp
    without_bounding = variants["empty-bounding-set"]["attempts"][0]["baseline"]
    assert without_bounding["cap_bounding"] == 0, without_bounding
    assert without_bounding["no_new_privs"] == 0, without_bounding


def test_the_readme_names_the_file_capability_programs_the_run_measured(measured: dict) -> None:
    """The count of the file-capability programs is checked as well.

    A number in a prose is a number that nobody checks, and the
    numbers of this README are the numbers of the run.
    """

    record = measured["scenarios"]["privilege"]
    report = record["observed"]["workload_report"]
    binaries = [Path(str(binary)).name for binary in report["file_capability_binaries"]]
    assert binaries, report
    text = (HERE / "README.md").read_text()
    counts = re.findall(r"(\d+) file-capability\s+programs", text)
    assert counts, "the README does not name the count of the file-capability programs"
    assert all(int(count) == len(binaries) for count in counts), (counts, binaries)
    sentence = re.search(r"The host has \d+ file-capability programs: (.+?)\.", text, re.S)
    assert sentence, "the README does not name the file-capability programs"
    named = {name for name in re.findall(r"`([^`]+)`", sentence.group(1))}
    named = {name for name in named if re.fullmatch(r"[a-z][a-z0-9-]*", name)}
    assert named == set(binaries), (named, binaries)


def test_the_workload_may_not_migrate_itself(measured: dict) -> None:
    """Three ways out, three refusals, and the host agrees."""

    record = measured["scenarios"]["migration"]
    assert record["state"] == "OK", record
    attempts = record["observed"]["workload_report"]["attempts"]
    assert len(attempts) == 3
    # The three attempts are the three the issue names: the parent of
    # the workload cgroup, a sibling of it, and its own cgroup.procs.
    # Three refusals of the same destination would not be three ways
    # out, so the destinations themselves are checked.
    mount = host.mount_point()
    own = mount / str(record["launch"]["membership"]["expected"]).lstrip("/")
    parent = own.parent
    destinations = [str(attempt["destination"]) for attempt in attempts]
    assert destinations[0] == str(parent / "cgroup.procs"), destinations
    assert destinations[2] == str(own / "cgroup.procs"), destinations
    sibling = Path(destinations[1]).parent
    assert sibling.parent == parent, destinations
    assert sibling.name.startswith("poc-sibling-"), destinations
    assert len(set(destinations)) == 3, destinations
    for attempt in attempts:
        assert attempt["moved"] is False, attempt
        assert attempt["errno"] == 13, attempt  # EACCES
    # The corroboration is the host's own: the process is still where it
    # was, and the cgroups it tried to reach did not take it.
    after = record["observed"]["host_view"]
    expected = record["launch"]["membership"]["expected"]
    assert after["process_cgroup"] == expected, after
    assert after["sibling_members"] == []
    assert after["events"]["populated"] == "1"
    # The cgroups it tried to write to are not its own: they are
    # root-owned, and the workload identity is not root.
    assert after["sibling_owner_uid"] == 0
    assert after["workload_owner_uid"] == 0


def test_the_descendants_stay_in_the_cgroup(measured: dict) -> None:
    """The descendants are in the cgroup after the leader left them."""

    record = measured["scenarios"]["descendants"]
    assert record["state"] == "OK", record
    observed = record["observed"]
    members = observed["after_leader_exit"]
    assert len(members) >= 3
    cgroups = {member["cgroup"] for member in members}
    assert len(cgroups) == 1
    # They left the session and the process group of the leader, and the
    # cgroup did not care.  EVERY descendant left it: a descendant
    # that could not is written down by the workload itself, and the
    # test says so.
    assert all(member["sid"] == member["pid"] for member in members), members
    descendants = observed["leader_report"]["descendants"]
    assert len(descendants) >= 3, descendants
    for descendant in descendants:
        assert "setsid_error" not in descendant, descendant
        assert descendant["sid"] == descendant["pid"], descendant
    # The leader is gone, and the descendants were reparented: nothing
    # about the kinship of the processes holds them, the cgroup does.
    assert observed["leader_state"] in ("Z", "")
    leader = observed["leader_report"]["leader"]["pid"]
    assert all(member["ppid"] != leader for member in members)


def test_the_whole_workload_stops_with_one_write(measured: dict) -> None:
    """The stop is empty, and the empty state is the kernel's own."""

    record = measured["scenarios"]["stop"]
    assert record["state"] == "OK", record
    assert record["stop"]["events"]["populated"] == "0"
    assert record["stop"]["members"] == []
    assert record["stop"]["second_kill"]["populated"] == "0"
    # ONE write stopped the workload: the cgroup was populated before
    # it, and one write to cgroup.kill was enough.  The second write
    # is counted apart - it is the proof that an empty cgroup stays
    # empty, not a second attempt at stopping anything.
    assert record["stop"]["events_before_kill"]["populated"] == "1"
    assert record["stop"]["kill_writes"] == 1
    assert record["stop"]["empty_kill_writes"] == 1
    assert record["cleanup"]["proven"] is True
    assert record["reap"]["reaped"] is True


def test_systemd_left_the_supervisors_subtree_alone(measured: dict) -> None:
    """The two managers do not overlap, and the crash has an owner."""

    crash = measured["crash"]
    assert crash["state"] == "OK", crash
    # While the supervisor was alive, the cgroup it created was still
    # there: systemd did not remove it and did not migrate anything
    # into it.
    assert crash["child_cgroups_before"] == crash["child_cgroups_after_wait"]
    assert crash["child_cgroups_before"], "the supervisor created no cgroup of its own"


def test_the_host_checks_the_identity_of_the_child_before_the_gate(measured: dict) -> None:
    """The gate is opened on the kernel's word, not on the child's.

    The child reports what it believes about itself, and that report
    is a CLAIM of the child.  The host asks /proc/<pid>/status the
    same question and it asks it BEFORE the gate is opened: a drop
    that failed silently is caught while nothing has run yet.
    """

    record = measured["scenarios"]["credentials"]
    steps = record["steps"]
    names = [str(step["step"]) for step in steps]
    assert "identity-verified-by-the-host" in names, names
    # The host's check comes BEFORE the gate: a check after the gate
    # would find the program already running.
    host_check = names.index("identity-verified-by-the-host")
    for later in ("gate-opened", "workload-started"):
        if later in names:
            assert host_check < names.index(later), names
    # And the host saw the identity that was asked for.
    checked = next(step for step in steps if step["step"] == "identity-verified-by-the-host")
    identity = record["identity"]
    assert checked["uid"] == [str(identity["uid"])] * 4, checked
    assert checked["gid"] == [str(identity["gid"])] * 4, checked
    assert checked["no_new_privs"] == "1", checked


def test_the_bootstrap_left_nothing_open_on_the_host(measured: dict) -> None:
    """The claim "the bootstrap closed everything" is measured, not asserted.

    The descriptors of the CHILD are read out of /proc while the child
    is still the child - right after it said that it is ready, which is
    after it closed everything it may not pass on.  A door (a
    descriptor of a cgroup) may not be there, and the two pipes of the
    protocol are there on purpose: the child needs them to report and
    to wait.
    """

    record = measured["scenarios"]["credentials"]
    bootstrap = record["launch"]["bootstrap_descriptors"]
    targets = bootstrap["targets"]
    assert bootstrap["cgroup_descriptors"] == [], bootstrap
    protocol = set(bootstrap["protocol_inodes"])
    for name, target in targets.items():
        if name in ("0", "1", "2"):
            continue
        assert sup.pipe_inode(target) in protocol, (name, target)
    # The three standard ones and the two pipes of the protocol, and
    # nothing else at all.
    assert len(targets) == 5, targets


def test_the_pipes_of_the_protocol_were_identified_before_the_bootstrap(
    measured: dict,
) -> None:
    """Both pipes of the protocol are known before the child is started.

    A pipe of the protocol whose inode could not be read is a pipe
    that cannot be recognized in the descriptor list of the program
    later on, and a leak that cannot be recognized is a leak that is
    not detected.  The launch refuses when the two pipes are not
    identified, and this test reads the record of a launch that
    happened: the two inodes are there, and they are two.
    """

    record = measured["scenarios"]["credentials"]
    bootstrap = record["launch"]["bootstrap_descriptors"]
    inodes = set(bootstrap["protocol_inodes"])
    assert len(inodes) == 2, bootstrap
    assert bootstrap["protocol_descriptors"] == [], bootstrap


def test_the_manual_drop_and_setpriv_agree_on_this_host(measured: dict) -> None:
    """The manual drop and setpriv leave the same credentials behind.

    The manual drop is the mechanism of this experiment, and it is
    NOT replaced by setpriv: the question is whether the two agree,
    and the record says where they do not.  A host that has no
    setpriv says so, and the measurement is not taken.
    """

    record = measured["scenarios"]["privilege"]
    parity = record.get("setpriv_parity") or {}
    if not parity.get("available"):
        # The measurement could not be taken, and the record says
        # why: an unknown is not a parity.
        assert parity.get("reason"), parity
        return
    assert parity.get("parity") is True, parity
    assert parity["differences"] == [], parity
    # And the two of them agree on EVERY credential the boundary is
    # made of, and not only on the effective uid.
    for manual_name, kernel_name in sup.CREDENTIAL_FIELDS:
        assert manual_name in parity["manual"], parity
        assert kernel_name in parity["setpriv"], parity


def test_the_child_is_reaped_and_not_only_dead(measured: dict) -> None:
    """A corpse that was not reaped is still a child, and still a duty."""

    record = measured["scenarios"]["stop"]
    child = record["cleanup"]["child"]
    assert child["alive"] is False, child
    # The corpse is reaped by the supervisor, and the reap is its own
    # record: a killed child that is not reaped stays in the listing
    # of the cgroup, and a cgroup that lists a corpse is not empty.
    assert record["reap"]["reaped"] is True, record["reap"]
    # The proof of the cleanup needs BOTH halves: an empty cgroup and
    # a child that is gone and reaped.
    assert record["cleanup"]["proven"] is True, record["cleanup"]
    assert record["cleanup"]["events"]["populated"] == "0", record["cleanup"]


def test_the_second_stop_finds_nothing_to_stop(measured: dict) -> None:
    """The stop of an empty workload is a real stop, and it changes nothing."""

    record = measured["scenarios"]["stop"]
    second = record["second_stop"]
    assert second["events"]["populated"] == "0", second
    assert second["members"] == [], second
    # The second stop is a stop: the cgroup.kill was written again,
    # and the write found nothing to kill.
    assert second["kill_writes"] == 1, second
    assert second["empty_kill_writes"] == 1, second


def test_every_setuid_program_is_refused_and_the_control_elevates_each(measured: dict) -> None:
    """The refusal is per program, and the control is per program too.

    A control that elevated with ONE program and a workload that was
    refused with another would prove nothing about the programs the
    workload was refused: the two lists have to be the same list, and
    every entry of it has to say the same thing on both sides.
    """

    record = measured["scenarios"]["privilege"]
    report = record["observed"]["workload_report"]
    control = record["observed"]["control"]
    binaries = list(report["setuid_root_binaries"])
    assert binaries, report
    assert [str(attempt["binary"]) for attempt in report["attempts"]] == binaries, report
    assert [str(attempt["binary"]) for attempt in control["attempts"]] == binaries, control
    for attempt in report["attempts"]:
        assert attempt["elevated"] is False, attempt
        assert 0 not in attempt["effective_uids_seen"], attempt
    for attempt in control["attempts"]:
        assert attempt["elevated"] is True, attempt
        assert 0 in attempt["effective_uids_seen"], attempt


def test_the_manager_moved_no_process_into_the_supervisors_subtree(measured: dict) -> None:
    """The names of the cgroups stayed, and so did the processes in them."""

    crash = measured["crash"]
    before = crash["child_cgroup_members_before"]
    after = crash["child_cgroup_members_after_wait"]
    # A membership that could not be read is UNKNOWN, and an unknown
    # is not an empty membership: the measurement refuses to draw a
    # conclusion about a cgroup it could not look into.
    assert crash["child_cgroup_members_unreadable_before"] == [], crash
    assert crash["child_cgroup_members_unreadable_after_wait"] == [], crash
    assert before, crash
    # The MEMBERS of every child cgroup: a manager that moved a
    # process into the subtree would not change the names of the
    # cgroups, and the listing of the names would not say so.
    assert set(before) == set(after), (before, after)
    assert before == after, (before, after)


def test_the_crash_of_the_supervisor_is_cleaned_up_by_the_unit(measured: dict) -> None:
    """The unit policy answers the crash, and the answer is measured."""

    crash = measured["crash"]
    assert crash["supervisor_killed"] is True
    # KillMode=control-group: the workload of the unit is stopped with
    # the unit, and the unit says the service failed.
    assert crash["workload_alive_after_kill"] is False
    assert crash["unit"]["Result"] in ("signal", "exit-code")
    # And the manager of the unit removed the cgroups the supervisor
    # left behind: the supervisor cleaned up nothing, and the unit
    # cleaned up everything.
    assert crash["child_cgroups_final"] == [], crash


def test_the_experiment_left_no_unit_running(measured: dict) -> None:
    """The unit of the experiment is stopped, and the state says so.

    The driver stops the unit at the end, and a unit that is still
    RUNNING when the experiment is over is a unit the experiment left
    behind.  The state of the unit is asked of the manager and not of
    the exit code of the stop alone.
    """

    assert measured["states"]["shutdown"] == "OK", measured["unit_shutdown"]
    assert measured["unit_shutdown"]["running"] is False, measured["unit_shutdown"]
    assert measured["unit_shutdown"]["is_active"] != "active", measured["unit_shutdown"]


def test_the_death_of_the_workload_is_a_disappearance_and_not_a_corpse(measured: dict) -> None:
    """A zombie is not a corpse that was reaped, and it is not gone either.

    The workload of the crash was killed by the manager of the unit,
    and the measurement waits until the entry of the process is gone
    from `/proc`: a zombie that nobody reaped is still a task of its
    cgroup, and a crash that reported it as dead would have reported
    a task as a corpse that was cleaned up.
    """

    crash = measured["crash"]
    assert crash["workload_state_after_kill"] == "gone", crash


def test_every_failure_path_fails_closed(measured: dict) -> None:
    """A failure at any point leaves no uncontained workload behind."""

    faults = measured["faults"]
    assert set(faults) == set(sup.FAULT_POINTS)
    for point, record in faults.items():
        assert record["state"] == "FAILED", (point, record)
        cleanup = record.get("cleanup") or {}
        assert cleanup.get("proven") is True, (point, record)
        assert not record.get("left"), (point, record)
        # The fault that was asked for is the fault that HAPPENED: a
        # record that names the point proves that the run reached it,
        # and an unrelated failure would carry another name.
        assert record.get("fault") == point, (point, record)
        assert point in str(record.get("error")), (point, record)


def test_the_failure_before_the_gate_does_not_run_the_program(measured: dict) -> None:
    """A gate that nobody opens is a workload that does not run."""

    record = measured["faults"]["before-gate"]
    assert record["state"] == "FAILED"
    # The child never became the program: there is no launch in the
    # record, the failure names the gate, and the cgroup is empty
    # afterwards.
    assert not record.get("launch")
    assert "before-gate" in str(record.get("error"))
    assert record["cleanup"]["proven"] is True
    assert not record.get("left")


def test_the_driver_refuses_to_overwrite_a_unit_that_is_not_its_own() -> None:
    """The unit of the experiment may not destroy the unit of somebody else.

    The driver writes its unit into the systemd directory of the host,
    and a file that is already there may be somebody else's
    configuration.  The unit of the experiment carries a marker, and a
    file that does not carry it is left alone.
    """

    ours = driver.unit_install_text("/usr/bin/python3", Path("/opt/poc"))
    assert driver.UNIT_MARKER in ours, ours
    assert driver.UNIT_MARKER in UNIT_TEMPLATE.read_text()
    foreign = "[Unit]\nDescription=Somebody else's unit\n"
    assert driver.unit_may_be_replaced(foreign, ours) is False
    # A unit that this experiment wrote before may be written again: the
    # unit of an EARLIER version of the experiment does not carry the
    # marker of this one, and it is still the unit of the experiment.
    assert driver.unit_may_be_replaced(ours, ours) is True
    older = UNIT_TEMPLATE.read_text().replace("Installed by the host-root experiment", "Older")
    assert driver.unit_may_be_replaced(older, ours) is True


def test_the_crash_is_measured_on_every_process_and_on_the_unit(measured: dict) -> None:
    """The verdict is a conclusion out of several facts, and not out of one.

    The crash used to be a verdict about the leader of the workload and
    about nothing else: a descendant that outlived it, a membership
    that changed under the feet of the supervisor and a unit that never
    stopped were all invisible to it.  Each of them is a fact of the
    measurement now.
    """

    crash = measured["crash"]
    assert crash["state"] == "OK", crash
    # The unit stopped, and the state was READ and not waited for until
    # the timeout: a unit that is still active is a cleanup that did
    # not happen.
    assert crash["unit_stopped"] is True, crash
    assert not crash["unit"].get("timeout"), crash
    assert crash["unit"]["ActiveState"] in ("inactive", "failed"), crash
    # The membership of the subtree did not change while the supervisor
    # was alive: the two managers are apart.
    assert crash["membership_stable"] is True, crash
    # The workload was one of the members of the subtree, and the
    # measurement looked at the subtree and not at a name.
    assert crash["workload_in_cgroup"] is True, crash
    assert crash["workload_members_before"], crash
    # And EVERY one of those processes is gone: not the leader alone.
    assert crash["workload_survivors_after_kill"] == {}, crash


def test_the_readme_names_the_setuid_binaries_the_run_measured(measured: dict) -> None:
    """A number in a prose is a number that nobody checks.

    The README says how many setuid-root binaries were executed, and it
    names them.  Both are read out of the README and compared with the
    list that the run measured: a number that drifts turns this test
    red instead of turning the README into a story.
    """

    record = measured["scenarios"]["privilege"]
    report = record["observed"]["workload_report"]
    binaries = [Path(str(binary)).name for binary in report["setuid_root_binaries"]]
    assert binaries, report
    text = (HERE / "README.md").read_text()
    counts = re.findall(r"(\d+) setuid-root\s+binaries", text)
    assert counts, "the README does not name the count of the setuid-root binaries"
    assert all(int(count) == len(binaries) for count in counts), (counts, binaries)
    # And the NAMES are the names of the programs that were executed.
    sentence = re.search(r"The host has \d+ setuid-root binaries: (.+?)\.", text, re.S)
    assert sentence, "the README does not name the setuid-root binaries"
    named = {name for name in re.findall(r"`([^`]+)`", sentence.group(1))}
    named = {name for name in named if re.fullmatch(r"[a-z][a-z0-9-]*", name)}
    assert named == set(binaries), (named, binaries)
