"""The scenarios of the experiment: what is measured, one line of JSON each.

Every scenario runs inside the systemd unit that delegated its subtree,
as root, and every scenario ends the same way: the workload is stopped,
the emptiness of the cgroup is proved by the kernel, and the direct
child is reaped.  A scenario that cannot prove its own cleanup says so
instead of saying "clean".

The scenarios are:

- host: the facts of the host, and the policy of the unit;
- credentials: the workload runs as the unprivileged identity, with no
  capabilities and no inherited descriptor;
- migration: the workload tries to walk out of its cgroup, three ways,
  and the host proves that it did not;
- descendants: the descendants stay in the cgroup after the leader
  left them, their session and their process group;
- stop: the whole workload stops with one write, and the cgroup is
  empty afterwards - twice;
- hold: the workload stays, and the supervisor waits to be killed, so
  that the driver may kill it and systemd may answer.

The state of a workload is observed WHILE IT IS ALIVE: a scenario that
looks at the cgroup after it stopped the workload would be looking at
an empty cgroup, and an empty cgroup proves nothing about a workload
that was there.
"""

from __future__ import annotations

import errno
import json
import os
import shutil
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import host  # noqa: E402
import supervisor as sup  # noqa: E402
from supervisor import Refused, Supervisor  # noqa: E402

SCRATCH = Path(os.environ.get("POC_SCRATCH", "/run/poc-host-root/workload"))
"""The place the workload may write: owned by the workload identity.

The workload needs a place to write down what it is and what it tried,
and that place must be its OWN: a directory the supervisor owns would
be a directory the workload cannot write, and one that everybody may
write would be a place a second workload could reach.
"""


def scratch_for(identity: host.WorkloadIdentity) -> Path:
    """The scratch directory, owned by the workload identity."""

    # The scratch of the previous scenario is removed: a file that a
    # workload of an earlier scenario wrote must not be read as the
    # word of this one.
    if SCRATCH.exists():
        shutil.rmtree(SCRATCH)
    SCRATCH.mkdir(parents=True, exist_ok=True)
    os.chown(SCRATCH, identity.uid, identity.gid)
    os.chmod(SCRATCH, 0o700)
    return SCRATCH


def _record(scenario: str, state: str, **fields: object) -> dict[str, object]:
    """One record: what the scenario did, and what it found."""

    return {"scenario": scenario, "state": state, **fields}


def _read_report(path: Path) -> tuple[dict[str, object], list[str]]:
    """The report the workload wrote, and what is wrong with it.

    A report that is missing, or that is not a JSON object, is not
    evidence.  A scenario that takes such a report as evidence would
    report OK for a workload that never said anything at all, and the
    "OK" would be a statement about the scenario, not about the
    workload.
    """

    if not path.exists():
        return {}, [f"the workload wrote no report at {path}"]
    try:
        found = json.loads(path.read_text())
    except ValueError as exc:
        return {}, [f"the report at {path} is not JSON: {exc!r}"]
    if not isinstance(found, dict):
        return {}, [f"the report at {path} is not a JSON object"]
    return found, []


def _fail_on(result: dict[str, object], problems: list[str]) -> None:
    """Turn the state of a scenario into FAILED when the evidence is missing.

    The state of a scenario is a conclusion.  The three facts the
    launcher looks at - the reap, the cleanup and the leftovers - say
    that the experiment cleaned up after itself; they do NOT say that
    the workload did what it was asked to do.  That second half of the
    claim needs the evidence of the workload, and a scenario without
    that evidence is FAILED, not OK.
    """

    if not problems:
        return
    known = list(result.get("problems") or [])
    result["problems"] = known + problems
    result["state"] = "FAILED"


def _cleanup(supervisor: Supervisor) -> dict[str, object]:
    """The cleanup of the supervisor, and its diagnostic if it fails.

    The cleanup is what the failure record is built around, and an
    error of the cleanup that RAISED would take the record of the
    failure with it: the experiment would lose the very thing it was
    measuring.  An error here is an error of the cleanup, and it is
    in the record as one.
    """

    try:
        return supervisor.cleanup()
    except Exception as exc:
        return {
            "performed": True,
            "proven": False,
            "error": repr(exc),
            "errors": [f"the cleanup could not be carried out: {exc}"],
            "reason": f"the cleanup could not be carried out: {exc}",
        }


def scenario_host(identity: host.WorkloadIdentity, unit: str) -> dict[str, object]:
    """The host matrix: what this host is and what it may do."""

    prerequisites = host.detect(unit, identity)
    return _record(
        "host",
        "OK" if prerequisites.ok else "FAILED",
        facts=prerequisites.facts,
        problems=prerequisites.problems,
        absent=prerequisites.absent,
        broken=prerequisites.broken,
    )


def _launch_and_stop(
    supervisor: Supervisor,
    argv: list[str],
    observe=None,
    after_stop=None,
) -> dict[str, object]:
    """Launch a workload, observe it, and stop it again whatever happens."""

    result: dict[str, object] = {}
    try:
        launch = supervisor.launch_workload(argv)
    except (Refused, OSError) as exc:
        result["launch_error"] = repr(exc)
        # The name of the failure and the name of the fault point that
        # was asked for: a test that asks "was THIS fault reached?"
        # needs the record to say which one it was.
        result["error"] = repr(exc)
        result["fault"] = os.environ.get("POC_FAULT")
        result["cleanup"] = _cleanup(supervisor)
        result["left"] = supervisor.remove_cgroups()
        result["state"] = "FAILED"
        return result
    result["launch"] = {
        "pid": launch.pid,
        "identity": launch.identity,
        "host_evidence": launch.host_evidence,
        "membership": launch.membership,
        # The descriptors of the child at bootstrap time: the claim
        # "the bootstrap closed everything" is measured on the host.
        "bootstrap_descriptors": launch.bootstrap_descriptors,
    }
    if observe is not None:
        try:
            result["observed"] = observe(launch)
        except (Refused, OSError) as exc:
            result["observe_error"] = repr(exc)
            result["error"] = repr(exc)
            result["fault"] = os.environ.get("POC_FAULT")
            result["cleanup"] = _cleanup(supervisor)
            result["left"] = supervisor.remove_cgroups()
            result["state"] = "FAILED"
            return result
    try:
        result["stop"] = supervisor.stop_workload()
        if after_stop is not None:
            # The SECOND stop is a real stop and not a second write:
            # the whole operation runs again, on a cgroup that is
            # already empty, and its own record says what it did.
            result["second_stop"] = after_stop(supervisor)
    except (Refused, OSError) as exc:
        result["stop_error"] = repr(exc)
        result["error"] = repr(exc)
        result["fault"] = os.environ.get("POC_FAULT")
        result["cleanup"] = _cleanup(supervisor)
        result["left"] = supervisor.remove_cgroups()
        result["state"] = "FAILED"
        return result
    result["reap"] = supervisor.reap(launch.pid)
    result["cleanup"] = _cleanup(supervisor)
    result["left"] = supervisor.remove_cgroups()
    # The state is a CONCLUSION and not a constant: it is what the
    # three facts above say.  A scenario that could not reap its
    # child, that could not prove its cleanup, or that left a cgroup
    # behind is FAILED, and it says which of the three it was.
    problems = []
    if not result["reap"].get("reaped"):
        problems.append(f"the direct child was not reaped: {result['reap']}")
    if not result["cleanup"].get("proven"):
        problems.append(f"the cleanup was not proven: {result['cleanup']}")
    if result["left"]:
        problems.append(f"cgroups were left behind: {result['left']}")
    result["state"] = "OK" if not problems else "FAILED"
    if problems:
        result["problems"] = problems
    return result


def _members(supervisor: Supervisor) -> list[dict[str, object]]:
    """The processes of the workload cgroup, and what the kernel says."""

    if supervisor.workload_cgroup is None:
        return []
    found = []
    for pid in sup.cgroup_procs(supervisor.workload_cgroup):
        found.append(
            {
                "pid": pid,
                "cgroup": sup.process_cgroup(pid),
                "pgid": _pgid_of(pid),
                "sid": _sid_of(pid),
                "state": _state_of(pid),
                "ppid": _ppid_of(pid),
            }
        )
    return found


def _wait_for(path: Path, timeout: float = 30.0) -> bool:
    """Wait for a file the workload writes, and say whether it came."""

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return True
        time.sleep(0.05)
    return False


def scenario_credentials(
    supervisor: Supervisor,
    identity: host.WorkloadIdentity,
    unit: str,
) -> dict[str, object]:
    """The workload runs as the unprivileged identity, with nothing left."""

    scratch = scratch_for(identity)
    report = scratch / "credentials.json"
    argv = [sys.executable, "-I", str(sup.WORKLOAD), "report", str(report)]

    def observe(launch: sup.Launch) -> dict[str, object]:
        _wait_for(report)
        found, problems = _read_report(report)
        return {"workload_report": found, "report_problems": problems}

    result = _launch_and_stop(supervisor, argv, observe=observe)
    observed = result.get("observed") or {}
    problems = list(observed.get("report_problems") or [])
    found = observed.get("workload_report") or {}
    if found and str(found.get("uid", "")).split() != [str(identity.uid)] * 4:
        problems.append(f"the workload says its uid is {found.get('uid')!r} and not {identity.uid}")
    _fail_on(result, problems)
    result["identity"] = {
        "uid": identity.uid,
        "gid": identity.gid,
        "user": identity.user,
        "group": identity.group,
    }
    return _record("credentials", str(result.pop("state")), **result)


def scenario_migration(
    supervisor: Supervisor,
    identity: host.WorkloadIdentity,
    unit: str,
) -> dict[str, object]:
    """The workload tries to walk out of its cgroup, and the host says no."""

    scratch = scratch_for(identity)
    report = scratch / "escape.json"
    boundary = supervisor.boundary
    sibling = supervisor.create_sibling_cgroup()
    argv = [
        sys.executable,
        "-I",
        str(sup.WORKLOAD),
        "escape",
        str(report),
        str(boundary),
        str(sibling),
        str(supervisor.workload_cgroup),
    ]

    def observe(launch: sup.Launch) -> dict[str, object]:
        _wait_for(report)
        found, problems = _read_report(report)
        # The corroboration is on the HOST side and it is independent of
        # what the workload said: the process is still where it was, and
        # the cgroup it tried to leave is still populated.
        return {
            "workload_report": found,
            "report_problems": problems,
            "host_view": {
                "process_cgroup": sup.process_cgroup(launch.pid),
                "members": sup.cgroup_procs(supervisor.workload_cgroup),
                "events": sup.cgroup_events(supervisor.workload_cgroup),
                "sibling_members": sup.cgroup_procs(sibling),
                "boundary_members": sup.cgroup_procs(boundary),
                "sibling_owner_uid": sibling.stat().st_uid,
                "workload_owner_uid": supervisor.workload_cgroup.stat().st_uid,
            },
        }

    result = _launch_and_stop(supervisor, argv, observe=observe)
    observed = result.get("observed") or {}
    problems = list(observed.get("report_problems") or [])
    attempts = (observed.get("workload_report") or {}).get("attempts") or []
    if observed.get("workload_report") and len(attempts) != 3:
        problems.append(f"the workload made {len(attempts)} attempts and not three")
    if not observed.get("host_view"):
        problems.append("the host did not see the cgroup of the workload")
    _fail_on(result, problems)
    return _record("migration", str(result.pop("state")), **result)


def scenario_descendants(
    supervisor: Supervisor,
    identity: host.WorkloadIdentity,
    unit: str,
) -> dict[str, object]:
    """The descendants stay in the cgroup after the leader left them."""

    scratch = scratch_for(identity)
    report = scratch / "descendants.json"
    release = scratch / "release"
    argv = [
        sys.executable,
        "-I",
        str(sup.WORKLOAD),
        "descendants",
        str(report),
        "3",
        str(release),
    ]

    def observe(launch: sup.Launch) -> dict[str, object]:
        _wait_for(report)
        before = _members(supervisor)
        # The leader is told to go: it exits, and the descendants are
        # reparented to whoever is left - the init of the unit.
        release.write_text("go")
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            if _state_of(launch.pid) in ("Z", ""):
                break
            time.sleep(0.05)
        time.sleep(0.5)
        after = _members(supervisor)
        found, problems = _read_report(report)
        return {
            "leader_report": found,
            "report_problems": problems,
            "before_leader_exit": before,
            "after_leader_exit": after,
            "leader_state": _state_of(launch.pid),
        }

    result = _launch_and_stop(supervisor, argv, observe=observe)
    observed = result.get("observed") or {}
    problems = list(observed.get("report_problems") or [])
    leader = observed.get("leader_report") or {}
    if leader and not leader.get("descendants"):
        problems.append("the leader reported no descendants")
    if not observed.get("after_leader_exit"):
        problems.append("no descendant was found in the cgroup after the leader left")
    _fail_on(result, problems)
    return _record("descendants", str(result.pop("state")), **result)


def scenario_privilege(
    supervisor: Supervisor,
    identity: host.WorkloadIdentity,
    unit: str,
) -> dict[str, object]:
    """The workload tries to get root back, and the kernel says no.

    The two ways are the two the issue names: the exec of a program
    that carries the set-user-ID bit, and the setuid(2) syscall.  The
    answer of the first one is in the credentials of the child AFTER
    the exec, and it is read out of /proc by the workload itself.
    """

    scratch = scratch_for(identity)
    report = scratch / "regain.json"
    argv = [sys.executable, "-I", str(sup.WORKLOAD), "regain", str(report)]

    def observe(launch: sup.Launch) -> dict[str, object]:
        # The workload executes EVERY setuid-root and file-capability
        # program of the host, and each of them is executed twice on
        # the host side: the wait is generous, because a refusal that
        # came from a timeout is not a refusal.
        _wait_for(report, timeout=180.0)
        found, problems = _read_report(report)
        # The host side is asked the same question, out of /proc, about
        # the workload itself: the workload is still the identity it
        # was given, and it has no capability left.
        # The control is asked on the HOST side: the same setuid
        # program, the same identity, and NO no_new_privs.  Without
        # it the refusal of the workload would be a fact without a
        # cause, and a README that claims the cause was measured is
        # making a claim the experiment would not be making.
        control = supervisor.control_setuid_probe()
        capability_control = supervisor.control_capability_probe()
        # The manual drop and setpriv are compared on THIS host, and
        # the difference is a finding and not a failure of the
        # boundary: the boundary does not rest on setpriv, and the
        # measurement exists so that the question of replacing the
        # manual drop is answered with a measurement.
        parity = sup.setpriv_parity(launch.identity, identity.uid, identity.gid)
        return {
            "workload_report": found,
            "report_problems": problems,
            "control": control,
            "capability_control": capability_control,
            "setpriv_parity": parity,
            "host_view": {
                "uid": sup.process_status(launch.pid).get("Uid"),
                "gid": sup.process_status(launch.pid).get("Gid"),
                "cap_effective": sup.process_status(launch.pid).get("CapEff"),
                "cap_bounding": sup.process_status(launch.pid).get("CapBnd"),
                "no_new_privs": sup.process_status(launch.pid).get("NoNewPrivs"),
            },
        }

    result = _launch_and_stop(supervisor, argv, observe=observe)
    observed = result.get("observed") or {}
    problems = list(observed.get("report_problems") or [])
    report = observed.get("workload_report") or {}
    if report and not report.get("attempts"):
        problems.append("the workload made no attempt to get root back")
    # A scan of the privileged programs of the host that could not
    # look at every file is not a scan that says the host has nothing:
    # the measurement refuses the conclusion instead of making it.
    if report.get("scan_problems"):
        problems.append(
            f"the scan of the privileged programs was not complete: {report['scan_problems']}"
        )
    # And the refusal of the workload is the MEASUREMENT: a workload
    # that came back with more rights than it went in with fails the
    # scenario, and not only the test that reads the report.
    if report and report.get("any_elevation"):
        problems.append("the workload gained privilege: the boundary did not hold")
    # A probe that measured NOTHING is a probe that broke, and a broken
    # probe is not a refusal: the measurement of the refusal of the
    # privileged programs has to be a measurement and not a silence.
    if report and report.get("any_unmeasured"):
        problems.append(
            "a probe of the privileged programs measured nothing: "
            "the refusal of the workload was not measured"
        )
    # The setuid(2) syscall is one of the THREE ways the workload tries
    # to get root back, and its result is a verdict of its own: a
    # setuid(0) that SUCCEEDED is a boundary that did not hold, and a
    # setuid(0) that failed for another reason than EPERM is a refusal
    # that was not measured.  The scenario forms this verdict itself,
    # and the test that reads the report is a second pair of eyes and
    # not the thing that decides.
    syscall = report.get("setuid_call")
    if not isinstance(syscall, dict):
        problems.append("the result of setuid(0) is missing: the refusal was not measured")
    elif syscall.get("succeeded") is not False:
        problems.append("setuid(0) unexpectedly succeeded: the workload got root back")
    elif syscall.get("errno") != errno.EPERM:
        problems.append(
            f"setuid(0) was not refused with EPERM: errno={syscall.get('errno')} "
            f"({syscall.get('error')})"
        )
    # And the workload must still be the identity it was given: a
    # workload that changed its own identity while it tried to get root
    # back has changed the very thing the experiment measures, and the
    # host is the one that says what it is.
    host_view = observed.get("host_view") or {}
    uid_columns = str(host_view.get("uid") or "").split()
    gid_columns = str(host_view.get("gid") or "").split()
    if len(uid_columns) < 2 or int(uid_columns[1]) != identity.uid:
        problems.append(f"the workload is not the uid it was given: {host_view.get('uid')}")
    if len(gid_columns) < 2 or int(gid_columns[1]) != identity.gid:
        problems.append(f"the workload is not the gid it was given: {host_view.get('gid')}")
    # The CONTROL is part of the claim, not a decoration: the refusal
    # of the workload means something only if the same program, under
    # the same identity, DOES elevate without no_new_privs.  A control
    # that did not elevate leaves the reason unmeasured.
    control = observed.get("control") or {}
    if not control.get("attempts"):
        problems.append("the control did not run: the reason of the refusal was not measured")
    elif not control.get("any_elevation"):
        problems.append(
            "the control did not elevate: the refusal of the workload has no measured cause"
        )
    # The same CONTROL for the file capabilities, and it is only
    # demanded when the host has programs that carry them: a host
    # without them has nothing to control.
    capability_control = observed.get("capability_control") or {}
    if report.get("file_capability_binaries"):
        variants = {
            str(variant.get("name")): variant
            for variant in (capability_control.get("variants") or [])
        }
        if not variants:
            problems.append(
                "the control of the file capabilities did not run: "
                "the reason of the refusal was not measured"
            )
        else:
            # The control of the IDENTITY has to elevate when the host
            # carries a capability that may be granted: the programs of
            # this host really do hand a capability to a program of
            # this identity, and a refusal that is measured against
            # nothing is a refusal of nothing.
            identity_variant = variants.get("identity") or {}
            expect = bool(capability_control.get("expect_elevation"))
            if bool(identity_variant.get("any_elevation")) != expect:
                problems.append(
                    "the control of the file capabilities did not elevate as it "
                    f"was expected to (expected {expect}, measured "
                    f"{bool(identity_variant.get('any_elevation'))})"
                )
            # And the two controls that hold ONE of the two protections
            # of the workload must NOT elevate: the refusal of the
            # workload has a measured cause, and the cause is named.
            for name in ("no-new-privs", "empty-bounding-set"):
                variant = variants.get(name) or {}
                if variant.get("any_elevation"):
                    problems.append(
                        f"the control {name} elevated: the refusal of the workload "
                        "has no measured cause"
                    )
            # The control with the bounding set of the workload has to
            # be REFUSED BY THE KERNEL, and not merely not elevated:
            # the kernel refuses to execute a program whose file
            # capabilities the bounding set does not hold, and a
            # control that merely did not elevate would leave the
            # cause of the refusal unnamed.
            if expect:
                bounded = variants.get("empty-bounding-set") or {}
                if not bounded.get("any_refused"):
                    problems.append(
                        "the control with an empty bounding set was not refused by "
                        "the kernel: the cause of the refusal of the workload is unnamed"
                    )
    _fail_on(result, problems)
    return _record("privilege", str(result.pop("state")), **result)


def scenario_stop(
    supervisor: Supervisor,
    identity: host.WorkloadIdentity,
    unit: str,
) -> dict[str, object]:
    """The whole workload stops with one write, and stays stopped."""

    argv = [sys.executable, "-I", str(sup.WORKLOAD), "idle"]

    def second_stop(supervisor: Supervisor) -> dict[str, object]:
        """The stop operation, run a second time on an empty cgroup."""

        return supervisor.stop_workload()

    result = _launch_and_stop(supervisor, argv, after_stop=second_stop)
    return _record("stop", str(result.pop("state")), **result)


def scenario_hold(
    supervisor: Supervisor,
    identity: host.WorkloadIdentity,
    unit: str,
) -> dict[str, object]:
    """The workload stays, and the supervisor waits to be killed.

    The driver kills the supervisor while the workload is alive, and
    the question is what systemd does with the unit afterwards: that
    question is asked from outside, and this scenario only makes sure
    that there is something to kill.
    """

    argv = [sys.executable, "-I", str(sup.WORKLOAD), "idle"]
    launch = supervisor.launch_workload(argv)
    record = _record(
        "hold",
        "OK",
        launch={"pid": launch.pid, "membership": launch.membership},
        steps=supervisor.steps,
    )
    _write(record)
    while True:
        time.sleep(3600)


def _pgid_of(pid: int) -> int | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
        return int(raw[raw.rindex(")") + 2 :].split()[2])
    except (OSError, ValueError, IndexError):
        return None


def _sid_of(pid: int) -> int | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
        return int(raw[raw.rindex(")") + 2 :].split()[3])
    except (OSError, ValueError, IndexError):
        return None


def _ppid_of(pid: int) -> int | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
        return int(raw[raw.rindex(")") + 2 :].split()[1])
    except (OSError, ValueError, IndexError):
        return None


def _state_of(pid: int) -> str:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
        return raw[raw.rindex(")") + 2 :].split()[0]
    except (OSError, ValueError, IndexError):
        return ""


def _write(record: dict[str, object]) -> None:
    """Write one record, and print it.

    The file is what the driver reads; the standard output is what the
    journal of the unit has.  Both are the same line.
    """

    line = json.dumps(record, sort_keys=True, default=str)
    print(line, flush=True)
    path = os.environ.get("POC_RESULTS")
    if path:
        with open(path, "a") as handle:
            handle.write(line + "\n")
            handle.flush()


SCENARIOS = {
    "host": scenario_host,
    "credentials": scenario_credentials,
    "migration": scenario_migration,
    "descendants": scenario_descendants,
    "privilege": scenario_privilege,
    "stop": scenario_stop,
    "hold": scenario_hold,
}
"""
The scenarios, and the ones that need a supervisor of their own.  The
host scenario asks the host and needs no supervisor; the others own
one.
"""


def run(name: str, unit: str, identity: host.WorkloadIdentity) -> int:
    """Run one scenario, and say what happened.

    A scenario that fails is a scenario that FAILED, and it says why,
    and it proves that it cleaned up after itself - or says that it
    could not.
    """

    if name not in SCENARIOS:
        print(f"unknown scenario {name!r}: known are {sorted(SCENARIOS)}", file=sys.stderr)
        return 2
    if name == "host":
        record = scenario_host(identity, unit)
        _write(record)
        return 0 if record["state"] == "OK" else 1

    supervisor = Supervisor(identity, unit)
    try:
        supervisor.create_workload_cgroup()
        record = SCENARIOS[name](supervisor, identity, unit)
    except sup.InjectedFailure as exc:
        # The failure the experiment asked for: the cleanup must be
        # proven, and the record must say that it was a failure.
        record = _record(
            name,
            "FAILED",
            fault=os.environ.get("POC_FAULT"),
            error=repr(exc),
            steps=supervisor.steps,
            cleanup=_cleanup(supervisor),
            left=supervisor.remove_cgroups(),
        )
    except (Refused, OSError) as exc:
        record = _record(
            name,
            "FAILED",
            # The name of the requested fault point is in the record
            # even when the failure arrived as a refusal: the test
            # asks whether the fault was REACHED, and a record that
            # does not name the point cannot answer that.
            fault=os.environ.get("POC_FAULT"),
            error=repr(exc),
            steps=supervisor.steps,
            cleanup=_cleanup(supervisor),
            left=supervisor.remove_cgroups(),
        )
    record.setdefault("steps", supervisor.steps)
    _write(record)
    return 0 if record["state"] == "OK" else 1


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: scenarios.py SCENARIO", file=sys.stderr)
        return 2
    unit = os.environ.get("POC_UNIT", "poc-supervisor.service")
    uid = int(os.environ.get("POC_WORKLOAD_UID", "0"))
    gid = int(os.environ.get("POC_WORKLOAD_GID", "0"))
    identity = host.WorkloadIdentity(uid=uid, gid=gid)
    return run(argv[0], unit, identity)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
