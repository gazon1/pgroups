"""The driver: the side of the experiment that is NOT in the unit.

The supervisor runs inside the systemd unit that delegated its
subtree, and the driver runs on the host, as root, and asks the
questions that the supervisor cannot answer about itself:

- what does systemd do with the unit when the supervisor is killed
  while the workload is still running?
- did systemd touch the cgroup the supervisor created, while the
  supervisor was alive?
- what does each failure path leave behind?

Every scenario is run in its own start of the unit, so that one
scenario cannot leave anything behind for the next one.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import host  # noqa: E402
from supervisor import FAULT_POINTS  # noqa: E402

UNIT = "poc-supervisor.service"
ENV_FILE = Path("/run/poc-supervisor.env")
RESULTS = Path("/run/poc-host-root/results.jsonl")
"""The records of the scenarios.

The file is OUTSIDE the scratch directory of the workload: a results
file that the workload may write is a results file the workload may
lie in.
"""
SUMMARY = Path("/run/poc-host-root/summary.json")
UNIT_TEMPLATE = HERE / "poc-supervisor.service.in"
UNIT_MARKER = "Installed by the host-root experiment of issue #14"
"""The marker of the unit of this experiment.

The driver writes the unit into the systemd directory of the host,
and a file that is already there may be somebody else's unit.  The
marker is what tells the two apart: a unit that carries it was
installed by this experiment and may be replaced, and a unit that
does not carry it is somebody else's configuration and is left
alone.
"""
UNIT_ISSUE = "https://github.com/gazon1/pgroups/issues/14"
"""The Documentation line of the unit of the experiment.

A unit that was installed by an EARLIER version of the experiment does
not carry the marker of this version, and it is still the unit of the
experiment: the Documentation line is what tells it apart from a unit
of somebody else.  It is compared as a LINE of the unit and not as a
substring anywhere in it: a file that mentions the issue in a comment
of its own is somebody else's file.
"""

STOP_TIMEOUT = 30.0
"""The deadline of the stop of the unit.

    The stop of the unit is a step of the experiment and not a
    courtesy: a unit that is still running after the stop is a unit
    that the next scenario would run on top of, and the experiment
    stops there.  The deadline is what makes the wait bounded.
    """


def _run(argv: list[str], timeout: float = 60.0) -> tuple[int, str, str]:
    """Run a command and say what it said."""

    try:
        done = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, "", str(exc)
    return done.returncode, done.stdout, done.stderr


def unit_install_text(python: str, root: Path) -> str:
    """The unit of the experiment, with its two placeholders filled in."""

    text = UNIT_TEMPLATE.read_text()
    return text.replace("@PYTHON@", python).replace("@ROOT@", str(root))


def unit_is_ours(existing: str) -> bool:
    """Whether the unit that is there belongs to this experiment.

    Two ways, and both are checked as a STRUCTURE of the file and not
    as a substring anywhere in it: the marker of the experiment, or
    the Documentation line that names the issue of the experiment.
    """

    if UNIT_MARKER in existing:
        return True
    for line in existing.splitlines():
        name, _, value = line.partition("=")
        if name.strip() == "Documentation":
            return value.strip() == UNIT_ISSUE
    return False


def unit_may_be_replaced(existing: str, text: str) -> bool:
    """Whether the unit that is there may be replaced by ours.

    The unit of the experiment may be written over a unit that this
    experiment wrote before, and over a unit that says the same thing.
    It may NOT be written over a unit that is somebody else's
    configuration: a measurement is not a licence to destroy the
    systemd directory of the host.
    """

    return existing == text or unit_is_ours(existing)


def install_unit(python: str, root: Path) -> str:
    """Install the unit of the experiment, and say where it is.

    The unit is the boundary the experiment measures, so it is written
    down: Delegate=yes (the subtree is delegated to the supervisor),
    KillMode=control-group (the policy that answers "who cleans up"),
    and no User= (the unit runs as root, and systemd must not chown the
    delegated subtree to somebody else).
    """

    text = unit_install_text(python, root)
    target = Path("/etc/systemd/system") / UNIT
    if target.is_symlink():
        # A symlink at the path of the unit would send the write
        # somewhere else, and the unit of the experiment is a file of
        # its own.
        raise SystemExit(f"the unit {target} is a symlink: it was NOT overwritten")
    if target.exists():
        existing = target.read_text()
        if not unit_may_be_replaced(existing, text):
            # The unit of the experiment is the unit of the
            # experiment: a file that is NOT ours is somebody else's
            # configuration, and a measurement may not destroy it.
            raise SystemExit(
                f"the unit {target} exists and was not installed by this experiment: "
                "it was NOT overwritten"
            )
    # The unit is written through a temporary file and MOVED into
    # place: a write that is interrupted leaves the unit of the host
    # as it was, and a half-written unit is not a unit.
    temporary = target.with_name(f"{target.name}.poc-tmp")
    temporary.write_text(text)
    os.chmod(temporary, 0o644)
    os.replace(temporary, target)
    code, _, err = _run(["systemctl", "daemon-reload"])
    if code != 0:
        raise SystemExit(f"the unit could not be installed: {err}")
    return str(target)


def write_env(scenario: str, uid: int, gid: int, fault: str = "") -> None:
    """Write the environment of the unit, and say what it says.

    The file is written THROUGH a temporary file and moved into place,
    so that the unit never reads half of it, and it belongs to root
    alone: the environment of the unit names the identity the
    workload runs as, and a file that anybody may write is a file
    anybody may change.
    """

    ENV_FILE.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        f"POC_SCENARIO={scenario}",
        f"POC_RESULTS={RESULTS}",
        f"POC_UNIT={UNIT}",
        f"POC_WORKLOAD_UID={uid}",
        f"POC_WORKLOAD_GID={gid}",
    ]
    if fault:
        lines.append(f"POC_FAULT={fault}")
    temporary = ENV_FILE.with_name(f"{ENV_FILE.name}.tmp")
    temporary.write_text("\n".join(lines) + "\n")
    os.chmod(temporary, 0o600)
    temporary.replace(ENV_FILE)


def unit_invocation() -> str:
    """The invocation id of the unit, as systemd names it.

    The id is NEW on every start of the unit, and it is what says
    that the state below belongs to the run that was just started and
    not to the run before it.  A driver that reported the state of an
    earlier run would be reporting a stale measurement, and the
    marker is what makes that visible.
    """

    code, out, _ = _run(["systemctl", "show", UNIT, "-pInvocationID"])
    if code != 0:
        return ""
    return out.strip().partition("=")[2]


def wait_for_the_unit(timeout: float = 120.0) -> dict[str, str]:
    """Wait for the unit to stop, and say how it stopped."""

    deadline = time.monotonic() + timeout
    last: dict[str, str] = {}
    while time.monotonic() < deadline:
        code, out, _ = _run(
            [
                "systemctl",
                "show",
                UNIT,
                "-pActiveState",
                "-pSubState",
                "-pResult",
                "-pExecMainCode",
                "-pExecMainStatus",
                "-pControlGroup",
            ]
        )
        if code == 0:
            last = {}
            for line in out.splitlines():
                name, _, value = line.partition("=")
                if name:
                    last[name] = value
            if last.get("ActiveState") in ("inactive", "failed"):
                return last
        time.sleep(0.2)
    # The unit did not stop in time: the answer below is the state of
    # the unit as it was LAST seen, and it is said to be that.
    last["timeout"] = True
    return last


def unit_active_state() -> dict[str, object]:
    """The ActiveState of the unit, and what the manager said about it.

    The answer of the manager is an ANSWER or it is NOTHING: a
    systemctl that failed, that said nothing, or that said a state
    this driver does not know, is NOT a unit that is stopped.  It is a
    unit whose state could not be established, and the experiment
    refuses to call that a clean shutdown.

    The exit code of the command and the text of its error are part of
    the answer: a reader that wants to know WHY the state is unknown
    finds it here.
    """

    code, out, err = _run(["systemctl", "show", UNIT, "-p", "ActiveState", "-p", "SubState"])
    values: dict[str, str] = {}
    for line in out.splitlines():
        name, _, value = line.partition("=")
        if name.strip():
            values[name.strip()] = value.strip()
    state = values.get("ActiveState", "")
    sub = values.get("SubState", "")
    if code != 0 or not state:
        # The manager could not be asked, or it said nothing: the
        # state is UNKNOWN, and an unknown is never a unit that is
        # stopped.
        verdict = "unknown"
    elif state in ("active", "activating", "deactivating", "reloading"):
        verdict = "running"
    elif state == "inactive":
        verdict = "stopped"
    elif state == "failed":
        # A unit that failed is not running, and the substate says
        # whether something of it is still there.  Only the substates
        # that are KNOWN to be final say that: an empty substate, or
        # one this driver does not know, is an unknown state, and an
        # unknown state is never a unit that is stopped.
        if sub == "failed":
            verdict = "stopped"
        elif sub in ("running", "auto-restart"):
            verdict = "running"
        else:
            verdict = "unknown"
    else:
        verdict = "unknown"
    return {
        "exit_code": code,
        "stderr": err.strip(),
        "active_state": state,
        "sub_state": sub,
        "verdict": verdict,
    }


def stop_the_unit(timeout: float | None = None) -> dict[str, object]:
    """Stop the unit of the experiment, and prove that it is stopped.

    A unit that is still active after the stop is a unit that the NEXT
    scenario would run on top of, and a scenario that runs on top of
    a running unit measures a host that nobody described.  The stop is
    therefore a step of the experiment and not a courtesy: it is
    waited out with a deadline, and a unit that did not stop is a
    failure that ends the experiment.
    """

    timeout = STOP_TIMEOUT if timeout is None else timeout
    code, _, err = _run(["systemctl", "stop", UNIT])
    deadline = time.monotonic() + timeout
    state: dict[str, object] = {}
    while time.monotonic() < deadline:
        # The state is READ, and the reading is the one implementation
        # that knows the difference between a unit that is stopped and
        # a unit whose state could not be established: an unknown is
        # not a stopped unit, and the stop is not proven without it.
        state = unit_active_state()
        if state["verdict"] == "stopped":
            return {
                "stopped": True,
                "stop_exit_code": code,
                "stop_error": err.strip(),
                "unit": state,
            }
        time.sleep(0.2)
    return {
        "stopped": False,
        "stop_exit_code": code,
        "stop_error": err.strip(),
        "unit": state,
        "reason": (
            "the unit did not stop in time, or its state could not be established: "
            f"{state.get('verdict')}"
        ),
    }


def read_records() -> list[dict[str, object]]:
    """The records the scenarios wrote, one JSON object per line."""

    if not RESULTS.exists():
        return []
    found = []
    for line in RESULTS.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            found.append(json.loads(line))
        except ValueError:
            continue
    return found


def last_record(scenario: str) -> dict[str, object] | None:
    """The last record of a scenario."""

    for record in reversed(read_records()):
        if record.get("scenario") == scenario:
            return record
    return None


def run_scenario(scenario: str, uid: int, gid: int, fault: str = "") -> dict[str, object]:
    """Run one scenario in its own start of the unit.

    The unit is a TRANSACTION: it is started, it is measured, and it
    is stopped and PROVEN to be stopped before anything else happens.
    A unit that could not be started, or that could not be stopped,
    is a unit whose state is unknown, and the experiment stops there:
    the next scenario would otherwise run on top of a unit that is
    still there.
    """

    RESULTS.parent.mkdir(parents=True, exist_ok=True)
    RESULTS.write_text("")
    write_env(scenario, uid, gid, fault)
    before = unit_invocation()
    code, _, err = _run(["systemctl", "reset-failed", UNIT])
    reset = {"exit_code": code, "error": err.strip()}
    code, _, err = _run(["systemctl", "start", UNIT])
    if code != 0:
        # The unit did not start, and a unit that did not start may
        # still be RUNNING: the state of the unit is asked, and the
        # unit is stopped and verified before the next scenario is
        # allowed to begin.
        recovery = stop_the_unit()
        record = {
            "scenario": scenario,
            "state": "FAILED",
            "error": f"the unit did not start: {err}",
            "reset_failed": reset,
            "unit_recovery": recovery,
        }
        if not recovery.get("stopped"):
            record["abort"] = True
            record["error"] = (
                f"{record['error']}; the unit could not be stopped: {recovery.get('reason')}"
            )
        return record
    # The name is not the one of the function above on purpose: a local
    # that has the name of a function is a local that hides it, and a
    # reader that cannot tell them apart is a reader that is wrong
    # about one of them.
    state = wait_for_the_unit()
    after = unit_invocation()
    # The unit is stopped and verified here as well: the scenario
    # measured what it measured, and the unit that measured it is
    # gone before the next one begins.
    recovery = stop_the_unit()
    if before and before == after:
        # The unit did not run: the state below belongs to an EARLIER
        # run, and reporting it as the result of this one would be a
        # stale measurement.
        stale = {
            "scenario": scenario,
            "state": "FAILED",
            "error": "the unit did not run in this invocation: its state is stale",
            "unit": state,
            "reset_failed": reset,
            "unit_recovery": recovery,
        }
        if not recovery.get("stopped"):
            stale["abort"] = True
        return stale
    if state.get("timeout"):
        stalled = {
            "scenario": scenario,
            "state": "FAILED",
            "error": "the unit did not stop in time",
            "unit": state,
            "reset_failed": reset,
            "unit_recovery": recovery,
        }
        if not recovery.get("stopped"):
            stalled["abort"] = True
        return stalled
    record = last_record(scenario)
    if record is None:
        failed = {
            "scenario": scenario,
            "state": "FAILED",
            "error": "the unit wrote no record",
            "unit": state,
            "reset_failed": reset,
            "unit_recovery": recovery,
        }
        if not recovery.get("stopped"):
            failed["abort"] = True
        return failed
    record = dict(record)
    record["unit"] = state
    record["reset_failed"] = reset
    record["unit_recovery"] = recovery
    if not recovery.get("stopped"):
        # The unit is still there: the record of the scenario is
        # there, but the experiment does not go on, because the next
        # scenario would run on top of this one.
        record["state"] = "FAILED"
        record["abort"] = True
        problems = list(record.get("problems") or [])
        problems.append(f"the unit was not stopped: {recovery.get('reason')}")
        record["problems"] = problems
    return record


def unit_control_group() -> str:
    """The cgroup of the unit, as systemd names it."""

    code, out, _ = _run(["systemctl", "show", UNIT, "-pControlGroup"])
    if code != 0:
        return ""
    return out.strip().partition("=")[2]


def process_state(pid: int) -> str:
    """The state of a process: "alive", "zombie", "gone" or "unknown".

    A reading that FAILS is not a reading: an unreadable /proc says
    nothing about the process, and a crash scenario that takes an
    unreadable file for a dead process would call a failure a
    success.  A CORPSE is not gone either: a zombie is still a task
    of its cgroup until somebody reaps it, and the crash of the
    supervisor is not the death of the workload until the corpse is
    gone.  The four states are kept apart, and only a vanished entry
    is "gone".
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


def alive(pid: int) -> bool:
    """Whether a process is still there: alive, or not known to be gone."""

    return process_state(pid) == "alive"


def _child_cgroups(boundary: Path | None) -> list[str]:
    """The cgroups under the boundary: the directories, not the files.

    A cgroup directory holds control files that are not cgroups; only
    the directories are cgroups of their own.
    """

    if boundary is None or not boundary.is_dir():
        return []
    return sorted(path.name for path in boundary.iterdir() if path.is_dir())


def _child_membership(boundary: Path | None) -> tuple[dict[str, list[str]], list[str]]:
    """The MEMBERS of every child cgroup under the boundary.

    The names of the cgroups do not say who is in them: systemd could
    move a process into a cgroup that was there before, and the
    listing of the names would not change at all.  The membership is
    read out of the cgroup.procs of every child cgroup, so that the
    claim "systemd did not touch the subtree of the supervisor" is a
    claim about the processes and not about the names.

    A listing that FAILED is not an empty listing: an empty list of
    members is a claim about the cgroup, and a claim that could not be
    made is not a claim.  The cgroups whose membership could not be
    read are named apart, and the crash measurement refuses to draw a
    conclusion while one of them is unknown.
    """

    found: dict[str, list[str]] = {}
    unreadable: list[str] = []
    if boundary is None or not boundary.is_dir():
        return found, unreadable
    for path in sorted(boundary.iterdir()):
        if not path.is_dir():
            continue
        try:
            members = path.joinpath("cgroup.procs").read_text().split()
        except FileNotFoundError:
            # The cgroup is GONE: a removed cgroup has no members,
            # and that is not a failure of the reading.
            members = []
        except OSError:
            members = []
            unreadable.append(path.name)
        found[path.name] = members
    return found, unreadable


def crash_scenario(uid: int, gid: int) -> dict[str, object]:
    """Kill the supervisor while the workload runs, and watch the unit.

    The question is not what systemd is documented to do: it is what
    systemd DOES here, with the policy this unit has.  The workload is
    left behind on purpose, the supervisor is killed the hard way, and
    the driver watches what is left of the workload and what systemd
    says about it.
    """

    RESULTS.parent.mkdir(parents=True, exist_ok=True)
    RESULTS.write_text("")
    write_env("hold", uid, gid)
    before = unit_invocation()
    code, _, err = _run(["systemctl", "reset-failed", UNIT])
    reset = {"exit_code": code, "error": err.strip()}
    code, _, err = _run(["systemctl", "start", UNIT])
    if code != 0:
        # A unit that did not start may still be running: its state
        # is asked, and it is stopped and verified before anything
        # else happens.
        recovery = stop_the_unit()
        failed = {
            "state": "FAILED",
            "error": f"the unit did not start: {err}",
            "unit_recovery": recovery,
        }
        if not recovery.get("stopped"):
            failed["abort"] = True
        return failed

    deadline = time.monotonic() + 60.0
    record = None
    while time.monotonic() < deadline:
        record = last_record("hold")
        if record is not None:
            break
        time.sleep(0.2)
    if record is None:
        recovery = stop_the_unit()
        failed = {
            "state": "FAILED",
            "error": "the workload was never launched",
            "unit_recovery": recovery,
        }
        if not recovery.get("stopped"):
            failed["abort"] = True
        return failed
    if before and before == unit_invocation():
        recovery = stop_the_unit()
        failed = {
            "state": "FAILED",
            "error": "the unit did not run in this invocation",
            "unit_recovery": recovery,
        }
        if not recovery.get("stopped"):
            failed["abort"] = True
        return failed

    launch = record.get("launch") or {}
    pid = int(launch.get("pid") or 0)
    control = unit_control_group()
    boundary = host.mount_point() / control.lstrip("/") if control else None

    # systemd must NOT touch the subtree the supervisor created while
    # the supervisor is alive: the two managers are apart.
    child_cgroups = _child_cgroups(boundary)
    members_before, unreadable_before = _child_membership(boundary)
    time.sleep(2.0)
    child_cgroups_after = _child_cgroups(boundary)
    members_after, unreadable_after = _child_membership(boundary)

    # The membership is a CLAIM about the processes, and a claim that
    # is read twice is a claim that may be COMPARED: the two managers
    # are apart only if nothing moved while the supervisor was alive.
    # The names of the cgroups are not the claim - a manager may
    # move a process into a cgroup that was already there.
    membership_stable = members_before == members_after and child_cgroups == child_cgroups_after
    members_seen = sorted({member for members in members_before.values() for member in members})
    # And the workload itself has to be one of the members: a subtree
    # that holds nobody is not a subtree the workload was in.
    workload_in_cgroup = str(pid) in members_seen

    code, _, err = _run(["systemctl", "kill", "--kill-whom=main", "-s", "SIGKILL", UNIT])
    killed = code == 0
    time.sleep(3.0)

    state = wait_for_the_unit(timeout=30.0)
    cgroups_after_kill = _child_cgroups(boundary)
    workload_state = process_state(pid)
    workload_alive = workload_state == "alive"
    # The unit has to be DONE: a unit that did not stop in time, or a
    # unit that is still active, is a cleanup that has not happened,
    # whatever the state of the workload says.
    unit_stopped = (
        bool(state)
        and not state.get("timeout")
        and state.get("ActiveState") in ("inactive", "failed")
    )
    # EVERY process of the workload is looked at, and not only its
    # leader: a descendant that outlived the leader is a process that
    # the cleanup of the unit did not cover.
    survivors = {}
    for member in members_seen:
        member_state = process_state(int(member))
        if member_state != "gone":
            survivors[member] = member_state

    # A corpse is not gone: the workload may be a zombie for a moment
    # before whoever owns it reaps it, and a crash that reports the
    # death of a corpse that is still a task has measured nothing.  The
    # state is looked at until the entry is gone - and the verdict
    # below needs the answer.
    zombie_deadline = time.monotonic() + 20.0
    while workload_state == "zombie" and time.monotonic() < zombie_deadline:
        time.sleep(0.25)
        workload_state = process_state(pid)

    # The cgroups of the supervisor are not removed by the supervisor:
    # the supervisor is gone, and it removed nothing.  The manager
    # removes them, and the removal is not instantaneous, so the state
    # is looked at until it settles.
    # The manager removes the cgroups of the supervisor, and the
    # removal is not instantaneous: the state is looked at until it
    # settles, and the verdict below needs the answer.
    deadline = time.monotonic() + 20.0
    cgroups_final = _child_cgroups(boundary)
    while cgroups_final and time.monotonic() < deadline:
        time.sleep(0.5)
        cgroups_final = _child_cgroups(boundary)

    code, journal, _ = _run(["journalctl", "-u", UNIT, "-n", "60", "--no-pager"])
    # The unit is stopped and verified at the end as well: the crash
    # scenario leaves a unit that was killed, and a unit that is still
    # there is a unit the next step would run on top of.
    recovery = stop_the_unit()
    if not killed:
        owner = "NOT MEASURED: the supervisor was not killed"
    elif survivors:
        owner = (
            "NOT MEASURED: the supervisor was killed, the leader of the workload "
            f"is gone, but these processes of the workload survived: {survivors}"
        )
    elif workload_state == "gone":
        owner = (
            "the manager of the unit (systemd), under the KillMode=control-group "
            "of the unit: the supervisor was SIGKILLed, it cleaned up nothing, and "
            "the workload died anyway"
        )
    elif workload_state == "unknown":
        owner = (
            "NOT MEASURED: the supervisor was killed, but the state of the workload "
            "could not be read, so nobody may say who cleaned up after it"
        )
    elif workload_state == "zombie":
        owner = (
            "NOT MEASURED: the supervisor was killed and the workload is a corpse "
            "that nobody reaped, so the death of the workload is not a fact yet"
        )
    else:
        owner = (
            "NOT MEASURED: the supervisor was killed and the workload was still "
            "alive, so nobody cleaned up after it"
        )
    # The state is a CONCLUSION: the crash is only what it says when
    # the supervisor was killed AND the workload died with it.  A
    # crash that left a workload behind is a FAILED crash, and it
    # says so in the state and not only in the prose.
    # The verdict is a conclusion out of three facts: the supervisor
    # was killed, the workload is GONE (and not merely "not known to
    # be alive"), and the manager removed the cgroups that were left.
    # An unreadable /proc is UNKNOWN, and an unknown is a failure.
    # The verdict is a conclusion out of three facts: the supervisor
    # was killed, the workload is GONE (and not merely "not known to
    # be alive"), and the manager removed the cgroups that were left.
    # An unreadable /proc is UNKNOWN, and an unknown is a failure.
    # A membership that could not be read is UNKNOWN as well.
    verdict = (
        "OK"
        if killed
        and workload_state == "gone"
        and not cgroups_final
        and not unreadable_before
        and not unreadable_after
        and membership_stable
        and workload_in_cgroup
        and not survivors
        and unit_stopped
        and recovery.get("stopped")
        else "FAILED"
    )
    result = {
        "state": verdict,
        "workload_pid": pid,
        "supervisor_killed": killed,
        "kill_error": err,
        "child_cgroups_before": child_cgroups,
        "child_cgroups_after_wait": child_cgroups_after,
        "child_cgroup_members_before": members_before,
        "child_cgroup_members_after_wait": members_after,
        "child_cgroup_members_unreadable_before": unreadable_before,
        "child_cgroup_members_unreadable_after_wait": unreadable_after,
        "child_cgroups_after_kill": cgroups_after_kill,
        "child_cgroups_final": cgroups_final,
        "membership_stable": membership_stable,
        "workload_members_before": members_seen,
        "workload_in_cgroup": workload_in_cgroup,
        "workload_survivors_after_kill": survivors,
        "unit_stopped": unit_stopped,
        "workload_alive_after_kill": workload_alive,
        "workload_state_after_kill": workload_state,
        "cleanup_owner": owner,
        "unit_recovery": recovery,
        "reset_failed": reset,
        "unit": state,
        "journal": journal.strip().splitlines()[-25:],
        "control_group": control,
    }
    if not recovery.get("stopped"):
        # The unit is still there: the experiment does not go on, and
        # the record says why.
        result["abort"] = True
    return result


def write_summary(path: str, summary: dict[str, object]) -> None:
    """Write the summary, and say it on the standard output.

    The place the summary is written to is made first: a summary that
    cannot be written is a measurement that is lost.
    """

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(summary, indent=2, sort_keys=True, default=str)
    target.write_text(text)
    print(text)


def main(argv: list[str]) -> int:
    """Run the whole experiment, and write down what it found."""

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uid", type=int, required=True, help="the uid of the workload")
    parser.add_argument("--gid", type=int, required=True, help="the gid of the workload")
    # There is NO --unit argument, and that is deliberate: the unit
    # is part of the experiment - the unit file of the repository
    # names it, the README documents it, and the measurement of the
    # crash is a measurement of ITS policy.  An argument that was
    # parsed and then ignored would let a caller believe that the
    # measurement was taken of a unit of their own choosing.
    parser.add_argument("--summary", default=str(SUMMARY))
    parser.add_argument("--skip-crash", action="store_true")
    parser.add_argument("--skip-faults", action="store_true")
    args = parser.parse_args(argv)

    summary: dict[str, object] = {
        "workload_identity": {"uid": args.uid, "gid": args.gid},
    }
    records: dict[str, object] = {}

    # The prerequisites are measured from INSIDE the unit, by the
    # supervisor itself.  The delegation is a property of the subtree
    # of the unit, and the driver is not in that subtree: a driver that
    # asked about its own cgroup would be asking about the wrong
    # cgroup.  The host scenario asks the questions and launches
    # nothing.
    host_record = run_scenario("host", args.uid, args.gid)
    records["host"] = host_record
    absent = [str(problem) for problem in (host_record.get("absent") or [])]
    broken = [str(problem) for problem in (host_record.get("broken") or [])]
    problems = absent + broken
    if host_record.get("state") != "OK" and not problems:
        broken = ["the host scenario did not pass: see the record of the scenario"]
        problems = list(broken)
    summary["host"] = dict(host_record.get("facts") or {})
    summary["absent"] = absent
    summary["broken"] = broken
    summary["problems"] = problems
    if problems:
        # The host cannot run the experiment: the reasons are the
        # result, and the experiment stops here.
        summary["scenarios"] = records
        write_summary(args.summary, summary)
        return 1

    # The scenarios run one after the other, and the next one does not
    # begin while the state of the previous one is unknown: a scenario
    # that could not stop its unit ABORTS the experiment, because the
    # next scenario would run on top of a unit that is still there.
    aborted = ""
    for scenario in ("credentials", "migration", "descendants", "privilege", "stop"):
        records[scenario] = run_scenario(scenario, args.uid, args.gid)
        if records[scenario].get("abort"):
            aborted = scenario
            break
    summary["scenarios"] = records

    if not args.skip_crash and not aborted:
        summary["crash"] = crash_scenario(args.uid, args.gid)
        if isinstance(summary["crash"], dict) and summary["crash"].get("abort"):
            # The crash scenario left a unit whose state could not be
            # confirmed: the faults would run on top of it.
            aborted = "crash"
    if not args.skip_faults and not aborted:
        faults: dict[str, object] = {}
        for point in FAULT_POINTS:
            faults[point] = run_scenario("credentials", args.uid, args.gid, fault=point)
            if faults[point].get("abort"):
                aborted = f"fault:{point}"
                break
        summary["faults"] = faults
    if aborted:
        # The experiment stopped in the middle, and the summary says
        # where: a summary that looked complete would be a claim
        # about measurements that were not taken.
        summary["aborted"] = aborted
        summary["aborted_reason"] = (
            f"the scenario {aborted} left the unit in a state that could not be "
            "confirmed: the experiment stopped there"
        )

    # The unit of the experiment is stopped at the end, and a unit
    # that is still RUNNING when the experiment is over is a unit the
    # experiment left behind.  The state of the unit is asked of the
    # manager, and not of the exit code of the stop alone.
    stop_code, _, stop_error = _run(["systemctl", "stop", UNIT])
    # The reset of the failed state answers "not loaded" on this host
    # even for a unit that is installed and loaded, so its answer is
    # not read as a failure of the experiment.
    _run(["systemctl", "reset-failed", UNIT])
    # The state of the unit is asked of the manager, and the answer is
    # READ: a manager that could not be asked, or that said nothing,
    # has NOT said that the unit is stopped.  An unknown state is a
    # failed shutdown and not a clean one.
    shutdown = unit_active_state()
    shutdown_proven = shutdown["verdict"] == "stopped"
    summary["unit_shutdown"] = {
        "stop_exit": stop_code,
        "stop_error": stop_error.strip(),
        "active_state": shutdown["active_state"],
        "sub_state": shutdown["sub_state"],
        "exit_code": shutdown["exit_code"],
        "stderr": shutdown["stderr"],
        "verdict": shutdown["verdict"],
        "proven": shutdown_proven,
    }

    # The state of the WHOLE experiment is the state of its parts: a
    # scenario that failed is a failed experiment, and the exit code
    # says so.  The faults are NOT failures of the experiment: they
    # are the failures it asked for, and they are expected to fail.
    states = {name: str(record.get("state")) for name, record in records.items()}
    if "crash" in summary:
        states["crash"] = str(summary["crash"].get("state"))
    # The shutdown of the unit is a part of the experiment as well: a
    # unit that is still running when the experiment is over is a unit
    # the experiment left behind.
    states["shutdown"] = "OK" if shutdown_proven else "FAILED"
    summary["states"] = states
    failed = sorted(name for name, state in states.items() if state != "OK")

    write_summary(args.summary, summary)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
