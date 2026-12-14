"""The proofs of the experiment, as tests.

Every test runs ONE scenario and reads the one line of JSON it prints.  The
scenario says what the kernel did; the test says what it means.  The two are
apart on purpose: a scenario that says "it works" is a scenario that cannot
be wrong.

The tests SKIP, with a reason, on a host that cannot do the experiment: no
user namespace, no layers, no seccomp.  They never skip on a host that CAN
do it and does not - that is a failure, and it is the whole point.  A
scenario that says "unsupported" is a skip; a scenario that fails for any
other reason is a failure.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import typing
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

ROOT = HERE.parents[1]
DOCS = ROOT / "docs"

import layers  # noqa: E402
import linux  # noqa: E402
import process_identity  # noqa: E402
import results  # noqa: E402
import runner as runner_module  # noqa: E402
import scenarios  # noqa: E402

TIMEOUT = 120

HOST_ONLY = """This experiment needs unprivileged user namespaces.

On a host without them it measures nothing, and the two prior experiments
of this repository (#7, #14) already need a real host for their own
measurements.  Run it on a host that gives them - every Fedora, Ubuntu and
Debian host of recent years does, unless the sysctl was turned off."""


def _required() -> bool:
    value = __import__("os").environ.get("NAMESPACE_EXPERIMENT_REQUIRED", "")
    return value.lower() in {"1", "true", "yes", "required"}


def _parity_required() -> bool:
    value = os.environ.get("NAMESPACE_PARITY_REQUIRED", "")
    return value.lower() in {"1", "true", "yes", "required"} or _required()


def _skip_or_fail(reason: str, *, unsupported: bool = False) -> None:
    """Skip only for a confirmed unsupported host in non-required local mode."""
    if _required():
        pytest.fail(reason)
    if unsupported:
        pytest.skip(reason)
    pytest.fail(reason)


def _skip_not_tested(reason: str) -> None:
    """A missing prerequisite is visible locally and fatal in required mode."""

    if _required():
        pytest.fail(f"not-tested in required mode: {reason}")
    pytest.skip(f"not-tested: {reason}")


def _finish_harness_run(
    proc: subprocess.Popen[str], token: str, scratch_base: Path, name: str
) -> list[str]:
    """The cleanup of one harness run, and the failures it could not hide.

    Every failure is RETURNED and never raised: a cleanup failure is a fact
    about the cleanup, and it must not replace the reason of the scenario.
    The cleanup is only PROVEN by a complete scan that found no survivor.
    """

    failures: list[str] = []
    if proc.poll() is None:
        _cleanup_session(proc.pid, token)
        with contextlib.suppress(Exception):
            proc.communicate(timeout=5)
    scan = _scan_session(proc.pid, token)
    if not scan["complete"]:
        failures.append(
            f"the final process scan of scenario {name!r} was incomplete: {scan['errors']}; "
            f"the absence of leftover processes is not proven, and the scratch base "
            f"{scratch_base} was kept for the inspection"
        )
        return failures
    if scan["survivors"]:
        cleanup = _cleanup_session(proc.pid, token)
        if not cleanup["proven"]:
            failures.append(
                f"scenario {name!r} left active processes: {cleanup['after']['survivors']} "
                f"(the cleanup was not proven: {cleanup['errors']}); the scratch base "
                f"{scratch_base} was kept for the inspection"
            )
            return failures
    # The absence of the processes of the run is PROVEN, and only now the
    # scratch of the run may go away.
    cleanup_error = linux.remove_tree(scratch_base)
    if cleanup_error:
        failures.append(cleanup_error)
    return failures


def _report_cleanup_failures(failures: list[str], primary: BaseException | None) -> None:
    """The failures of a cleanup, beside the error that caused them.

    Both reasons are kept: the original error travels as the exception, and
    the cleanup failure is a NOTE of it.  Without an original error the
    cleanup failure is the failure of the run.
    """

    if not failures:
        return
    message = "; ".join(failures)
    if primary is not None:
        primary.add_note(message)
        print(message, file=sys.stderr)
        return
    pytest.fail(message)


def _assert_no_leftovers(
    name: str, pgid: int, token: str, scan: dict[str, object], stderr: str
) -> None:
    """A run that ended normally is clean only when a scan proves it.

    A scan that could not read everything it walked does NOT prove the
    absence of a survivor, and an unproven absence is not a pass: the run
    fails instead of returning its record.
    """

    if not scan["complete"]:
        pytest.fail(
            f"scenario {name!r} left the process scan INCOMPLETE: {scan['errors']}; "
            "the absence of leftover processes is not proven\n"
            f"stderr:\n{stderr}"
        )
    if scan["survivors"]:
        cleanup = _cleanup_session(pgid, token)
        pytest.fail(
            f"scenario {name!r} left active processes after normal completion: "
            f"before={cleanup['before']['survivors']} "
            f"after={cleanup['after']['survivors']} "
            f"cleanup_proven={cleanup['proven']}\nstderr:\n{stderr}"
        )


def _run(name: str, *, env: dict[str, str] | None = None) -> dict:
    """Run one scenario and return its record.

    Classification contract:
    - confirmed unsupported (exit code UNSUPPORTED_EXIT + record.unsupported)
      -> skip in local mode, fail in required CI
    - not-tested -> visible local skip, failure in required mode
    - malformed / timeout / crash / missing report / broken -> failure
    """

    run_env = __import__("os").environ.copy()
    if env:
        run_env.update(env)

    scratch_base = Path(tempfile.mkdtemp(prefix=f"poc-ns-run-{name}-"))
    run_env["POC_NS_SCRATCH_BASE"] = str(scratch_base)
    run_env["POC_NS_RUN_TOKEN"] = str(scratch_base)
    proc = subprocess.Popen(
        [sys.executable, "-I", str(HERE / "scenarios.py"), name],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
        env=run_env,
    )
    stdout = stderr = ""
    try:
        try:
            stdout, stderr = proc.communicate(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            # Bounded cleanup of processes that carry BOTH this harness's PGID
            # and its unique environment token.  Every signal still goes to a
            # verified (pid,starttime) through a pidfd.
            cleanup = _cleanup_session(proc.pid, run_env["POC_NS_RUN_TOKEN"])
            with contextlib.suppress(Exception):
                stdout, stderr = proc.communicate(timeout=5)
            # The scratch base of the run goes away only when the absence of
            # the processes of the run is proven by a complete scan.
            if cleanup["proven"]:
                linux.remove_tree(scratch_base)
            pytest.fail(
                f"scenario {name!r} timed out after {TIMEOUT}s and was killed; "
                f"survivors_before_cleanup={cleanup['before']['survivors']} "
                f"survivors_after_cleanup={cleanup['after']['survivors']} "
                f"cleanup_proven={cleanup['proven']} "
                f"scratch_base={scratch_base}\nstdout:\n{stdout}\nstderr:\n{stderr}"
            )

        lines = [line for line in stdout.splitlines() if line.strip()]
        if not lines:
            detail = (stderr or "").strip()
            _skip_or_fail(
                f"scenario {name!r} produced no record (exit {proc.returncode}): {detail}",
                unsupported=False,
            )
        try:
            record = json.loads(lines[-1])
        except ValueError:
            pytest.fail(f"scenario {name!r} emitted non-JSON: {lines[-1]!r}\nstderr:\n{stderr}")
        if not isinstance(record, dict):
            pytest.fail(f"scenario {name!r} emitted non-object JSON: {record!r}")

        state = record.get("state")
        unsupported_reason = record.get("unsupported")
        if proc.returncode == scenarios.UNSUPPORTED_EXIT and unsupported_reason:
            _skip_or_fail(
                f"scenario {name!r} unsupported: {unsupported_reason}\n\n{HOST_ONLY}",
                unsupported=True,
            )
        if state == "unsupported" and unsupported_reason:
            _skip_or_fail(
                f"scenario {name!r} unsupported: {unsupported_reason}\n\n{HOST_ONLY}",
                unsupported=True,
            )
        if state == "not-tested":
            _skip_not_tested(record.get("reason") or f"scenario {name!r} was not tested")
        if state == "failed":
            pytest.fail(
                f"scenario {name!r} returned {state}: {record.get('reason') or record}\n"
                f"stderr:\n{stderr}"
            )
        if proc.returncode != 0:
            pytest.fail(
                f"scenario {name!r} failed ({proc.returncode}): "
                f"{record.get('broken') or record}\nstderr:\n{stderr}"
            )
        scan = _scan_session(proc.pid, run_env["POC_NS_RUN_TOKEN"])
        _assert_no_leftovers(name, proc.pid, run_env["POC_NS_RUN_TOKEN"], scan, stderr)
        return record
    finally:
        # The scenario owns its own scratch cleanup; the harness removes the
        # per-run base only after the scenario process is gone.
        _report_cleanup_failures(
            _finish_harness_run(proc, run_env["POC_NS_RUN_TOKEN"], scratch_base, name),
            sys.exc_info()[1],
        )


def _read_proc_text(path: Path) -> str:
    """Read a text file of /proc.  The seam the tests fake."""

    return path.read_text()


def _read_proc_bytes(path: Path) -> bytes:
    """Read a binary file of /proc.  The seam the tests fake."""

    return path.read_bytes()


def _scan_session(
    pgid: int,
    token: str,
    *,
    root: Path = Path("/proc"),
    include_zombies: bool = False,
) -> dict[str, object]:
    """The processes of one harness session, and how sure the scan is.

    The contract of the scan:

    - the STAT is read and parsed FIRST, and its PGID decides whether the
      process belongs to the session at all: the ENVIRONMENT of a process of
      another group is never read, because it is not evidence about us;
    - a process that ended while the scan walked /proc (ENOENT) is a RACE of
      the scan and not a survivor;
    - any other read error, and a stat that cannot be parsed, make the scan
      INCOMPLETE: an incomplete scan cannot prove the absence of a survivor,
      and it is never an empty list of survivors;
    - a survivor carries its stable identity: the pid and the start time.
    """

    survivors: list[dict[str, object]] = []
    errors: list[dict[str, object]] = []
    scanned = 0
    wanted = token.encode()
    try:
        entries = sorted(root.iterdir())
    except OSError as exc:
        return {
            "survivors": [],
            "complete": False,
            "errors": [{"what": "proc", "error": str(exc), "errno": exc.errno}],
            "scanned": 0,
        }
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            stat = _read_proc_text(entry / "stat")
        except FileNotFoundError:
            # The process ended while the scan walked /proc: a race of the
            # scan, and not a survivor.
            continue
        except OSError as exc:
            errors.append({"pid": pid, "what": "stat", "errno": exc.errno, "error": str(exc)})
            continue
        # format: pid (comm) state ppid pgid ...
        parts = stat.rsplit(")", 1)
        fields = parts[1].split() if len(parts) == 2 else []
        if len(fields) < 20:
            errors.append({"pid": pid, "what": "stat", "error": "the stat is not parsable"})
            continue
        try:
            proc_pgid = int(fields[2])
            parent = int(fields[1])
        except ValueError:
            errors.append({"pid": pid, "what": "stat", "error": "the stat has no numeric pgid"})
            continue
        scanned += 1
        if proc_pgid != pgid:
            # The environment of a process of another group is NOT read.
            continue
        state = fields[0]
        if state == "Z" and not include_zombies:
            # A zombie is a process that TERMINATED: it is not an active
            # process of the session, and the kernel does not even let its
            # environment be read any more (EACCES).  Its state is known,
            # so it is not an unknown and not a survivor.
            continue
        try:
            environment = _read_proc_bytes(entry / "environ")
        except FileNotFoundError:
            # The process ended while its environment was read: a race.
            continue
        except OSError as exc:
            errors.append({"pid": pid, "what": "environ", "errno": exc.errno, "error": str(exc)})
            continue
        if wanted not in environment:
            continue
        survivors.append(
            {
                "pid": pid,
                "starttime": fields[19],
                "state": state,
                "ppid": parent,
            }
        )
    return {
        "survivors": survivors,
        "complete": not errors,
        "errors": errors,
        "scanned": scanned,
    }


def _cleanup_session(
    pgid: int,
    token: str,
    *,
    root: Path = Path("/proc"),
    deadline_seconds: float = 10.0,
) -> dict[str, object]:
    """Stop one harness-owned session and return the evidence of the cleanup.

    The cleanup is PROVEN only by a COMPLETE scan that finds no survivor.  A
    signal that could not be sent is not a failure by itself: the scan after
    it decides whether the process is gone.  A scan that is not complete
    proves nothing, and it is never read as an empty list of survivors: an
    incomplete scan BEFORE the signals makes the cleanup unproven as well,
    because the processes it could not read were never even signalled.
    """

    before = _scan_session(pgid, token, root=root)
    signals: list[dict[str, object]] = []
    for identity in before["survivors"]:
        outcome = process_identity.signal_verified(identity, 9)
        signals.append(
            {
                "pid": identity["pid"],
                "sent": bool(outcome.get("sent")),
                "reason": outcome.get("reason"),
            }
        )
    after = before
    deadline = time.monotonic() + deadline_seconds
    deadline_expired = False
    while True:
        after = _scan_session(pgid, token, root=root)
        if after["complete"] and not after["survivors"]:
            break
        if time.monotonic() >= deadline:
            deadline_expired = True
            break
        time.sleep(0.05)
    return {
        "before": before,
        "after": after,
        "signals": signals,
        "complete": after["complete"],
        # The cleanup is proven only by a complete scan that found nothing:
        # an INCOMPLETE scan, either before the signals or after them, proves
        # nothing at all.
        "proven": bool(before["complete"] and after["complete"] and not after["survivors"]),
        "deadline_expired": deadline_expired,
        "errors": list(before["errors"]) + list(after["errors"]),
    }


def _host() -> layers.Host:
    return layers.detect()


def _require_layer(layer: str) -> layers.Answer:
    """Return the measured answer; skip only on confirmed unsupported."""
    try:
        answer = _host().layers[layer]
    except Exception as exc:
        pytest.fail(f"host capability probe for {layer!r} failed: {exc}")
        raise
    if answer.available:
        return answer
    reason = answer.reason or f"this host gives no {layer} namespace"
    if answer.state == "not-tested":
        _skip_not_tested(reason)
    if answer.state != "unsupported":
        pytest.fail(f"capability probe for {layer!r} failed: {reason}")
    if answer.errno is None:
        pytest.fail(f"capability probe for {layer!r} claimed unsupported without errno")
    _skip_or_fail(
        f"this host gives no {layer} namespace: {reason} (errno={answer.errno})\n\n{HOST_ONLY}",
        unsupported=True,
    )
    return answer  # unreachable


def _require_userns() -> layers.Answer:
    return _require_layer("user")


def _needs_userns() -> None:
    _require_userns()


def _needs(layer: str) -> None:
    _require_layer(layer)


# --- The host matrix --------------------------------------------------------


def test_the_host_is_reported_with_what_it_gives() -> None:
    record = _run("host")
    assert record["kernel"]
    assert record["uid"] == __import__("os").getuid()
    # Every layer has an answer, and the answer says whether it is available.
    assert set(record["layers"]) == set(layers.ENTER_ORDER)
    for name, answer in record["layers"].items():
        assert answer["capability"] == name, (name, answer)
        assert answer["state"] in {"supported", "unsupported", "failed", "not-tested"}, name
        assert isinstance(answer["available"], bool), name
        if not answer["available"]:
            assert answer["state"] == "unsupported", (name, answer)
            assert answer["reason"], f"the layer {name} is refused without a reason"
            # The kernel's errno is kept as a NUMBER, not only as prose: a
            # refusal without an errno is a refusal of nothing measurable.
            assert isinstance(answer["errno"], int), (name, answer)
        else:
            assert answer["errno"] is None, (name, answer)


def test_capability_answers_keep_the_four_states_distinct() -> None:
    assert layers.Answer(True, None, "").state == "supported"
    assert layers.Answer(False, errno.EPERM, "denied").state == "unsupported"
    assert layers.Answer(False, errno.EIO, "unexpected").state == "failed"
    assert layers.Answer(False, None, "missing", missing=True).state == "not-tested"


def test_a_layer_is_available_only_if_it_can_really_be_entered() -> None:
    # Public contract only: the host report is a measured claim. Verify it by
    # running the actual single-layer scenario as a separate child workload and
    # observing the namespace identity change in its report.
    record = _run("host")
    assert set(record["layers"]) == set(layers.ENTER_ORDER)
    for name, answer in record["layers"].items():
        if not answer["available"]:
            # Unsupported must be a real refusal, not an inconclusive probe.
            assert answer["errno"] is not None, (name, answer)
            assert answer["reason"], (name, answer)
            continue
        measured = _run(name)
        layers_map = measured.get("layers") or {}
        assert layers_map.get(name, {}).get("changed") is True, (name, measured)
    # The two privilege models are in the record, and the direct one is a
    # subset of the one actually used: a layer that works directly is never
    # reported as unavailable.
    assert set(record["layers_direct"]) == set(layers.ENTER_ORDER)
    assert record["seccomp_state"] in {"supported", "unsupported", "not-tested", "failed"}
    for name, direct in record["layers_direct"].items():
        if direct["available"]:
            assert record["layers"][name]["available"], name


def test_no_new_privs_does_not_by_itself_forbid_a_namespace() -> None:
    # The conditions are stated, not mixed (requirement 2.3): the comparison
    # is between two measurements of the SAME operation under the SAME
    # privilege model -- inside a user namespace, with and without
    # `no_new_privs` set first -- so the only variable is the flag itself.
    # `layers` is the no-flag answer *inside a user namespace* on this host
    # (see host.detect: direct, else inside a userns); `layers_after_no_new_privs`
    # repeats the inside-userns attempt with the flag. A layer available in
    # both is one the flag does not forbid; a layer refused with the flag
    # but available without is the flag forbidding it -- recorded, with its
    # errno, never silently normalised away.
    record = _run("host")
    after = record["layers_after_no_new_privs"]
    assert set(after) == set(layers.ENTER_ORDER) - {"user"}
    for name, answer in after.items():
        assert answer["state"] in {"supported", "unsupported"}, (name, answer)
        expected_userns = (
            not record["layers_direct"][name]["available"] and record["unprivileged_userns"]
        )
        assert answer["inside_userns"] is expected_userns, (name, answer)
        if answer["available"]:
            assert answer["errno"] is None, (name, answer)
        else:
            # A refusal needs the kernel's errno; a probe that crashed has
            # errno None and is inconclusive, not a refusal by the flag.
            assert isinstance(answer["errno"], int), (name, answer)
            assert answer["reason"], (name, answer)
    # The flag's own effect, isolated: where the same inside-userns attempt
    # succeeds without the flag and fails with it, the failure is the
    # flag's doing and must carry its errno. Where it fails both ways, the
    # flag changed nothing measurable and no claim is made.
    for name, answer in after.items():
        plain = record["layers"][name]
        if plain["available"] and not answer["available"]:
            assert isinstance(answer["errno"], int), (name, answer)


# --- The layers, one at a time ---------------------------------------------


def _assert_independent(record: dict, asked: set[str]) -> None:
    """Every layer changed exactly when it was asked to, and no other."""

    assert "scratch_cleanup_error" not in record, record
    capabilities = record["capabilities"]
    assert capabilities["unknown"] == [], capabilities
    assert capabilities["missing_requested"] == [], capabilities
    assert capabilities["undeclared_effective"] == [], capabilities
    assert set(capabilities["effective"]) == asked, capabilities
    for name, answer in record["layers"].items():
        assert answer["asked"] == (name in asked), name
        assert answer["changed"] == (name in asked), (
            f"the layer {name} changed={answer['changed']} but was asked={name in asked}: "
            "a layer was enabled without being asked, or a layer that was asked did not happen"
        )
        assert answer["independent"], name


def test_the_user_namespace_is_one_layer_and_maps_the_caller() -> None:
    _needs_userns()
    record = _run("user")
    _assert_independent(record, {"user"})
    report = record["report"]
    # The caller is uid 0 inside the namespace, and it is the ONLY uid
    # mapped: the identity of the caller is the one mapped.
    assert report["identity"]["uid"][0] == 0
    assert report["identity"]["gid"][0] == 0
    assert report["identity"]["uid_map"] == [f"0 {os.getuid()} 1"], report["identity"]
    assert report["identity"]["gid_map"] == [f"0 {os.getgid()} 1"], report["identity"]
    # The range mapping is a separate prerequisite, and it is said whether
    # the host gives it.
    assert isinstance(record["range_mapping_available"], bool)
    if record["range_mapping_available"]:
        assert record["range"]["identity"]["uid"][0] == 0
    # The OWNERSHIP translates: a file the workload made as uid 0 is owned on
    # the HOST by the uid that 0 is MAPPED to - the caller's - and the check is
    # that equality.  It is NOT "the owner is nonzero": a root caller maps 0 to
    # 0, and the translation is still the right one.
    ownership = record["file_ownership"]
    assert "scratch_cleanup_error" not in ownership, ownership
    assert ownership["reaped"] == {
        "state": "REAPED",
        "exit_code": 0,
        "signal": None,
    }, ownership
    assert ownership["host_sees_uid"] is not None, ownership
    assert ownership["host_sees_uid"] == ownership["host_uid"], ownership
    if ownership["host_uid"] != 0:
        assert ownership["host_sees_uid"] != 0, ownership
    # The ORDER of the mapping is a prerequisite and not a style: the gid
    # map is refused before setgroups is denied.
    order = record["setgroups_before_gid_map"]
    assert order["gid_map_first"].startswith("refused"), order
    if order["setgroups_after"] == "accepted":
        assert order["setgroups_after_errno"] is None, order
    else:
        # AppArmor or another LSM may refuse the write even when the gid
        # mapping itself works through the parent-written map. That is a
        # confirmed platform refusal, not a broken measurement.
        assert order["setgroups_after"].startswith("refused"), order
        assert order["setgroups_after_errno"] in {errno.EACCES, errno.EPERM, errno.ENOENT}, order
    # The refusal must be the expected kernel denial for unprivileged gid map
    # before setgroups is denied (EPERM), not an unrelated failure.
    assert " 1:" in order["gid_map_first"] or order["gid_map_first"].endswith(
        "Operation not permitted"
    ), order


@pytest.fixture(scope="module")
def mount_record() -> dict:
    _needs("mount")
    return _run("mount")


def test_every_root_mount_record_is_private(mount_record: dict) -> None:
    record = mount_record
    _assert_independent(record, set(record["profile"]["layers"]))
    setup = record["report"]["setup"]
    private = setup["mount-private"]
    assert private["ok"], private
    assert private["after"], private
    for root in private["after"]:
        propagation = root["propagation"]
        assert not any(
            field.startswith(("shared:", "master:", "propagate_from:")) for field in propagation
        ), root


def test_the_mount_namespace_binds_and_resolves_symlinks(mount_record: dict) -> None:
    setup = mount_record["report"]["setup"]
    bind = setup["bind"]
    assert bind["bind"] == "ok", bind
    assert "one" in bind["visible"], bind
    link = bind["symlink_source"]
    assert link["created"], link
    assert link["target"] == "one", link
    assert link["resolves_to"] is not None and link["resolves_to"].endswith("/one"), link
    assert isinstance(link["escaped_bind"], bool), link


def test_mounts_do_not_propagate_back_to_the_host(mount_record: dict) -> None:
    assert mount_record["host_mount_at_target"] is False, mount_record
    assert mount_record["host_sees_bind_target"] is False, mount_record


def test_the_mounted_procfs_belongs_to_the_pid_namespace(mount_record: dict) -> None:
    setup = mount_record["report"]["setup"]
    assert setup["pid-child"]["proc"]["ok"] is True, setup["pid-child"]
    assert setup["pid-child"]["pid_in_namespace"] == 1, setup["pid-child"]
    entries = setup["pid-child"]["proc"].get("entries") or []
    assert "1" in entries, setup["pid-child"]
    assert all(e.isdigit() for e in entries), entries


def test_read_only_remount_refuses_write_with_eros(mount_record: dict) -> None:
    bind = mount_record["report"]["setup"]["bind"]
    if bind.get("readonly") != "ok":
        refused_errno = bind.get("readonly_errno")
        if refused_errno in {errno.EACCES, errno.EPERM, errno.EINVAL, errno.ENOSYS}:
            _skip_or_fail(
                f"this host refuses read-only remount with errno {refused_errno}: {bind}",
                unsupported=True,
            )
        pytest.fail(f"read-only remount failed for an unexpected reason: {bind}")
    assert bind["writable"] is False, bind
    assert bind["write_errno"] == errno.EROFS, bind


def test_every_profile_sets_no_new_privs() -> None:
    # `no_new_privs` is the baseline of #14 and not a layer: it is set for
    # EVERY profile, including the baseline and a profile of namespaces alone.
    _needs_userns()
    record = _run("profiles")
    for name, profile in record.items():
        assert profile["state"] in {"supported", "unsupported", "failed", "not-tested"}, (
            name,
            profile,
        )
        assert profile["measured"] is (profile["state"] == "supported"), (name, profile)
        if not profile["measured"]:
            # A profile this host cannot measure is reported, not asserted.
            assert profile["unavailable"], (name, profile)
            assert profile["state"] in {"unsupported", "not-tested"}, (name, profile)
            continue
        nnp = profile.get("no_new_privs")
        assert "scratch_cleanup_error" not in profile, (name, profile)
        assert nnp and nnp["set"] is True, (name, nnp)
        baseline = profile.get("baseline") or {}
        assert baseline["no_new_privs"] == {"required": True, "effective": True}, (
            name,
            baseline,
        )


def test_the_pid_namespace_gives_the_child_pid_1_and_a_procfs() -> None:
    _needs("pid")
    record = _run("pid")
    _assert_independent(record, set(record["profile"]["layers"]))
    # The child is pid 1 in the namespace, and its parent is pid 0 - the
    # process that is outside the namespace is not visible in it.
    assert record["pid_in_namespace"] == 1, record
    assert record["ppid_in_namespace"] == 0, record
    # NSpid is the CHAIN of pids, the host one first and the local one last.
    nspid = record["nspid"].split()
    assert nspid[-1] == "1", record["nspid"]
    assert nspid[0] == str(record["host_pid"]), record
    assert isinstance(record["host_identity"]["starttime"], str), record
    # The fresh procfs is for this PID namespace and includes pid 1 (the child).
    proc_entries = record["proc_entries"] or []
    assert "1" in proc_entries, record["proc_entries"]
    assert all(str(entry).isdigit() for entry in proc_entries), record["proc_entries"]
    # `pid_for_children` really points at the NEW namespace: it differs from
    # the host's, and the runner's own `pid` namespace did not change - a PID
    # namespace is entered for the CHILDREN, and a check of `pid` alone would
    # call a real one "not entered".
    assert record["pid_for_children"] != record["host_pid_for_children_inode"], record
    assert record["pid_for_children"] != record["host_pid_inode"], record
    assert record["runner_pid_inode"] == record["host_pid_inode"], record
    # The mandatory baseline reaches the WORKLOAD and not only the runner: the
    # flag is inherited at the fork, so a child that was forked before the
    # flag was set would report 0 here.
    assert record["workload_no_new_privs"] == "1", record["workload_no_new_privs"]


def test_the_network_namespace_is_empty_and_egress_is_refused() -> None:
    _needs("net")
    record = _run("net")
    _assert_independent(record, set(record["profile"]["layers"]))
    # A new network namespace has the loopback and nothing else.
    assert record["interfaces"] == ["lo"], record["interfaces"]
    # The loopback was asked to come up, and it is UP afterwards: the flags
    # carry IFF_UP, and the ioctl returning zero is not the proof.
    assert record["lo"]["up"] is True, record["lo"]
    assert record["lo"]["after"] & 0x1, record["lo"]
    # The interface being UP is not the loopback WORKING: a listener on
    # 127.0.0.1 is connected to, and that is the behaviour the flags only
    # describe.
    assert record["lo"]["loopback_after"]["connected"] is True, record["lo"]
    # Egress in a fresh netns has no routes. The probe target is a
    # documentation-range address (192.0.2.0/24): no external Internet is
    # involved, and "no route" (ENETUNREACH) is kept apart from "cannot
    # leave the namespace", which the setns check below measures. A
    # connected() here would mean a route exists -- a boundary failure,
    # not a network-outage flake.
    assert record["egress"]["connected"] is False, record["egress"]
    assert record["egress"].get("errno") == errno.ENETUNREACH, record["egress"]
    # The namespace is a BOUNDARY: the process may not join the host's
    # network namespace.  An empty namespace that could be left is not an
    # enforced deny policy.  The descriptor is opened by the scenario, on the
    # host, so the setns() itself is what is measured - and it is refused.
    join = record["join_the_host"]
    # The descriptor really was the host's network namespace: a refusal of
    # some other descriptor (or of one that was never inherited) would prove
    # nothing about the boundary.
    assert record["host_net_fd"]["opened"] is True, record["host_net_fd"]
    assert record["host_net_fd"]["target"] == record["host_net_inode"], (
        record["host_net_fd"],
        record["host_net_inode"],
    )
    assert join["opened"] is True, join
    assert join["fd"]["target"] == record["host_net_inode"], join
    assert join["setns_attempted"] is True, join
    assert join["joined"] is False, join
    assert join["errno"] == errno.EPERM, join
    # The SECOND half of the boundary, and a different property from the
    # first: an already-open host connection is inherited across the
    # namespace and STILL WORKS, while a NEW connection to the same listener
    # is refused.  An empty network namespace does not revoke a descriptor it
    # did not create - so it is not a policy about inherited sockets.
    inherited = record["inherited"]
    assert inherited["inherited_send"] == "ok", inherited
    assert inherited["inherited_echo"] == "x", inherited
    assert inherited["new_connection"].startswith("refused"), inherited
    assert inherited.get("new_errno") == errno.ENETUNREACH, inherited


def test_the_ipc_namespace_holds_its_own_segments() -> None:
    _needs("ipc")
    record = _run("ipc")
    _assert_independent(record, set(record["profile"]["layers"]))
    shm = record["shm"]
    assert shm["ok"], shm
    # The segment is visible inside the workload's IPC namespace.
    assert isinstance(shm.get("id"), int), shm
    assert shm["id"] in (shm.get("ids") or []), shm
    # A segment created on the host with a known key is not visible inside
    # the new IPC namespace. Numeric segment ids are namespace-local, so a
    # numeric comparison would be racy and is not used here.
    probe = shm["host_key_probe"]
    assert probe["visible"] is False, probe
    assert probe["errno"] == errno.ENOENT, probe
    assert "host_control_cleanup_error" not in record, record


def test_the_uts_namespace_has_its_own_hostname() -> None:
    _needs("uts")
    record = _run("uts")
    _assert_independent(record, set(record["profile"]["layers"]))
    hostname = record["hostname"]
    assert hostname["ok"], hostname
    assert hostname["after"] == record["expected_hostname"], hostname
    assert hostname["before"] != record["expected_hostname"], hostname
    # Host hostname must remain unchanged.
    assert record["host_hostname_after"] == record["host_hostname_before"], record


# --- Seccomp and the LSM ---------------------------------------------------


def test_seccomp_allow_deny_and_an_uninstallable_profile() -> None:
    answer = layers.seccomp_supported()
    if not answer.available:
        if answer.state == "unsupported":
            _skip_or_fail(f"{answer.reason}\n\n{HOST_ONLY}", unsupported=True)
        if answer.state == "not-tested":
            _skip_not_tested(answer.reason)
        pytest.fail(f"seccomp capability probe failed: {answer.reason}")
    record = _run("seccomp")
    allow = record["profiles"]["allow"]
    assert allow["installed"], allow
    # The CONTROL is the same syscall with NO filter, and it must have really
    # SUCCEEDED: "the deny filter blocked it" is only a measurement if the
    # call succeeds without the filter.  A control that fails for a reason of
    # its own would make the deny assertion pass for the wrong reason.
    assert allow["control"]["succeeded"] is True, allow["control"]
    # The allow filter permits the same syscall.
    assert allow["probe"]["succeeded"] is True, allow["probe"]
    for name, evidence in record["namespace_evidence"].items():
        assert all(
            not item["changed"] for layer, item in evidence.items() if layer != "_capabilities"
        ), (name, evidence)
    deny = record["profiles"]["deny"]
    assert deny["installed"], deny
    assert deny["control"]["succeeded"] is True, deny["control"]
    # The deny filter refuses the syscall with EPERM - and the call is the same
    # one the control made successfully.
    assert deny["probe"]["succeeded"] is False, deny["probe"]
    assert deny["probe"]["errno"] == errno.EPERM, deny["probe"]
    assert deny["probe"]["conclusive"] is True, deny["probe"]
    # A profile that cannot be installed is refused and not silently skipped:
    # fail closed. The observable contract is "not installed" and an error record;
    # we do not assert compiler text shape.
    invalid = record["profiles"]["invalid"]
    assert invalid["installed"] is False, invalid
    assert (
        invalid.get("error") or invalid.get("errno") is not None or invalid.get("compile_error")
    ), invalid
    unresolvable = record["profiles"]["unresolvable"]
    assert unresolvable["installed"] is False, unresolvable
    assert "resolve" in str(unresolvable.get("error", "")).lower(), unresolvable
    # The denied probe/control behavior above proves blocking works when installed;
    # invalid-install must not report a successful install.
    # MECHANISM vs USABILITY: under a filter that permits everything, an
    # ordinary agent-like workflow - fork/exec, signal, wait, file I/O, exit -
    # still runs.  A filter is only usable if it does not break that.
    allow_flow = allow["workflow"]
    assert allow_flow.get("fork") == "ok", allow_flow
    # The exec is CONFIRMED by the program that was exec'd: the workflow
    # does not claim an exec it did not observe.
    assert allow_flow.get("exec", {}).get("ok") is True, allow_flow
    assert allow_flow.get("exec", {}).get("state") == "confirmed", allow_flow
    assert allow_flow.get("signal") == "ok", allow_flow
    assert allow_flow.get("wait") == "REAPED", allow_flow
    assert allow_flow.get("file_round_trip") == "data", allow_flow
    assert allow_flow.get("exit") == "reached", allow_flow
    # And the workflow probe DETECTS a breakage: denying `clone` (fork) makes
    # the fork fail, so the probe is not a check that always passes.
    deny_fork = record["profiles"]["deny-fork"]
    assert deny_fork["installed"], deny_fork
    assert deny_fork["workflow"].get("fork") != "ok", deny_fork["workflow"]


def test_the_lsm_label_is_reported_and_carried_into_a_profile() -> None:
    record = _run("lsm")
    assert isinstance(record["lsm"], list)
    assert record["selinux"] in ("enforcing", "permissive", "absent", "unknown")
    # The label is recorded, not assumed: a userns transition may move the
    # workload under a different AppArmor profile on another host.
    for name, answer in record["per_layer"].items():
        assert answer["state"] in {"supported", "unsupported", "not-tested"}, (name, answer)
        assert answer["measured"] is (answer["state"] == "supported"), (name, answer)
        if not answer["measured"]:
            assert answer["reason"], name
            continue
        assert isinstance(answer["label"], str), (name, answer["label"])
        # The layer was asked for and it happened - or the label would be of a
        # profile that measured nothing.
        assert answer["layers"][name]["changed"], (name, answer["layers"][name])
    assert "denial_sources" not in record, record
    enforcement = record["enforcement"]
    assert enforcement["capability"] == "lsm-enforcement", enforcement
    assert enforcement["state"] == "not-tested", enforcement
    assert enforcement.get("reason"), enforcement


# --- The independent-option matrix ------------------------------------------


# Independent contract for the reviewed profile set (not read from scenarios).
EXPECTED_PROFILES: dict[str, tuple[str, ...]] = {
    "baseline": (),
    "user": ("user",),
    "user+uts": ("user", "uts"),
    "user+ipc": ("user", "ipc"),
    "user+pid": ("user", "pid"),
    "user+net": ("user", "net"),
    "user+mount": ("user", "mount"),
    "all-six": ("user", "mount", "pid", "net", "ipc", "uts"),
}


def test_a_named_profile_enables_exactly_its_layers() -> None:
    _needs_userns()
    record = _run("profiles")
    assert set(record.keys()) == set(EXPECTED_PROFILES.keys())
    for name, expected_layers in EXPECTED_PROFILES.items():
        profile = record[name]
        assert profile["state"] in {"supported", "unsupported", "failed", "not-tested"}, (
            name,
            profile,
        )
        if not profile["measured"]:
            # Unmeasured is reported with the refusing layer and its reason;
            # it is not quietly skipped over (I8).
            assert profile["unavailable"], (name, profile)
            continue
        asked = set(expected_layers)
        capabilities = profile["capabilities"]
        assert capabilities["unknown"] == [], (name, capabilities)
        assert capabilities["missing_requested"] == [], (name, capabilities)
        assert capabilities["undeclared_effective"] == [], (name, capabilities)
        assert set(capabilities["requested"]) == asked, (name, capabilities)
        for layer, answer in profile["layers"].items():
            assert answer["changed"] == (layer in asked), (
                f"profile {name!r} layer {layer!r}: asked={layer in asked} "
                f"changed={answer['changed']}"
            )


def test_a_profile_refuses_an_unknown_namespace_name() -> None:
    with pytest.raises(ValueError, match="unknown layers"):
        layers.Profile(layers=("bpf",))  # ty: ignore[invalid-argument-type]


def test_an_unreadable_namespace_is_unknown_not_unchanged() -> None:
    host = {key: f"{key}:[1]" for key in layers.NS_FILE.values()}
    observed = dict(host)
    observed["mnt"] = {"error": "unreadable", "errno": errno.EACCES}

    compared = layers.compare_namespaces(host, observed, requested={"mount"})

    assert compared["changed"]["mount"] is None, compared
    assert compared["unknown"] == ["mount"], compared
    assert compared["missing_requested"] == [], compared
    assert compared["effective"] == [], compared


def test_a_requested_namespace_that_did_not_appear_is_not_supported() -> None:
    host = {key: f"{key}:[1]" for key in layers.NS_FILE.values()}
    compared = layers.compare_namespaces(host, dict(host), requested={"mount"})

    assert compared["changed"]["mount"] is False, compared
    assert compared["missing_requested"] == ["mount"], compared


def test_the_baseline_profile_enables_nothing() -> None:
    _needs_userns()
    record = _run("profiles")
    assert record["baseline"]["measured"], record["baseline"]
    for layer, answer in record["baseline"]["layers"].items():
        assert not answer["changed"], f"the baseline enabled {layer}"


# --- The PID mapping and the stop paths -------------------------------------


def test_the_host_pid_is_the_one_the_host_side_uses() -> None:
    _needs("pid")
    record = _run("pid-paths")
    assert "scratch_cleanup_error" not in record, record
    assert "cleanup_errors" not in record, record
    # The workload has TWO numbers: the host's and the one of its own
    # namespace. Only the host-side number is used for host operations.
    assert record["host_pid_of_the_workload"], record
    assert record["host_identity"]["starttime"], record
    assert record["local_pid_of_the_workload"] == 1, record
    # The host sees it by the HOST pid, and can signal it by the host pid.
    assert record["host_sees_it"] is True, record
    assert record["host_can_signal"] is True, record
    # The namespace-local pid is NOT the workload on the host: a host kill by
    # the local pid would reach ANOTHER process - the experiment records which
    # one, read from /proc, and never signals it.  The identity is compared by
    # pid AND start time, because a name alone can coincide.
    alias = record["a_host_kill_by_the_local_pid_would_reach"]
    workload = record["workload_identity"]
    if alias["exists"]:
        assert (alias["pid"], alias["starttime"]) != (workload["pid"], workload["starttime"]), (
            record
        )
    # The host-side NSpid chain names the host pid FIRST and the local one
    # LAST: that is the field a host consumer reads, and reading the wrong end
    # is the whole failure this proves against.
    assert record["host_nspid_first_is_host_pid"] is True, record
    assert record["host_nspid_last_is_local_pid"] is True, record
    # The identity that survives reuse is (pid, start time), not the pid: the
    # bare local pid names a process and the pair tells it from the workload.
    assert record["identity_is_pid_plus_starttime"] is True, record
    if alias["exists"]:
        assert record["the_pair_is_not"] is True, record
    # The stop is BEHAVIOUR, not a /proc reading: the scenario signals the
    # workload through a pidfd opened for its HOST pid, after checking the
    # same (pid,starttime), and then observes that identity disappear.
    assert record["stop"]["sent"] is True, record
    assert record["stop"]["pidfd"] is True, record
    assert record["stop"]["signal"] == 9, record
    assert record["stop_observed"]["gone"] is True, record
    assert record["runner_reaped"] == "REAPED", record


# --- The comparison with Bubblewrap ----------------------------------------


def _bwrap_unavailable() -> str | None:
    try:
        host = _host()
    except Exception as exc:
        pytest.fail(f"host probe failed while checking bwrap: {exc}")
    if host.bwrap:
        return None
    return "bwrap is not on this host"


def _assert_bwrap_run_ok(name: str, done: dict) -> None:
    """A run that passed preflight but failed is a contract failure."""
    if done.get("returncode") == 0:
        return
    pytest.fail(f"bwrap {name} failed after a successful preflight: {done}")


def test_bubblewrap_gives_all_the_namespaces_by_default() -> None:
    reason = _bwrap_unavailable()
    if reason:
        _skip_not_tested(reason)
    record = _run("bwrap")
    assert record["preflight"]["state"] == "supported", record["preflight"]
    done = record["unshare_all"]
    _assert_bwrap_run_ok("--unshare-all", done)
    # bwrap with --unshare-all gives every requested namespace, and
    # `no_new_privs`. The namespace check is by inode, not by the names that
    # every process prints regardless of which namespace it is in.
    assert "NoNewPrivs:\t1" in done["stdout"], done
    capabilities = done["capabilities"]
    assert capabilities["unknown"] == [], capabilities
    assert capabilities["missing_requested"] == [], capabilities
    assert capabilities["undeclared_effective"] == [], capabilities
    assert capabilities["implicit"] == [], capabilities
    assert capabilities["conditional_effective"] == [], capabilities
    assert set(capabilities["effective"]) == set(layers.ENTER_ORDER), capabilities


def test_bubblewrap_can_be_asked_for_a_subset() -> None:
    reason = _bwrap_unavailable()
    if reason:
        _skip_not_tested(reason)
    record = _run("bwrap")
    assert record["preflight"]["state"] == "supported", record["preflight"]
    subset = record["user_mount_ipc"]
    _assert_bwrap_run_ok("--unshare-user --unshare-ipc", subset)
    assert subset["returncode"] == 0, subset
    # The namespaces that were ASKED for are the ones the run made - the user
    # namespace bwrap was told to create, the mount one it always makes, and
    # the IPC one - and the ones it was NOT asked for keep the HOST's inode.
    # The comparison is against the host's inode and not against "absent": a
    # process lists every namespace it has, inherited ones included.
    capabilities = subset["capabilities"]
    # Requested vs effective (I2), separated: user and IPC were requested;
    # mount is Bubblewrap's construction. The uid is not assumed: different
    # Bubblewrap versions may map it differently.
    assert capabilities["unknown"] == [], capabilities
    assert capabilities["missing_requested"] == [], capabilities
    assert capabilities["undeclared_effective"] == [], capabilities
    assert capabilities["implicit"] == ["mount"], capabilities
    assert capabilities["conditional_effective"] == [], capabilities
    assert {"user", "ipc", "mount"} <= set(capabilities["effective"]), capabilities
    for not_requested in ("net", "pid", "uts"):
        assert capabilities["changed"][not_requested] is False, (not_requested, subset)
    # The FILESYSTEM guarantees the issue protects are not weakened: the
    # ro-bind is read-only (the write fails with EROFS), the root does not
    # propagate to the host, and the symlink bwrap made resolves.
    filesystem = record["filesystem"]
    assert filesystem["measured"], filesystem
    assert "ro" in filesystem["usr_options"].split(","), filesystem
    assert filesystem["write_errno"] == errno.EROFS, filesystem
    assert filesystem["root_propagation"] == [], filesystem
    assert filesystem["bin_is_symlink"] is True, filesystem
    assert filesystem["bin_resolves_to"].endswith("/usr/bin"), filesystem
    # The backend's own behaviour when asked for NOTHING (I2): bwrap
    # creates a mount namespace to build the sandbox -- that is effective,
    # measured, and must be reported, never promised away. Whether it also
    # creates a user namespace is the backend's own privilege model (it
    # needs one to unshare as an unprivileged user), so the test does not
    # hardcode "user must change": it asserts the OBSERVED fact is
    # consistent -- a changed user inode exactly when the inside uid is
    # the mapped 0 rather than the host uid. On a privileged host bwrap
    # may skip the user namespace and run as the host uid; both are
    # honest measurements, and neither is rewritten to fit this host.
    minimal = record["no_namespace_asked"]
    _assert_bwrap_run_ok("no-namespace (baseline)", minimal)
    minimal_caps = minimal["capabilities"]
    assert minimal_caps["unknown"] == [], minimal_caps
    assert minimal_caps["changed"]["mount"] is True, minimal_caps
    assert minimal_caps["undeclared_effective"] == [], minimal_caps
    assert minimal_caps["implicit"] == ["mount"], minimal_caps
    assert minimal_caps["conditional_effective"] in ([], ["user"]), minimal_caps
    assert minimal["uid"] is not None, minimal
    # The namespaces bwrap did not make stay the host's: the measurement is
    # a comparison with the host, not a claim that bwrap makes everything.
    for untouched in ("net", "pid", "ipc", "uts"):
        assert minimal_caps["changed"][untouched] is False, (untouched, minimal)


def test_the_sandbox_matches_what_agent_isolation_really_builds() -> None:
    # Parity with the REAL consumer argv, read from agent_isolation itself.
    reason = _bwrap_unavailable()
    if reason:
        if _parity_required():
            pytest.fail(f"parity-required mode has no Bubblewrap: {reason}")
        _skip_not_tested(reason)

    # Run parity scenario directly so we can preserve the not-tested contract.
    run_env = __import__("os").environ.copy()
    proc = subprocess.run(
        [sys.executable, "-I", str(HERE / "scenarios.py"), "parity"],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        env=run_env,
    )
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    assert lines, f"parity emitted no record: {proc.stderr}"
    record = json.loads(lines[-1])
    if proc.returncode == scenarios.UNSUPPORTED_EXIT and record.get("unsupported"):
        if _parity_required():
            pytest.fail(f"parity is required but unsupported: {record}")
        _skip_or_fail(f"parity unsupported: {record['unsupported']}", unsupported=True)
    state = record.get("state")
    if state == "not-tested":
        if _parity_required():
            pytest.fail(f"parity not-tested in required mode: {record}")
        pytest.skip(f"parity not-tested (local non-required): {record.get('reason')}")
    if state == "failed" or proc.returncode != 0 or not record.get("measured"):
        pytest.fail(
            f"parity was not measured: {record}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    assert "cleanup_error" not in record, record
    assert record["capability"] == "consumer-parity", record
    assert record["consumer_mechanism"] == "bubblewrap", record
    assert record["repo_head"] == record["pinned_ref"], record
    assert record["pinned_ref"] == "61773d3fa53cb4159c1016f9064cc9757e1dd7f4", record
    # Filesystem visibility: the runtime baseline is there, an unnamed path is
    # not.
    assert record["usr_present"] is True, record
    assert record["root_visible"] is False, record
    # Read-only: the ro-bind refuses a write with EROFS - and no other errno is
    # accepted as proof of read-only.
    assert record["usr_write_errno"] == errno.EROFS, record
    # The developer's home is hidden, while the declared project tree is
    # bound from its original path by the consumer's own namespace argv.
    assert record["home_is_tmpfs"] is True, record
    assert record["dev_home_secret_errno"] == errno.ENOENT, record
    assert record["project_file"] == "the real file", record
    assert record["project_write_errno"] is None, record
    assert record["readonly_file"] == "read-only resource", record
    assert record["readonly_read_errno"] is None, record
    assert record["readonly_write_errno"] == errno.EROFS, record
    assert record["unexpected_fds"] == {}, record
    # Symlink resolution inside the sandbox.
    assert record["link_reads_as"] == "usr", record
    assert record["link_resolves"] == "/usr", record
    # No propagation to the host.
    assert record["root_propagation"] == [], record
    # No unexpected extra namespaces: agent-isolation does not unshare pid,
    # net, ipc or uts, so they keep the host's inode. The user and mount
    # namespaces are the consumer's requested sandbox.
    host_namespaces = record["host_namespaces"]
    assert layers.inode(record["ns"]["user"]) != layers.inode(host_namespaces["user"]), record
    assert layers.inode(record["ns"]["mnt"]) != layers.inode(host_namespaces["mnt"]), record
    for name in ("pid", "net", "ipc", "uts"):
        assert layers.inode(record["ns"][name]) == layers.inode(host_namespaces[name]), (
            name,
            record,
        )


def test_consumer_parity_is_never_a_pass_without_the_consumer(monkeypatch) -> None:
    import parity

    monkeypatch.delenv("AGENT_ISOLATION_REPO", raising=False)
    monkeypatch.delenv("NAMESPACE_EXPERIMENT_REQUIRED", raising=False)
    monkeypatch.delenv("NAMESPACE_PARITY_REQUIRED", raising=False)
    local = parity.measure()
    assert local["state"] == "not-tested", local
    assert local["measured"] is False, local

    monkeypatch.setenv("NAMESPACE_PARITY_REQUIRED", "1")
    required = parity.measure()
    assert required["state"] == "failed", required
    assert required["measured"] is False, required


def test_privileged_integration_is_not_tested_without_root() -> None:
    if os.geteuid() == 0:
        pytest.skip("the privileged path is measured on a disposable external host")
    import integration

    record = integration.run_bwrap_under_supervisor()
    expected = "failed" if _required() else "not-tested"
    assert record["state"] == expected, record
    assert record["capability"] == "bwrap-supervisor-integration", record
    assert record["measured"] is False, record


def test_bubblewrap_parent_death_is_not_cgroup_lifecycle() -> None:
    # The synthetic process that started bwrap is killed, not a systemd
    # service. This proves --die-with-parent and PID-init death only.
    host = _host()
    if not host.bwrap:
        _skip_not_tested("bwrap is not on this host")
    record = _run("bwrap-parent-death")

    for mode in ("plain", "pid"):
        measured = record[mode]
        assert "error" not in measured, (mode, measured)
        assert measured["readiness"]["ready"] is True, (mode, measured)
        assert measured["parent_killed"] is True, (mode, measured)
        assert measured["bwrap_alive_before"] is True, (mode, measured)
        assert "bwrap_identity" in measured and measured["bwrap_identity"].get("starttime"), (
            mode,
            measured,
        )
        leader = (measured.get("leader_ready") or {}).get("leader")
        descendant = measured.get("descendant_ready")
        assert leader and leader.get("pid") and leader.get("starttime"), (mode, measured)
        assert descendant and descendant.get("pid") and descendant.get("starttime"), (
            mode,
            measured,
        )
        # Readiness is the contract (no sleeps): the leader and the
        # descendant wrote their ready files with stable (host-side)
        # identities BEFORE the synthetic parent was killed, and the parent
        # recorded them. In a PID namespace the workload's own view of its
        # pid differs from the host's; the identities compared here are
        # the host-side ones those files carry, so a pid-number coincidence
        # can never pass for the same process (I3).
        before = measured.get("before") or {}
        assert str(measured["bwrap_pid"]) in before, (mode, before.keys())
        for identity in (measured["bwrap_identity"], leader, descendant):
            found = before.get(str(identity["pid"]))
            assert found is not None, (mode, identity, before)
            assert found["starttime"] == identity["starttime"], (mode, identity, found)

        # --die-with-parent: bwrap dies after its synthetic parent is killed.
        assert measured["bwrap_gone"]["gone"] is True, (mode, measured["bwrap_gone"])
        assert isinstance(measured["leader_gone"].get("gone"), bool), (mode, measured)
        assert measured["cleanup"]["complete"] is True, (mode, measured["cleanup"])
        assert measured["cleanup"]["survivors_after"] == {}, (mode, measured["cleanup"])

    # The PID-namespace case gives the leader and its subtree an init whose
    # death ends them. The plain case only promises the death of bwrap.
    assert record["pid"]["leader_gone"]["gone"] is True, record["pid"]["leader_gone"]

    # PID-namespace case: init death kills namespace members; descendant is gone.
    assert record["pid"]["descendant_gone"]["gone"] is True, record["pid"]["descendant_gone"]
    assert record["pid"].get("after") == {}, (
        record["pid"].get("after"),
        record["pid"].get("survivor_identities"),
    )

    # Plain case: leader and descendant fate is mechanism-specific.
    # --die-with-parent does not cover a reparented workload, so we do NOT
    # require survival or death of either.
    # The scenario measures fate by stable identity, then performs bounded
    # cleanup; cleanup failure would have failed the scenario.
    plain = record["plain"]
    assert isinstance(plain["leader_gone"].get("gone"), bool), plain
    assert "descendant_gone" in plain and isinstance(plain["descendant_gone"].get("gone"), bool), (
        plain
    )
    # The bwrap death contract still holds in plain mode (checked above). A
    # descendant may survive the parent chain before the harness cleanup; that
    # is the measured limitation and is not evidence about cgroup lifecycle.
    if plain["descendant_gone"]["gone"] is False:
        assert str(plain["descendant_ready"]["pid"]) in (plain.get("after") or {}), plain


def test_the_four_result_states_have_one_serialized_contract() -> None:
    records = {
        state: results.Result(state, "reason", {"value": 1}).record()
        for state in results.ALL_STATES
    }
    payload = json.dumps(records, sort_keys=True)
    decoded = json.loads(payload)
    assert set(decoded) == {"supported", "unsupported", "failed", "not-tested"}
    assert results.exit_code_for(decoded["supported"]) == 0
    assert results.exit_code_for(decoded["failed"]) == 1
    assert results.exit_code_for(decoded["unsupported"]) == 3
    assert results.exit_code_for(decoded["not-tested"]) == 3


def test_the_ipc_control_segment_never_reuses_or_removes_a_sentinel() -> None:
    keys = scenarios._host_control_keys()[:2]
    sentinel_id = linux.shmget(keys[0], 4096, linux.IPC_CREAT | linux.IPC_EXCL | 0o600)
    control: dict | None = None
    try:
        control = scenarios._create_host_control_segment(keys)
        assert control["key"] != keys[0], control
        assert linux.shmget(keys[0], 0, 0) == sentinel_id
        assert scenarios._remove_owned_host_control_segment(control) == ""
        assert linux.shmget(keys[0], 0, 0) == sentinel_id
        with pytest.raises(OSError) as missing:
            linux.shmget(int(control["key"]), 0, 0)
        assert missing.value.errno == errno.ENOENT
    finally:
        if control is not None:
            with contextlib.suppress(OSError):
                linux.shm_remove(int(control["id"]))
        with contextlib.suppress(OSError):
            linux.shm_remove(sentinel_id)


@pytest.mark.parametrize("failure_point", ["run", "profile-record"])
def test_ipc_cleanup_owns_only_its_segment_on_failure(
    monkeypatch: pytest.MonkeyPatch, failure_point: str
) -> None:
    keys = scenarios._host_control_keys()[:2]
    sentinel_id = linux.shmget(keys[0], 4096, linux.IPC_CREAT | linux.IPC_EXCL | 0o600)
    monkeypatch.setattr(scenarios, "_host_control_keys", lambda: keys)
    monkeypatch.setattr(scenarios, "_profile", lambda *names: layers.Profile(layers=tuple(names)))

    def fail(*_args, **_kwargs):
        raise RuntimeError(failure_point)

    if failure_point == "run":
        monkeypatch.setattr(scenarios, "_run", fail)
    else:
        monkeypatch.setattr(
            scenarios,
            "_run",
            lambda *args, **kwargs: {"setup": {}, "ns": {}, "host_ns": {}},
        )
        monkeypatch.setattr(scenarios, "_profile_record", fail)
    try:
        with pytest.raises(RuntimeError, match=failure_point):
            scenarios.scenario_ipc()
        assert linux.shmget(keys[0], 0, 0) == sentinel_id
        with pytest.raises(OSError) as missing:
            linux.shmget(keys[1], 0, 0)
        assert missing.value.errno == errno.ENOENT
    finally:
        with contextlib.suppress(OSError):
            linux.shm_remove(sentinel_id)


def _fake_pidfd(monkeypatch: pytest.MonkeyPatch):
    read_fd, write_fd = os.pipe()
    monkeypatch.setattr(process_identity.os, "pidfd_open", lambda _pid: read_fd, raising=False)
    return read_fd, write_fd


def test_verified_pidfd_signals_the_matching_identity(monkeypatch) -> None:
    _read_fd, write_fd = _fake_pidfd(monkeypatch)
    identity = {"pid": 4242, "starttime": "17"}
    monkeypatch.setattr(process_identity, "snapshot", lambda _pid: {**identity, "present": True})
    calls = []
    monkeypatch.setattr(
        process_identity.signal,
        "pidfd_send_signal",
        lambda fd, signum: calls.append((fd, signum)),
    )
    try:
        answer = process_identity.signal_verified(identity, 15)
    finally:
        os.close(write_fd)
    assert answer["sent"] is True, answer
    assert calls and calls[0][1] == 15, calls


def test_pidfd_open_failure_has_no_kill_fallback(monkeypatch) -> None:
    def refuse(_pid: int):
        raise ProcessLookupError(errno.ESRCH, os.strerror(errno.ESRCH))

    monkeypatch.setattr(process_identity.os, "pidfd_open", refuse, raising=False)
    monkeypatch.setattr(
        process_identity.signal,
        "pidfd_send_signal",
        lambda *_args: pytest.fail("signal must not be sent after pidfd_open failed"),
    )
    answer = process_identity.signal_verified({"pid": 4242, "starttime": "17"}, 9)
    assert answer["sent"] is False, answer
    assert answer["errno"] == errno.ESRCH, answer


def test_reused_pid_is_rejected_after_pidfd_open(monkeypatch) -> None:
    _read_fd, write_fd = _fake_pidfd(monkeypatch)
    identity = {"pid": 4242, "starttime": "17"}
    monkeypatch.setattr(
        process_identity,
        "snapshot",
        lambda _pid: {"pid": 4242, "starttime": "99", "present": True, "state": "S"},
    )
    monkeypatch.setattr(
        process_identity.signal,
        "pidfd_send_signal",
        lambda *_args: pytest.fail("a reused pid must not receive the signal"),
    )
    try:
        answer = process_identity.signal_verified(identity, 9)
    finally:
        os.close(write_fd)
    assert answer["sent"] is False, answer
    assert "identity changed" in answer["reason"], answer


def test_pidfd_send_error_is_preserved(monkeypatch) -> None:
    _read_fd, write_fd = _fake_pidfd(monkeypatch)
    identity = {"pid": 4242, "starttime": "17"}
    monkeypatch.setattr(process_identity, "snapshot", lambda _pid: {**identity, "present": True})

    def refuse(_fd: int, _signum: int):
        raise OSError(errno.EPERM, os.strerror(errno.EPERM))

    monkeypatch.setattr(process_identity.signal, "pidfd_send_signal", refuse)
    try:
        answer = process_identity.signal_verified(identity, 9)
    finally:
        os.close(write_fd)
    assert answer["sent"] is False, answer
    assert answer["errno"] == errno.EPERM, answer


def test_seccomp_control_classifies_the_same_syscall(monkeypatch) -> None:
    monkeypatch.setattr(runner_module.os, "getpgid", lambda _pid: 77)
    allowed = runner_module._probe_getpgid()
    assert allowed["succeeded"] is True, allowed
    assert allowed["allowed"] is True, allowed

    def denied(_pid: int):
        raise PermissionError(errno.EPERM, os.strerror(errno.EPERM))

    monkeypatch.setattr(runner_module.os, "getpgid", denied)
    blocked = runner_module._probe_getpgid()
    assert blocked["succeeded"] is False, blocked
    assert blocked["denied"] is True, blocked
    assert blocked["errno"] == errno.EPERM, blocked
    assert blocked["conclusive"] is True, blocked

    def unexpected(_pid: int):
        raise OSError(errno.EIO, os.strerror(errno.EIO))

    monkeypatch.setattr(runner_module.os, "getpgid", unexpected)
    broken = runner_module._probe_getpgid()
    assert broken["denied"] is False, broken
    assert broken["conclusive"] is False, broken


def test_harness_cleanup_uses_verified_owned_processes() -> None:
    token = f"poc-cleanup-test-{os.getpid()}-{time.monotonic_ns()}"
    environment = os.environ.copy()
    environment["POC_NS_RUN_TOKEN"] = token
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=environment,
        start_new_session=True,
    )
    try:
        cleanup = _cleanup_session(child.pid, token)
        before = cleanup["before"]["survivors"]
        after = cleanup["after"]["survivors"]
        assert [item["pid"] for item in before] == [child.pid], cleanup
        assert after == [], cleanup
        # The cleanup is proven by a complete scan that found nothing.
        assert cleanup["complete"] is True, cleanup
        assert cleanup["proven"] is True, cleanup
        assert child.wait(timeout=10) == -9
    finally:
        if child.poll() is None:
            process_identity.signal_verified(process_identity.snapshot(child.pid), 9)
            child.wait(timeout=10)


def test_integration_fd_allowlist_rejects_unknown_handles() -> None:
    import integration

    inherited = "socket:[1234]"
    assert (
        integration._fd_problems(
            {"0": "/dev/null", "1": "/dev/null", "2": "/dev/null"},
            {"0", "1", "2"},
            inherited,
        )
        == []
    )
    problems = integration._fd_problems(
        {
            "0": "/dev/null",
            "1": "/dev/null",
            "2": "/dev/null",
            "3": "/some/host/file",
            "4": inherited,
        },
        {"0", "1", "2"},
        inherited,
    )
    assert any("unexpected inherited descriptor" in item for item in problems), problems
    assert any("socket leaked" in item for item in problems), problems


# --- Target privilege model --------------------------------------------------
# The root/systemd/Delegate=yes integration scenario is intentionally NOT
# run in the unprivileged unit tests. It requires a real root-enabled host
# with a delegated cgroup subtree; see experiments/namespaces/README.md.
# Its absence here is `not-tested`, not
# `supported` and not `unsupported`.


# --- The regressions of the measurement contracts ----------------------------
#
# These tests are about the EVIDENCE: a process that was not observed to be
# gone is not gone, an exec that was not confirmed did not happen, and a
# descriptor that could not be read is a failed measurement and not a broken
# contract.


def _unreadable_proc(monkeypatch: pytest.MonkeyPatch) -> None:
    """A /proc that cannot be read at all."""

    monkeypatch.setattr(
        process_identity,
        "snapshot",
        lambda _pid: {"pid": 4242, "present": None, "state": "unknown", "error": "denied"},
    )


def test_an_unreadable_proc_is_not_a_process_that_disappeared(monkeypatch) -> None:
    _unreadable_proc(monkeypatch)
    answer = process_identity.wait_gone({"pid": 4242, "starttime": "17"}, 0.2)
    assert answer["gone"] is False, answer
    assert answer["state"] == "unknown", answer
    assert answer["samples"] >= 1, answer
    assert answer["last"], answer
    assert answer["reason"], answer


def test_a_process_that_vanishes_after_an_unreadable_proc_is_gone(monkeypatch) -> None:
    calls = {"n": 0}

    def snapshot(_pid: int) -> dict:
        calls["n"] += 1
        if calls["n"] == 1:
            return {"pid": 4242, "present": None, "state": "unknown", "error": "denied"}
        return {"pid": 4242, "present": False, "state": "gone"}

    monkeypatch.setattr(process_identity, "snapshot", snapshot)
    answer = process_identity.wait_gone({"pid": 4242, "starttime": "17"}, 2.0)
    assert answer["gone"] is True, answer
    assert answer["state"] == "gone", answer
    assert calls["n"] >= 2, calls


def test_a_reused_pid_proves_that_the_original_process_is_gone(monkeypatch) -> None:
    monkeypatch.setattr(
        process_identity,
        "snapshot",
        lambda _pid: {"pid": 4242, "starttime": "99", "present": True, "state": "S"},
    )
    answer = process_identity.wait_gone({"pid": 4242, "starttime": "17"}, 2.0)
    assert answer["gone"] is True, answer
    assert answer["state"] == "reused", answer


def test_a_process_that_is_still_there_is_not_gone_at_the_deadline(monkeypatch) -> None:
    monkeypatch.setattr(
        process_identity,
        "snapshot",
        lambda _pid: {"pid": 4242, "starttime": "17", "present": True, "state": "S"},
    )
    answer = process_identity.wait_gone({"pid": 4242, "starttime": "17"}, 0.2)
    assert answer["gone"] is False, answer
    assert answer["state"] == "alive", answer
    assert answer["reason"], answer


def test_an_identity_without_a_start_time_proves_nothing() -> None:
    for identity in (
        {},
        {"pid": 4242},
        {"pid": 0, "starttime": "17"},
        {"pid": "x", "starttime": "17"},
    ):
        answer = process_identity.wait_gone(identity, 0.2)
        assert answer["gone"] is False, (identity, answer)
        assert answer["state"] == "unknown", (identity, answer)
        assert answer["reason"], (identity, answer)


def test_a_zombie_is_not_a_reaped_process(monkeypatch) -> None:
    monkeypatch.setattr(
        process_identity,
        "snapshot",
        lambda _pid: {"pid": 4242, "starttime": "17", "present": True, "state": "Z"},
    )
    answer = process_identity.wait_gone({"pid": 4242, "starttime": "17"}, 0.2)
    assert answer["gone"] is False, answer
    assert answer["state"] == "zombie", answer


def _pid_child_report(monkeypatch: pytest.MonkeyPatch) -> None:
    """A child that reports, without touching the host's mount table."""

    monkeypatch.setattr(
        runner_module,
        "_pid_child_work",
        lambda _target: {
            "nspid": "1",
            "pid_in_namespace": 1,
            "state": "S",
            "proc": {"ok": True, "entries": ["1"]},
        },
    )


def test_a_pid_child_that_reports_is_ready_and_is_reaped(monkeypatch) -> None:
    _pid_child_report(monkeypatch)
    report = runner_module._pid_child("/tmp/poc-not-used")
    assert report["ready"] is True, report
    assert report["handshake"]["outcome"] == "ok", report
    assert report["host_pid"] > 0, report
    # The child that does not linger is reaped: the runner leaves no corpse.
    assert report["reap"]["state"] == "REAPED", report
    assert not Path(f"/proc/{report['host_pid']}").exists()


def test_a_hanging_pid_child_is_stopped_and_reaped(monkeypatch) -> None:
    monkeypatch.setattr(runner_module, "_PID_CHILD_READY_TIMEOUT", 1.0)

    def hang(_target: str) -> dict:
        while True:
            time.sleep(3600)

    monkeypatch.setattr(runner_module, "_pid_child_work", hang)
    report = runner_module._pid_child("/tmp/poc-not-used")
    assert report["ready"] is False, report
    assert report["handshake"]["outcome"] == "timeout", report
    # The child of THIS launch is stopped and reaped, and it is gone.
    assert report["cleanup"]["reap"]["state"] in ("REAPED", "GONE"), report
    assert not Path(f"/proc/{report['host_pid']}").exists()


def test_a_pid_child_that_closes_without_a_message_fails(monkeypatch) -> None:
    monkeypatch.setattr(runner_module, "_PID_CHILD_READY_TIMEOUT", 5.0)
    _pid_child_report(monkeypatch)
    monkeypatch.setattr(runner_module, "_write_all", lambda _fd, _payload: None)
    report = runner_module._pid_child("/tmp/poc-not-used")
    assert report["ready"] is False, report
    assert report["handshake"]["outcome"] == "eof", report
    assert report["cleanup"]["reap"]["state"] in ("REAPED", "GONE"), report
    assert not Path(f"/proc/{report['host_pid']}").exists()


def test_a_pid_child_that_sends_nonsense_fails(monkeypatch) -> None:
    monkeypatch.setattr(runner_module, "_PID_CHILD_READY_TIMEOUT", 5.0)
    _pid_child_report(monkeypatch)
    monkeypatch.setattr(
        runner_module,
        "_write_all",
        lambda fd, _payload: os.write(fd, b"this is not json"),
    )
    report = runner_module._pid_child("/tmp/poc-not-used")
    assert report["ready"] is False, report
    assert report["handshake"]["outcome"] == "invalid_json", report
    assert report["cleanup"]["reap"]["state"] in ("REAPED", "GONE"), report
    assert not Path(f"/proc/{report['host_pid']}").exists()


def test_a_pid_child_that_sends_half_a_message_fails(monkeypatch) -> None:
    monkeypatch.setattr(runner_module, "_PID_CHILD_READY_TIMEOUT", 1.0)
    _pid_child_report(monkeypatch)

    def half(fd: int, _payload: bytes) -> None:
        os.write(fd, b'{"nspid": "1"')
        while True:
            time.sleep(3600)

    monkeypatch.setattr(runner_module, "_write_all", half)
    report = runner_module._pid_child("/tmp/poc-not-used")
    assert report["ready"] is False, report
    assert report["handshake"]["outcome"] == "incomplete", report
    assert report["cleanup"]["reap"]["state"] in ("REAPED", "GONE"), report
    assert not Path(f"/proc/{report['host_pid']}").exists()


def test_the_runner_refuses_to_measure_a_profile_whose_pid_child_never_reports(
    tmp_path: Path,
) -> None:
    report_path = tmp_path / "report.json"
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(
        json.dumps(
            {
                "report": str(report_path),
                "setup": {"pid-child": str(tmp_path / "proc")},
                "profile": {"layers": []},
            }
        )
    )
    # The runner runs in its own process: it sets no_new_privs for itself,
    # and the test session is not the thing that is measured.
    program = (
        "import sys, time\n"
        f"sys.path.insert(0, {str(HERE)!r})\n"
        "import runner\n"
        "runner._PID_CHILD_READY_TIMEOUT = 1.0\n"
        "def hang(_target):\n"
        "    while True:\n"
        "        time.sleep(3600)\n"
        "runner._pid_child_work = hang\n"
        f"raise SystemExit(runner.main([{str(spec_path)!r}]))\n"
    )
    done = subprocess.run(
        [sys.executable, "-I", "-c", program], capture_output=True, text=True, timeout=120
    )
    # The PUBLIC result of the runner: it refuses to measure and says why.
    assert done.returncode == 1, done.stderr
    record = json.loads(report_path.read_text())
    assert record.get("refused"), record
    assert record["setup"]["pid-child"]["ready"] is False, record
    assert record["setup"]["pid-child"]["cleanup_proven"] is True, record
    # The child of that launch is gone: the runner leaves no workload behind.
    child_pid = record["setup"]["pid-child"]["host_pid"]
    assert not Path(f"/proc/{child_pid}").exists()


def _seccomp_preflight(answer: layers.Answer) -> None:
    """The preflight of the seccomp probe.

    A skip is allowed ONLY when the preflight confirmed that this host has
    no seccomp: an unsupported filter (a confirmed refusal) or a missing
    libseccomp.  A preflight that FAILED knows nothing about the host, and
    it is a failure of the test and not a skip.
    """

    if answer.available:
        return
    if answer.state == results.UNSUPPORTED:
        pytest.skip(f"seccomp is not available on this host: {answer.reason}")
    if answer.state == results.NOT_TESTED:
        pytest.skip(f"not-tested: seccomp is not available on this host: {answer.reason}")
    pytest.fail(f"the seccomp preflight failed, and that is not an absent seccomp: {answer.reason}")


def _require_seccomp_install(payload: dict) -> None:
    """The filter that does not install is a FAILURE, and not a skip.

    The preflight already said that seccomp works on this host: a filter that
    does not install after that is a broken measurement, and it must not be
    turned into a skip that reads like a pass.
    """

    if "install_failed" in payload:
        pytest.fail(f"libseccomp could not install the probe profile: {payload}")


def _assert_execve_was_refused(payload: dict) -> None:
    """What the workflow under a filter that refuses execve must show."""

    # The exec was NOT confirmed: the filter refused it, and the refusal
    # carries the errno of the refusal.
    assert payload.get("fork") == "ok", payload
    assert payload["exec"]["ok"] is False, payload
    assert payload["exec"]["state"] == "refused", payload
    assert payload["exec"]["errno"] == errno.EPERM, payload
    # The child was reaped, and it was not signalled: there was no confirmed
    # exec to signal.
    assert payload.get("wait") == "REAPED", payload
    assert "signal" not in payload, payload
    assert payload.get("error"), payload


def test_a_seccomp_filter_that_denies_execve_cannot_pass_the_workflow() -> None:
    answer = layers.seccomp_supported()
    _seccomp_preflight(answer)
    script = (
        "import json, sys\n"
        f"sys.path.insert(0, {str(HERE)!r})\n"
        "import seccomp\n"
        "seccomp.PROFILES['deny-exec'] = seccomp.Profile(\n"
        "    'deny-exec', seccomp.SCMP_ACT_ALLOW, ('execve',))\n"
        "import runner\n"
        "installed = seccomp.install_or_error('deny-exec')\n"
        "if not installed.get('installed'):\n"
        "    print(json.dumps({'install_failed': installed.get('error')}))\n"
        "    raise SystemExit(3)\n"
        "print(json.dumps(runner._workflow()))\n"
    )
    done = subprocess.run(
        [sys.executable, "-I", "-c", script],
        capture_output=True,
        text=True,
        timeout=120,
    )
    lines = [line for line in done.stdout.splitlines() if line.strip()]
    assert lines, f"the workflow probe printed nothing: {done.stderr}"
    payload = json.loads(lines[-1])
    _require_seccomp_install(payload)
    _assert_execve_was_refused(payload)


class _FakeProc:
    """A /proc/self/fd that answers the way the test needs it to."""

    def __init__(self, entries: dict[str, str | OSError]) -> None:
        self.entries = entries

    def listdir(self, _path: str) -> list[str]:
        return sorted(self.entries)

    def readlink(self, path: str) -> str:
        answer = self.entries[path.rsplit("/", 1)[-1]]
        if isinstance(answer, OSError):
            raise answer
        return answer


def _fd_inventory(fake: _FakeProc) -> tuple[dict, dict]:
    import integration

    namespace: dict = {"os": fake, "errno": errno}
    exec(integration._FD_INVENTORY, namespace)  # the sandbox runs this source
    raw = namespace["fds"]()
    return namespace["fd_inventory"](raw), raw


def test_a_descriptor_that_vanished_between_the_listing_and_the_read_is_a_race() -> None:
    import integration

    fake = _FakeProc({"3": FileNotFoundError(errno.ENOENT, "gone"), "4": "/dev/null"})
    inventory, raw = _fd_inventory(fake)
    # The descriptor that disappeared is skipped: it is a race of the
    # inventory, and not a broken contract.
    assert raw["vanished"] == ["3"], raw
    assert raw["errors"] == {}, raw
    assert raw["descriptors"] == {"4": "/dev/null"}, raw
    assert inventory["complete"] is True, inventory
    assert integration._fd_inventory_problems(inventory) == [], inventory


def test_a_descriptor_that_cannot_be_read_is_a_measurement_error() -> None:
    import integration

    fake = _FakeProc({"3": PermissionError(errno.EACCES, "denied")})
    inventory, raw = _fd_inventory(fake)
    assert raw["errors"], raw
    assert inventory["complete"] is False, inventory
    assert inventory["listed"] == inventory["classified"], inventory
    # An incomplete inventory can never be a `supported` result.
    assert integration._fd_inventory_problems(inventory), inventory


def test_a_descriptor_that_was_read_is_classified() -> None:
    import integration

    fake = _FakeProc({"0": "/dev/null", "1": "/dev/null", "2": "/dev/null", "3": "socket:[99]"})
    inventory, raw = _fd_inventory(fake)
    assert raw["descriptors"]["3"] == "socket:[99]", raw
    assert inventory["complete"] is True, inventory
    assert inventory["listed"] == inventory["classified"], inventory
    problems = integration._fd_problems(raw["descriptors"], {"0", "1", "2"}, "socket:[1234]")
    assert any("unexpected inherited descriptor" in item for item in problems), problems
    assert any("socket" in item for item in problems), problems


def test_an_unidentified_descriptor_is_present_and_not_missing() -> None:
    import integration

    fake = _FakeProc(
        {
            "0": "/dev/null",
            "1": "/dev/null",
            "2": "/dev/null",
            "3": PermissionError(errno.EACCES, "denied"),
        }
    )
    inventory, raw = _fd_inventory(fake)
    problems = integration._fd_problems(raw["descriptors"], {"0", "1", "2"}, "socket:[1234]")
    # The descriptor IS there: it is not a missing contract descriptor, and
    # its target is not known.
    assert not any("missing contract descriptors" in item for item in problems), problems
    assert any("could not be identified" in item for item in problems), problems
    # The descriptor is counted EXACTLY once: it is neither lost nor counted
    # twice, so the only failure is the failed measurement itself.
    assert inventory["listed"] == inventory["classified"], inventory
    inventory_problems = integration._fd_inventory_problems(inventory)
    assert inventory_problems, inventory
    assert not any("not every listed descriptor" in item for item in inventory_problems), inventory


def test_the_inherited_socket_server_thread_stops_when_the_probe_is_over() -> None:
    import integration

    listener, client, port, inode, thread, stop = integration._start_inherited_socket()
    try:
        assert port > 0
        assert inode.startswith("socket:")
        stop.set()
        thread.join(timeout=5)
        assert not thread.is_alive(), "the server thread outlived the probe"
    finally:
        stop.set()
        with contextlib.suppress(OSError):
            client.close()
        with contextlib.suppress(OSError):
            listener.close()
        thread.join(timeout=5)


def test_the_inherited_socket_server_thread_ends_when_the_data_arrives() -> None:
    import integration

    listener, client, _port, _inode, thread, stop = integration._start_inherited_socket()
    try:
        client.sendall(b"hello")
        thread.join(timeout=5)
        assert not thread.is_alive(), "the server thread outlived the connection"
    finally:
        stop.set()
        with contextlib.suppress(OSError):
            client.close()
        with contextlib.suppress(OSError):
            listener.close()
        thread.join(timeout=5)


def test_an_accept_error_ends_the_inherited_socket_server_thread() -> None:
    import integration

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(0.2)
    listener.close()
    stop = threading.Event()
    thread = threading.Thread(
        target=integration._inherited_socket_server, args=(listener, stop), daemon=True
    )
    thread.start()
    thread.join(timeout=5)
    assert not thread.is_alive(), "the server thread outlived the refused accept"


def test_a_connect_error_leaves_no_thread_behind(monkeypatch) -> None:
    import integration

    class _Refusing(socket.socket):
        def connect(self, address):  # type: ignore[override]
            raise OSError(errno.ECONNREFUSED, "refused")

    monkeypatch.setattr(integration.socket, "socket", _Refusing)
    before = threading.active_count()
    with pytest.raises(OSError):
        integration._start_inherited_socket()
    assert threading.active_count() == before, "the failed control left a thread behind"


def test_the_cleanup_of_the_probe_reports_its_failures_without_raising() -> None:
    import integration

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(0.2)
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    stop = threading.Event()
    stuck = threading.Event()

    def _never_ends() -> None:
        stuck.wait(30)

    thread = threading.Thread(target=_never_ends, daemon=True)
    thread.start()
    scratch = Path(tempfile.mkdtemp(prefix="poc-cleanup-probe-"))
    try:
        failures = integration._cleanup_probe(
            client, listener, stop, thread, scratch, join_timeout=0.1
        )
        # The cleanup failure is a fact that is RETURNED, and it never
        # replaces the reason of the scenario itself.
        assert failures, failures
        assert any("thread did not stop" in item for item in failures), failures
    finally:
        stuck.set()
        thread.join(timeout=5)
        with contextlib.suppress(OSError):
            client.close()
        with contextlib.suppress(OSError):
            listener.close()


def test_a_cleanup_failure_is_not_hidden_by_a_successful_scenario(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import scenarios

    # A scenario that measured everything and could not clean up after
    # itself: the cleanup failure is a fact about the scenario, and it is
    # not hidden by the measurement.
    monkeypatch.setitem(
        scenarios.SCENARIOS,
        "host",
        lambda: {"measured": True, "scratch_cleanup_error": "the scratch is still there"},
    )
    assert scenarios.main(["host"]) == results.EXIT_FAILED
    record = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert record["state"] == "failed", record
    # The measurement is kept, and so is the reason of the cleanup.
    assert record["evidence"]["measurement"]["measured"] is True, record
    assert "scratch_cleanup_error" in record["reason"], record


# --- The scan of the processes, and the cleanup it proves --------------------
#
# The scan of the processes is a MEASUREMENT, and it has the same contract
# as every other measurement here: what it did not read is not an absence,
# and an unknown state is never an empty list.


def _stat_line(
    pid: int,
    pgid: int,
    *,
    ppid: int = 1,
    state: str = "S",
    starttime: str = "424242",
) -> str:
    """A /proc/<pid>/stat line, in the kernel's own format."""

    fields = [state, str(ppid), str(pgid)] + ["0"] * 16 + [starttime]
    return f"{pid} (python3) " + " ".join(fields)


class _FakeProcTree:
    """A fake /proc: one directory per pid, with the files the test needs.

    The files answer with their content or with the ERROR the test needs
    them to answer with, and every read is recorded, so a test can prove
    that a file was NOT read.
    """

    def __init__(self, root: Path, files: dict[tuple[str, str], str | bytes | OSError]):
        self.root = root
        self.files = files
        self.read: list[tuple[str, str]] = []

    def _answer(self, path: Path) -> str | bytes | OSError:
        key = (path.parent.name, path.name)
        self.read.append(key)
        value = self.files.get(key)
        if value is None:
            raise FileNotFoundError(errno.ENOENT, f"no such file: {path}")
        if isinstance(value, OSError):
            raise value
        return value

    def text(self, path: Path) -> str:
        value = self._answer(path)
        return value.decode() if isinstance(value, bytes) else str(value)

    def binary(self, path: Path) -> bytes:
        value = self._answer(path)
        return value if isinstance(value, bytes) else str(value).encode()


def _fake_proc(
    tmp_path: Path, pids: list[str], files: dict[tuple[str, str], str | bytes | OSError]
) -> tuple[Path, _FakeProcTree]:
    """A fake /proc tree, and the reader that answers for it."""

    root = tmp_path / "proc"
    root.mkdir(exist_ok=True)
    for pid in pids:
        (root / pid).mkdir(exist_ok=True)
    return root, _FakeProcTree(root, files)


def _install_fake_proc(monkeypatch: pytest.MonkeyPatch, fake: _FakeProcTree) -> None:
    """The scan reads /proc through these two seams, and the test owns them."""

    module = sys.modules[__name__]
    monkeypatch.setattr(module, "_read_proc_text", fake.text)
    monkeypatch.setattr(module, "_read_proc_bytes", fake.binary)


def test_a_process_that_vanished_while_the_scan_walked_proc_is_a_race(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root, fake = _fake_proc(
        tmp_path,
        ["4242"],
        {("4242", "stat"): FileNotFoundError(errno.ENOENT, "the process ended")},
    )
    _install_fake_proc(monkeypatch, fake)
    scan = _scan_session(4242, "token", root=root)
    # The race is not a survivor, and it does not make the scan incomplete.
    assert scan["survivors"] == [], scan
    assert scan["complete"] is True, scan
    assert scan["errors"] == [], scan


def test_a_stat_that_cannot_be_read_is_not_the_absence_of_a_process(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root, fake = _fake_proc(
        tmp_path,
        ["4242"],
        {("4242", "stat"): PermissionError(errno.EACCES, "denied")},
    )
    _install_fake_proc(monkeypatch, fake)
    scan = _scan_session(4242, "token", root=root)
    # The measurement is INCOMPLETE: the absence is not proven.
    assert scan["survivors"] == [], scan
    assert scan["complete"] is False, scan
    assert scan["errors"], scan
    assert scan["errors"][0]["errno"] == errno.EACCES, scan


def test_a_malformed_stat_is_not_the_absence_of_a_process(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root, fake = _fake_proc(
        tmp_path,
        ["4242"],
        {("4242", "stat"): "4242 (python3) S 1"},
    )
    _install_fake_proc(monkeypatch, fake)
    scan = _scan_session(4242, "token", root=root)
    assert scan["survivors"] == [], scan
    assert scan["complete"] is False, scan
    assert scan["errors"], scan


def test_the_environment_of_another_group_is_not_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root, fake = _fake_proc(
        tmp_path,
        ["1", "4242"],
        {
            ("1", "stat"): _stat_line(1, 999),
            # The environment of a process of another group would fail here
            # if it were read at all.
            ("1", "environ"): PermissionError(errno.EACCES, "denied"),
            ("4242", "stat"): _stat_line(4242, 4242),
            ("4242", "environ"): b"OTHER=1\n",
        },
    )
    _install_fake_proc(monkeypatch, fake)
    scan = _scan_session(4242, "token", root=root)
    assert scan["complete"] is True, scan
    assert scan["survivors"] == [], scan
    # The environment of the process of the other group was never read.
    assert ("1", "environ") not in fake.read, fake.read


def test_an_environment_that_cannot_be_read_makes_the_scan_incomplete(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root, fake = _fake_proc(
        tmp_path,
        ["4242"],
        {
            ("4242", "stat"): _stat_line(4242, 4242),
            ("4242", "environ"): PermissionError(errno.EACCES, "denied"),
        },
    )
    _install_fake_proc(monkeypatch, fake)
    scan = _scan_session(4242, "token", root=root)
    assert scan["complete"] is False, scan
    assert scan["errors"], scan
    assert scan["errors"][0]["what"] == "environ", scan


def test_a_zombie_of_the_session_is_not_an_active_survivor(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root, fake = _fake_proc(
        tmp_path,
        ["4242"],
        {
            ("4242", "stat"): _stat_line(4242, 4242, state="Z"),
            # The kernel refuses the environment of a zombie: the scan does
            # not read it, and a terminated process is not an unknown one.
            ("4242", "environ"): PermissionError(errno.EACCES, "denied"),
        },
    )
    _install_fake_proc(monkeypatch, fake)
    scan = _scan_session(4242, "token", root=root)
    assert scan["complete"] is True, scan
    assert scan["survivors"] == [], scan
    assert ("4242", "environ") not in fake.read, fake.read


def test_a_complete_scan_without_session_processes_confirms_the_absence(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root, fake = _fake_proc(
        tmp_path,
        ["4242"],
        {
            ("4242", "stat"): _stat_line(4242, 4242),
            ("4242", "environ"): b"OTHER=1\n",
        },
    )
    _install_fake_proc(monkeypatch, fake)
    scan = _scan_session(4242, "token", root=root)
    assert scan["complete"] is True, scan
    assert scan["errors"] == [], scan
    assert scan["survivors"] == [], scan


def test_a_process_of_the_session_is_a_survivor_with_a_stable_identity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root, fake = _fake_proc(
        tmp_path,
        ["4242"],
        {
            ("4242", "stat"): _stat_line(4242, 4242, ppid=7, starttime="987654"),
            ("4242", "environ"): b"POC_NS_RUN_TOKEN=token\n",
        },
    )
    _install_fake_proc(monkeypatch, fake)
    scan = _scan_session(4242, "token", root=root)
    assert scan["complete"] is True, scan
    assert scan["survivors"] == [{"pid": 4242, "starttime": "987654", "state": "S", "ppid": 7}], (
        scan
    )


def test_an_incomplete_scan_does_not_prove_a_cleanup(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    root, fake = _fake_proc(
        tmp_path,
        ["4242"],
        {("4242", "stat"): PermissionError(errno.EACCES, "denied")},
    )
    _install_fake_proc(monkeypatch, fake)
    cleanup = _cleanup_session(4242, "token", root=root, deadline_seconds=0.1)
    assert cleanup["complete"] is False, cleanup
    assert cleanup["proven"] is False, cleanup
    assert cleanup["errors"], cleanup


def test_a_process_that_could_not_be_signalled_is_not_a_survivor_when_it_is_gone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scans: list[int] = []

    def fake_scan(_pgid: int, _token: str, **_kwargs: object) -> dict:
        scans.append(1)
        if len(scans) == 1:
            return {
                "survivors": [{"pid": 4242, "starttime": "1", "state": "S", "ppid": 1}],
                "complete": True,
                "errors": [],
                "scanned": 1,
            }
        return {"survivors": [], "complete": True, "errors": [], "scanned": 1}

    monkeypatch.setattr(sys.modules[__name__], "_scan_session", fake_scan)
    monkeypatch.setattr(
        process_identity,
        "signal_verified",
        lambda _identity, _signum: {"sent": False, "reason": "no stable host identity"},
    )
    cleanup = _cleanup_session(4242, "token", deadline_seconds=1.0)
    # The signal could not be sent, but the process was gone: it is not a
    # survivor, and the cleanup is proven by the scan that followed it.
    assert cleanup["signals"] == [
        {"pid": 4242, "sent": False, "reason": "no stable host identity"}
    ], cleanup
    assert cleanup["after"]["survivors"] == [], cleanup
    assert cleanup["proven"] is True, cleanup


def test_a_remaining_process_does_not_prove_a_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_scan(_pgid: int, _token: str, **_kwargs: object) -> dict:
        return {
            "survivors": [{"pid": 4242, "starttime": "1", "state": "S", "ppid": 1}],
            "complete": True,
            "errors": [],
            "scanned": 1,
        }

    monkeypatch.setattr(sys.modules[__name__], "_scan_session", fake_scan)
    cleanup = _cleanup_session(4242, "token", deadline_seconds=0.1)
    assert cleanup["after"]["survivors"], cleanup
    assert cleanup["proven"] is False, cleanup


def test_an_incomplete_rescan_does_not_prove_a_cleanup(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_scan(_pgid: int, _token: str, **_kwargs: object) -> dict:
        return {
            "survivors": [],
            "complete": False,
            "errors": [{"what": "stat", "error": "denied"}],
            "scanned": 0,
        }

    monkeypatch.setattr(sys.modules[__name__], "_scan_session", fake_scan)
    cleanup = _cleanup_session(4242, "token", deadline_seconds=0.1)
    assert cleanup["complete"] is False, cleanup
    assert cleanup["proven"] is False, cleanup


def test_the_original_error_is_not_lost_when_the_cleanup_fails() -> None:
    original = RuntimeError("the scenario broke")
    _report_cleanup_failures(["the cleanup was not proven"], original)
    # The original error is still the error of the run, and the failure of
    # the cleanup travels beside it.
    assert str(original) == "the scenario broke"
    assert any("the cleanup was not proven" in note for note in original.__notes__)


def test_a_cleanup_failure_without_an_original_error_fails_the_run() -> None:
    with pytest.raises(pytest.fail.Exception):
        _report_cleanup_failures(["the cleanup was not proven"], None)


def test_an_incomplete_final_scan_is_a_cleanup_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def fake_scan(_pgid: int, _token: str, **_kwargs: object) -> dict:
        return {
            "survivors": [],
            "complete": False,
            "errors": [{"what": "stat", "error": "denied"}],
            "scanned": 0,
        }

    monkeypatch.setattr(sys.modules[__name__], "_scan_session", fake_scan)

    class _Finished:
        pid = 4242

        def poll(self) -> int:
            return 0

    failures = _finish_harness_run(_Finished(), "token", tmp_path / "scratch", "scenario")
    # The absence of leftover processes was NOT proven: that is a failure of
    # the run, and it is reported as one.
    assert failures, failures
    assert any("not proven" in failure for failure in failures), failures


def test_a_cleanup_that_was_not_proven_is_a_cleanup_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    survivor = {"pid": 4242, "starttime": "1", "state": "S", "ppid": 1}

    def fake_scan(_pgid: int, _token: str, **_kwargs: object) -> dict:
        return {
            "survivors": [survivor],
            "complete": True,
            "errors": [],
            "scanned": 1,
        }

    monkeypatch.setattr(sys.modules[__name__], "_scan_session", fake_scan)
    monkeypatch.setattr(
        sys.modules[__name__],
        "_cleanup_session",
        lambda *_args, **_kwargs: {
            "before": {"survivors": [survivor], "complete": True, "errors": [], "scanned": 1},
            "after": {"survivors": [survivor], "complete": True, "errors": [], "scanned": 1},
            "signals": [],
            "complete": True,
            "proven": False,
            "errors": [],
        },
    )

    class _Finished:
        pid = 4242

        def poll(self) -> int:
            return 0

    failures = _finish_harness_run(_Finished(), "token", tmp_path / "scratch", "scenario")
    # A process of the session that is still there is a failure of the run.
    assert failures, failures
    assert any("left active processes" in failure for failure in failures), failures


def test_an_unavailable_seccomp_allows_a_skip() -> None:
    with pytest.raises(pytest.skip.Exception):
        _seccomp_preflight(layers.Answer(False, errno.EPERM, "a seccomp filter was refused"))


def test_a_seccomp_without_libseccomp_allows_a_visible_skip() -> None:
    with pytest.raises(pytest.skip.Exception):
        _seccomp_preflight(layers.Answer(False, None, "libseccomp is not available", missing=True))


def test_a_seccomp_preflight_that_failed_is_not_a_skip() -> None:
    # The preflight knows nothing about the host: it is a failure, and it is
    # not a skip that reads like an absent seccomp.
    with pytest.raises(pytest.fail.Exception):
        _seccomp_preflight(layers.Answer(False, errno.EIO, "the seccomp probe itself failed"))


def test_an_available_seccomp_is_not_skipped() -> None:
    # The preflight said seccomp works on this host: the probe must not skip.
    _seccomp_preflight(layers.Answer(True, None, ""))


def test_a_filter_that_does_not_install_after_the_preflight_fails_the_test() -> None:
    with pytest.raises(pytest.fail.Exception):
        _require_seccomp_install({"install_failed": "libseccomp refused the profile"})
    # A filter that installed is not a failure of the test.
    _require_seccomp_install({"exec": {"ok": False, "state": "refused", "errno": errno.EPERM}})


def test_a_proc_that_cannot_be_walked_is_not_the_absence_of_a_process(tmp_path: Path) -> None:
    # A /proc that cannot be enumerated at all: the scan walked nothing, and
    # it proves nothing.
    broken = tmp_path / "broken-proc"
    broken.write_text("this is not a directory")
    scan = _scan_session(4242, "token", root=broken)
    assert scan["survivors"] == [], scan
    assert scan["complete"] is False, scan
    assert scan["errors"], scan
    assert scan["errors"][0]["what"] == "proc", scan


def test_a_stat_with_an_unparsable_pgid_is_not_the_absence_of_a_process(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fields = ["S", "1", "not-a-pgid"] + ["0"] * 16 + ["424242"]
    root, fake = _fake_proc(
        tmp_path,
        ["4242"],
        {("4242", "stat"): "4242 (python3) " + " ".join(fields)},
    )
    _install_fake_proc(monkeypatch, fake)
    scan = _scan_session(4242, "token", root=root)
    # The process may be there, and the scan could not read its group: the
    # observation is incomplete, and it is not an empty list of survivors.
    assert scan["survivors"] == [], scan
    assert scan["complete"] is False, scan
    assert scan["errors"], scan


def test_an_incomplete_scan_before_the_signals_does_not_prove_a_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scans: list[int] = []

    def fake_scan(_pgid: int, _token: str, **_kwargs: object) -> dict:
        scans.append(1)
        if len(scans) == 1:
            # The first walk could not read everything: the processes it did
            # not read were never even signalled.
            return {
                "survivors": [],
                "complete": False,
                "errors": [{"what": "stat", "error": "denied"}],
                "scanned": 0,
            }
        return {"survivors": [], "complete": True, "errors": [], "scanned": 1}

    monkeypatch.setattr(sys.modules[__name__], "_scan_session", fake_scan)
    cleanup = _cleanup_session(4242, "token", deadline_seconds=1.0)
    assert cleanup["after"]["complete"] is True, cleanup
    assert cleanup["proven"] is False, cleanup


def test_the_deadline_of_the_cleanup_ends_an_unproven_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_scan(_pgid: int, _token: str, **_kwargs: object) -> dict:
        return {
            "survivors": [{"pid": 4242, "starttime": "1", "state": "S", "ppid": 1}],
            "complete": True,
            "errors": [],
            "scanned": 1,
        }

    monkeypatch.setattr(sys.modules[__name__], "_scan_session", fake_scan)
    cleanup = _cleanup_session(4242, "token", deadline_seconds=0.1)
    assert cleanup["deadline_expired"] is True, cleanup
    assert cleanup["proven"] is False, cleanup


def test_a_run_that_ended_with_an_incomplete_scan_is_not_a_success() -> None:
    scan = {
        "survivors": [],
        "complete": False,
        "errors": [{"what": "stat", "error": "denied"}],
        "scanned": 0,
    }
    # The absence of the processes of the run was NOT proven: the run does
    # not return its record as a success.
    with pytest.raises(pytest.fail.Exception):
        _assert_no_leftovers("scenario", 4242, "token", scan, "")


def test_a_run_that_ended_with_a_survivor_is_not_a_success() -> None:
    scan = {
        "survivors": [{"pid": 4242, "starttime": "1", "state": "S", "ppid": 1}],
        "complete": True,
        "errors": [],
        "scanned": 1,
    }
    with pytest.raises(pytest.fail.Exception):
        _assert_no_leftovers("scenario", 4242, "token", scan, "")


def test_the_scratch_base_of_an_unproven_run_is_kept(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def fake_scan(_pgid: int, _token: str, **_kwargs: object) -> dict:
        return {
            "survivors": [],
            "complete": False,
            "errors": [{"what": "stat", "error": "denied"}],
            "scanned": 0,
        }

    monkeypatch.setattr(sys.modules[__name__], "_scan_session", fake_scan)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    (scratch / "evidence").write_text("the evidence of the run")

    class _Finished:
        pid = 4242

        def poll(self) -> int:
            return 0

    failures = _finish_harness_run(_Finished(), "token", scratch, "scenario")
    assert failures, failures
    # The scratch of the run is kept: the evidence of an unproven run is
    # not thrown away.
    assert scratch.exists(), failures


def test_the_scratch_base_of_a_proven_run_is_removed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def fake_scan(_pgid: int, _token: str, **_kwargs: object) -> dict:
        return {"survivors": [], "complete": True, "errors": [], "scanned": 1}

    monkeypatch.setattr(sys.modules[__name__], "_scan_session", fake_scan)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    (scratch / "evidence").write_text("the evidence of the run")

    class _Finished:
        pid = 4242

        def poll(self) -> int:
            return 0

    failures = _finish_harness_run(_Finished(), "token", scratch, "scenario")
    assert failures == [], failures
    assert not scratch.exists(), failures


def test_the_scratch_base_of_a_cleaned_run_is_removed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    scans: list[int] = []

    def fake_scan(_pgid: int, _token: str, **_kwargs: object) -> dict:
        scans.append(1)
        if len(scans) == 1:
            # The final scan still found a survivor of the run.
            return {
                "survivors": [{"pid": 4242, "starttime": "1", "state": "S", "ppid": 1}],
                "complete": True,
                "errors": [],
                "scanned": 1,
            }
        return {"survivors": [], "complete": True, "errors": [], "scanned": 1}

    monkeypatch.setattr(sys.modules[__name__], "_scan_session", fake_scan)
    scratch = tmp_path / "scratch"
    scratch.mkdir()

    class _Finished:
        pid = 4242

        def poll(self) -> int:
            return 0

    failures = _finish_harness_run(_Finished(), "token", scratch, "scenario")
    # The cleanup was proven by a complete scan that found nothing: the run
    # is clean, and its scratch may go away.
    assert failures == [], failures
    assert not scratch.exists(), failures


# --- The mount table, and the measurements it carries ------------------------
#
# The mount table is a MEASUREMENT: a table that could not be read is NOT an
# empty table, and only a table that was read may be read as "nothing is
# mounted here" or "nothing propagates here".


_MOUNTINFO_ROW = "36 35 98:0 / /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue"


def _fake_mountinfo(monkeypatch: pytest.MonkeyPatch, answer: str | OSError) -> None:
    """The mount table of the test: a text, or a failure to read it.

    Every other path is answered by the real one, so that the fake is only
    about the mount table and about the errno of its failure.
    """

    original = Path.read_text

    def read_text(self: Path, *args: object, **kwargs: object) -> str:
        if str(self) == "/proc/self/mountinfo":
            if isinstance(answer, OSError):
                raise answer
            return answer
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read_text)


def test_the_mount_table_that_was_read_returns_its_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_mountinfo(monkeypatch, _MOUNTINFO_ROW + "\n")
    rows = linux.mountinfo()
    assert rows == [
        {
            "mount_point": "/mnt2",
            "propagation": ["master:1"],
            "fstype": "ext3",
            "options": "rw,noatime",
        }
    ], rows


def test_an_empty_mount_table_that_was_read_returns_no_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_mountinfo(monkeypatch, "")
    # The table was read, and it had no row: that is the only empty answer.
    assert linux.mountinfo() == []


@pytest.mark.parametrize(
    ("failure", "errno_value"),
    [
        (PermissionError(errno.EACCES, os.strerror(errno.EACCES)), errno.EACCES),
        (OSError(errno.EIO, os.strerror(errno.EIO)), errno.EIO),
    ],
)
def test_a_mount_table_that_cannot_be_read_is_not_an_empty_table(
    monkeypatch: pytest.MonkeyPatch, failure: OSError, errno_value: int
) -> None:
    _fake_mountinfo(monkeypatch, failure)
    # The error travels to the caller, with its errno: an unreadable mount
    # table is never the empty list of its rows.
    with pytest.raises(OSError) as raised:
        linux.mountinfo()
    assert raised.value.errno == errno_value, raised.value


def test_a_mount_point_that_cannot_be_checked_is_not_a_mount_point(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _fake_mountinfo(monkeypatch, PermissionError(errno.EACCES, os.strerror(errno.EACCES)))
    # `False` here would be a PROOF that nothing is mounted on the path, and
    # the mount table that would prove it was never read.
    with pytest.raises(OSError):
        scenarios._is_a_mount_point(str(tmp_path))


def test_the_setup_of_a_private_root_needs_a_mount_table_it_could_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_mountinfo(monkeypatch, PermissionError(errno.EACCES, os.strerror(errno.EACCES)))
    # The propagation of the root is the measurement of this setup, and an
    # unreadable mount table does not measure it.
    with pytest.raises(OSError):
        runner_module._setup_mount_private()


def test_a_runner_that_cannot_read_the_mount_table_refuses_to_measure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _fake_mountinfo(monkeypatch, PermissionError(errno.EACCES, os.strerror(errno.EACCES)))
    report_path = tmp_path / "report.json"
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps({"report": str(report_path), "setup": {}}))
    code = runner_module.main([str(spec_path)])
    # The runner does not report a measurement it could not make: it refuses
    # and it keeps the errno of the failure.
    assert code == 1
    report = json.loads(report_path.read_text())
    assert "the mount table could not be read" in report["refused"], report
    assert report["mountinfo_error"]["errno"] == errno.EACCES, report
    # The report carries no rows of a mount table that was never read.
    assert not report.get("mountinfo"), report


def test_a_scenario_that_cannot_read_the_mount_table_is_a_failed_measurement(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken() -> dict:
        raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))

    monkeypatch.setitem(scenarios.SCENARIOS, "mount", broken)
    code = scenarios.main(["mount"])
    # The measurement that could not be made is a failure, and never a
    # `supported` record that nobody observed.
    assert code == results.EXIT_FAILED
    record = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert record["state"] == results.FAILED, record


# --- The handshake of the spawn, and the ownership of the child ---------------
#
# The parent owns the child from the fork until it hands the pid over.  A
# failure of the handshake - and an interruption of the parent as well - must
# not leave a child behind and must not leave a descriptor of the parent open.


class _SpawnProbe:
    """The pipes and the child of one spawn, so that a test can see them.

    The pipes are recorded as they are made, the child as it is forked and
    the descriptors as they are closed.  Everything else is the real kernel:
    the test watches the spawn, it never fakes a process.
    """

    # The role of every descriptor of a spawn: the pair of the pipe and the
    # side of it.  A test can name a descriptor without knowing its number.
    _ROLES: typing.ClassVar[dict[str, tuple[int, int]]] = {
        "up_read": (0, 0),
        "up_write": (0, 1),
        "go_read": (1, 0),
        "go_write": (1, 1),
    }

    def __init__(self) -> None:
        self.pipes: list[tuple[int, int]] = []
        self.pids: list[int] = []
        self.closed: list[int] = []
        self.parent_closed: list[int] = []
        self.refuse: set[str] = set()
        self.refused: list[int] = []
        self.parent_pid = os.getpid()
        self._real_close = os.close

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        real_pipe = os.pipe
        real_fork = os.fork
        real_close = os.close

        def pipe() -> tuple[int, int]:
            pair = real_pipe()
            self.pipes.append(pair)
            return pair

        def fork() -> int:
            pid = real_fork()
            self.pids.append(pid)
            return pid

        def close(fd: int) -> None:
            self.closed.append(fd)
            if os.getpid() == self.parent_pid:
                self.parent_closed.append(fd)
                if self.role_of(fd) in self.refuse:
                    # The close of the parent fails: the descriptor stays
                    # ambiguous and the child is not affected.
                    self.refused.append(fd)
                    raise OSError(errno.EIO, f"the descriptor {fd} was not closed")
            real_close(fd)

        monkeypatch.setattr(os, "pipe", pipe)
        monkeypatch.setattr(os, "fork", fork)
        monkeypatch.setattr(os, "close", close)

    def role_of(self, fd: int) -> str | None:
        """The name of a descriptor of the spawn, if it is one of ours."""

        for name, (pair, side) in self._ROLES.items():
            if len(self.pipes) > pair and self.pipes[pair][side] == fd:
                return name
        return None

    def parent_fds(self) -> list[int]:
        """Every descriptor the parent of the spawn owned."""

        return [fd for pair in self.pipes for fd in pair]

    def child_pid(self) -> int:
        for pid in self.pids:
            if pid > 0:
                return pid
        raise AssertionError("the spawn forked no child")

    def leftovers(self) -> None:
        """The test reaps what the run left, so that a test leaves no corpse."""

        for pid in self.pids:
            if pid <= 0:
                continue
            with contextlib.suppress(OSError):
                os.kill(pid, 9)
            with contextlib.suppress(OSError):
                os.waitpid(pid, 0)
        # A close that failed leaves the descriptor open in the test process.
        for fd in self.refused:
            with contextlib.suppress(OSError):
                self._real_close(fd)


def _assert_every_descriptor_of_the_parent_is_closed(probe: _SpawnProbe) -> None:
    # Every descriptor the parent owned is closed by the parent: the
    # handshake pipe of the parent does not survive the failure of the
    # handshake.
    for fd in probe.parent_fds():
        assert fd in probe.parent_closed, (fd, probe.parent_closed)


def _assert_the_child_is_gone(probe: _SpawnProbe) -> None:
    # The child was stopped and reaped by the cleanup of the spawn: the pid
    # names no process of this parent any more.
    with pytest.raises(ChildProcessError):
        os.waitpid(probe.child_pid(), os.WNOHANG)


def _spawn_a_child(layers_of_the_profile: tuple[str, ...], scratch: Path) -> int:
    return layers.spawn(
        layers.Profile(layers=layers_of_the_profile),
        {"setup": {}},
        scratch,
        argv=[sys.executable, "-c", "pass"],
    )


def test_an_exception_during_the_handshake_leaves_no_child_and_no_descriptor(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    probe = _SpawnProbe()
    probe.install(monkeypatch)
    real_select = select.select

    def failing_select(read_fds: object = (), *_args: object, **_kwargs: object) -> object:
        if any(fd in probe.parent_fds() for fd in (read_fds or ())):  # type: ignore[union-attr]
            raise OSError(errno.EIO, "the handshake could not be watched")
        return real_select(*read_fds)  # type: ignore[arg-type]

    monkeypatch.setattr(select, "select", failing_select)
    try:
        with pytest.raises(OSError) as failure:
            _spawn_a_child(("user",), tmp_path)
        # The error of the observation is the error of the run.
        assert failure.value.errno == errno.EIO, failure.value
        _assert_every_descriptor_of_the_parent_is_closed(probe)
        _assert_the_child_is_gone(probe)
    finally:
        probe.leftovers()


def test_a_child_that_never_signals_is_not_left_behind(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    probe = _SpawnProbe()
    probe.install(monkeypatch)
    real_select = select.select

    def empty_select(read_fds: object = (), *_args: object, **_kwargs: object) -> object:
        if any(fd in probe.parent_fds() for fd in (read_fds or ())):  # type: ignore[union-attr]
            return ([], [], [])
        return real_select(*read_fds)  # type: ignore[arg-type]

    monkeypatch.setattr(select, "select", empty_select)
    try:
        with pytest.raises(layers.LayerBroken) as failure:
            _spawn_a_child(("user",), tmp_path)
        assert "never signalled" in str(failure.value), failure.value
        _assert_every_descriptor_of_the_parent_is_closed(probe)
        _assert_the_child_is_gone(probe)
    finally:
        probe.leftovers()


def test_a_mapping_that_fails_leaves_no_child_and_no_descriptor(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _needs("user")
    probe = _SpawnProbe()
    probe.install(monkeypatch)

    def failing_map(_pid: int, _mode: str) -> str:
        raise OSError(errno.EACCES, "the uid map was refused")

    monkeypatch.setattr(layers, "_map_user_namespace", failing_map)
    try:
        with pytest.raises(OSError) as failure:
            _spawn_a_child(("user",), tmp_path)
        assert failure.value.errno == errno.EACCES, failure.value
        _assert_every_descriptor_of_the_parent_is_closed(probe)
        _assert_the_child_is_gone(probe)
    finally:
        probe.leftovers()


def test_a_release_that_cannot_be_written_leaves_no_child_and_no_descriptor(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _needs("user")
    probe = _SpawnProbe()
    probe.install(monkeypatch)
    real_write = os.write

    def failing_write(fd: int, data: bytes) -> int:
        if data == b"G":
            raise OSError(errno.EPIPE, "the child is gone")
        return real_write(fd, data)

    monkeypatch.setattr(os, "write", failing_write)
    try:
        with pytest.raises(layers.LayerBroken) as failure:
            _spawn_a_child(("user",), tmp_path)
        assert "was not released to the child" in str(failure.value), failure.value
        _assert_every_descriptor_of_the_parent_is_closed(probe)
        _assert_the_child_is_gone(probe)
    finally:
        probe.leftovers()


def test_a_keyboard_interrupt_during_the_mapping_leaves_no_child(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _needs("user")
    probe = _SpawnProbe()
    probe.install(monkeypatch)

    def interrupting_map(_pid: int, _mode: str) -> str:
        raise KeyboardInterrupt("the parent was interrupted")

    monkeypatch.setattr(layers, "_map_user_namespace", interrupting_map)
    try:
        with pytest.raises(KeyboardInterrupt) as failure:
            _spawn_a_child(("user",), tmp_path)
        # The interruption is the reason of the failure, and not the cleanup.
        assert str(failure.value) == "the parent was interrupted", failure.value
        _assert_every_descriptor_of_the_parent_is_closed(probe)
        _assert_the_child_is_gone(probe)
    finally:
        probe.leftovers()


def test_a_cleanup_that_could_not_reap_the_child_does_not_hide_the_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _needs("user")
    probe = _SpawnProbe()
    probe.install(monkeypatch)

    def failing_map(_pid: int, _mode: str) -> str:
        raise OSError(errno.EACCES, "the uid map was refused")

    monkeypatch.setattr(layers, "_map_user_namespace", failing_map)
    # The cleanup of the child does not finish: the answer is TIMED OUT and
    # never a successful reap.
    monkeypatch.setattr(layers, "reap", lambda _pid: "TIMED OUT")
    try:
        with pytest.raises(OSError) as failure:
            _spawn_a_child(("user",), tmp_path)
        # The original failure is the failure of the run: the cleanup that did
        # not finish is a NOTE of it and never its replacement.
        assert failure.value.errno == errno.EACCES, failure.value
        notes = getattr(failure.value, "__notes__", [])
        assert any("cleanup could not stop and reap" in note for note in notes), notes
    finally:
        probe.leftovers()


def test_a_spawn_that_completes_the_handshake_hands_the_pid_to_the_caller(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _needs("user")
    probe = _SpawnProbe()
    probe.install(monkeypatch)
    try:
        pid = _spawn_a_child(("user",), tmp_path)
        # The ownership of the child travels to the caller with the pid.
        assert pid > 0, pid
        answer = layers.reap_status(pid, timeout=10.0)
        assert answer["state"] in ("REAPED", "GONE"), answer
    finally:
        probe.leftovers()


# --- The closes of the descriptors, and the errors of the closes ------------
#
# A close that fails is not a reason of a failure: it must not stop the
# closing of the other descriptors, it must not skip the cleanup of the
# child, and it must not replace the reason of the failure.


def test_a_descriptor_that_cannot_be_closed_does_not_leave_a_child(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _needs("user")
    probe = _SpawnProbe()
    probe.install(monkeypatch)
    probe.refuse.add("up_write")
    try:
        with pytest.raises(OSError) as failure:
            _spawn_a_child(("user",), tmp_path)
        # The error of the close is the error of the run.
        assert failure.value.errno == errno.EIO, failure.value
        # The child is still OURS: it is stopped and reaped, and it is not
        # left behind for a caller that never got the pid.
        _assert_the_child_is_gone(probe)
        # The other descriptors were closed anyway.
        _assert_every_descriptor_of_the_parent_is_closed(probe)
        # The error of the close is the error of the run.
        assert "was not closed" in str(failure.value), failure.value
    finally:
        probe.leftovers()


def test_a_close_that_fails_during_the_cleanup_does_not_skip_the_child(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _needs("user")
    probe = _SpawnProbe()
    probe.install(monkeypatch)
    probe.refuse.add("go_write")

    def failing_map(_pid: int, _mode: str) -> str:
        raise OSError(errno.EACCES, "the uid map was refused")

    monkeypatch.setattr(layers, "_map_user_namespace", failing_map)
    try:
        with pytest.raises(OSError) as failure:
            _spawn_a_child(("user",), tmp_path)
        # The failure of the handshake is the failure of the run: the close
        # that did not work is a NOTE of it and never its replacement.
        assert failure.value.errno == errno.EACCES, failure.value
        # The failure of the close did not skip the cleanup of the child.
        _assert_the_child_is_gone(probe)
        notes = getattr(failure.value, "__notes__", [])
        assert any("was not closed" in note for note in notes), notes
    finally:
        probe.leftovers()


def test_several_close_errors_do_not_stop_the_other_closes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _needs("user")
    probe = _SpawnProbe()
    probe.install(monkeypatch)
    probe.refuse.update({"up_write", "up_read"})

    def failing_map(_pid: int, _mode: str) -> str:
        raise OSError(errno.EACCES, "the uid map was refused")

    monkeypatch.setattr(layers, "_map_user_namespace", failing_map)
    try:
        with pytest.raises(OSError) as failure:
            _spawn_a_child(("user",), tmp_path)
        assert failure.value.errno == errno.EACCES, failure.value
        _assert_the_child_is_gone(probe)
        # Every descriptor of the parent was closed, and the two that failed
        # did not stop the others.
        _assert_every_descriptor_of_the_parent_is_closed(probe)
        notes = getattr(failure.value, "__notes__", [])
        assert sum("was not closed" in note for note in notes) == 2, notes
        # A descriptor that failed to close is not closed a second time: its
        # number may be reused by somebody else already.
        for fd in probe.refused:
            assert probe.parent_closed.count(fd) == 1, probe.parent_closed
    finally:
        probe.leftovers()


def test_the_original_interruption_survives_a_failure_of_a_close(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _needs("user")
    probe = _SpawnProbe()
    probe.install(monkeypatch)
    probe.refuse.add("up_write")

    def interrupting_map(_pid: int, _mode: str) -> str:
        raise KeyboardInterrupt("the parent was interrupted")

    monkeypatch.setattr(layers, "_map_user_namespace", interrupting_map)
    try:
        with pytest.raises(KeyboardInterrupt) as failure:
            _spawn_a_child(("user",), tmp_path)
        # The interruption is the reason of the failure, and not the close
        # that did not work and not the cleanup.
        assert str(failure.value) == "the parent was interrupted", failure.value
        _assert_the_child_is_gone(probe)
        notes = getattr(failure.value, "__notes__", [])
        assert any("was not closed" in note for note in notes), notes
    finally:
        probe.leftovers()


def test_a_close_that_fails_in_the_final_cleanup_does_not_replace_the_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _needs("user")
    probe = _SpawnProbe()
    probe.install(monkeypatch)
    probe.refuse.add("up_read")
    real_select = select.select

    def failing_select(read_fds: object = (), *_args: object, **_kwargs: object) -> object:
        if any(fd in probe.parent_fds() for fd in (read_fds or ())):  # type: ignore[union-attr]
            raise OSError(errno.ENODEV, "the handshake could not be watched")
        return real_select(*read_fds)  # type: ignore[arg-type]

    monkeypatch.setattr(select, "select", failing_select)
    try:
        with pytest.raises(OSError) as failure:
            _spawn_a_child(("user",), tmp_path)
        # The reason of the failure survives the failure of the close that
        # happened in the final cleanup.
        assert failure.value.errno == errno.ENODEV, failure.value
        _assert_the_child_is_gone(probe)
        notes = getattr(failure.value, "__notes__", [])
        assert any("was not closed" in note for note in notes), notes
    finally:
        probe.leftovers()


def test_a_successful_handshake_does_not_hand_the_pid_over_when_a_close_fails(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _needs("user")
    probe = _SpawnProbe()
    probe.install(monkeypatch)
    probe.refuse.add("up_read")
    try:
        with pytest.raises(OSError) as failure:
            _spawn_a_child(("user",), tmp_path)
        # The handshake was fine, but a descriptor of the parent was not
        # closed: the pid does NOT travel to the caller, the child is
        # cleaned up and the error of the close is reported.
        assert failure.value.errno == errno.EIO, failure.value
        _assert_the_child_is_gone(probe)
    finally:
        probe.leftovers()


# --- The syscall policy of the real workflow (issue #31) -------------------


def _consumer_scenario(name: str) -> dict:
    """Run a scenario that needs the pinned consumer, and read its record.

    The consumer checkout is a prerequisite: without it the measurement did
    not happen, and the record says `not-tested` - a skip locally, a failure
    in required mode.
    """

    reason = _bwrap_unavailable()
    if reason:
        if _parity_required():
            pytest.fail(f"the {name} scenario is required but there is no Bubblewrap: {reason}")
        _skip_not_tested(reason)
    proc = subprocess.run(
        [sys.executable, "-I", str(HERE / "scenarios.py"), name],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        env=os.environ.copy(),
    )
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    assert lines, f"the {name} scenario emitted no record: {proc.stderr}"
    record = json.loads(lines[-1])
    if record.get("state") == "not-tested":
        if _parity_required():
            pytest.fail(f"the {name} scenario is not-tested in required mode: {record}")
        pytest.skip(f"the {name} scenario is not-tested: {record.get('reason')}")
    return record


def test_the_real_agent_workflow_runs_under_the_syscall_policy() -> None:
    record = _consumer_scenario("syscall-policy")
    assert record["state"] == "supported", record
    policy = record["policy"]
    # The policy is EXPLICIT and LEAST-PRIVILEGE: an allow list, a refusal
    # for everything else, and names that libseccomp resolved.
    assert policy["engine"] == "libseccomp", record
    assert policy["default_action"] == "EPERM", record
    assert policy["required"], record
    assert not set(policy["required"]) & set(policy["dangerous"]), record
    # The workflow ran inside the consumer's own sandbox, under the policy,
    # and CHECKED its answers: a denied syscall that makes an answer wrong
    # is a failure of the workflow, not a success.
    under = record["under_the_policy"]
    assert under["returncode"] == 0, record
    assert under["problems"] == [], record
    assert under["answer"]["text"] == "the work", record
    assert under["answer"]["pid"] > 0, record
    # Every forbidden call was refused with the EXPECTED errno - and not
    # accepted on another errno.
    refusals = record["refusals"]
    assert refusals, record
    for name, answer in refusals.items():
        assert answer["errno"] == "EPERM", (name, record)
    # The refusals the POLICY made are the ones the kernel did not make
    # anyway: a call the kernel already refused proves nothing about the
    # policy, and the record keeps the two apart.
    allowed_before = {name for name, a in refusals.items() if a["baseline_errno"] != "EPERM"}
    refused_by_policy = {name for name, a in refusals.items() if a["the_policy_refused_it"]}
    assert allowed_before == refused_by_policy, record
    assert refused_by_policy, record
    for name in ("uname", "ptrace", "socket", "chroot", "mount", "unshare", "setuid"):
        assert name in refusals, (name, record)
    # FAIL CLOSED: an unresolved name, a filter the kernel refuses and a
    # policy without the exec all mean NO LAUNCH.
    closed = record["fail_closed"]
    assert closed["an_unresolved_name"]["refused"] is True, record
    assert closed["a_filter_the_kernel_refuses"]["the_command_ran"] is False, record
    assert closed["a_policy_without_the_exec"]["the_command_ran"] is False, record


def test_the_syscall_surface_is_measured_and_classified() -> None:
    import syscall_policy

    record = _consumer_scenario("syscall-surface")
    assert record["state"] == "supported", record
    required = set(record["required"])
    optional = set(record["optional"])
    # The policy is exactly the MEASURED required set: a name the workflow
    # does not need is not in the policy, and a name it does need is.
    assert required == set(syscall_policy.REQUIRED), record
    assert not required & optional, record
    assert optional <= set(syscall_policy.OPTIONAL), record
    surface = set(record["surface"]["names"])
    assert required <= surface, record
    # The optional ones are MEASURED to be optional: the workflow completes
    # with correct answers when each of them is denied on its own.
    assert optional, record


# --- The PID inventory of the consumer (issue #35) -------------------------\n+


def test_the_pid_inventory_names_every_producer_and_consumer() -> None:
    record = _consumer_scenario("pid-inventory")
    assert record["state"] == "supported", record
    # NO DRIFT: every callsite of the pinned checkout is classified, and
    # every row of the table is a callsite of that checkout.
    assert record["unclassified"] == [], record
    assert record["stale"] == [], record
    assert record["wrong_class"] == [], record
    assert record["count"] > 0, record
    classes = record["classes"]
    for name in ("host-pid", "namespace-local", "diagnostic-only"):
        assert classes[name] > 0, record
    signalling = {"os.kill", "os.killpg", "os.waitpid", "os.waitid", "os.pidfd_open"}
    for item in record["callsites"]:
        # A HOST pid is only ever READ: nothing in the consumer signals a
        # host pid, so a namespace-local number can never reach a host API.
        # The class of a signalling callsite is DERIVED from the code - the
        # source of the pid and the API that takes it are checked against
        # each other - and not read back from the table: a table that says
        # the right thing about the wrong code would pass the old check.
        if item["call"] in signalling:
            assert item["derived_class"] == "namespace-local", item
            assert item["derived_class"] == item["class"], item
        # A diagnostic-only use is a NAME, never a signal.
        if item["class"] == "diagnostic-only":
            assert item["call"] == "os.getpid", item


def test_no_namespace_local_pid_reaches_a_host_api() -> None:
    _needs("pid")
    crossing = _run("pid-paths")
    assert "scratch_cleanup_error" not in crossing, crossing
    # The crossing measurement: the namespace-local pid is NOT the workload
    # on the host, and the host reaches the workload by its host pid.
    workload = crossing["workload_identity"]
    alias = crossing["a_host_kill_by_the_local_pid_would_reach"]
    if alias["exists"]:
        assert (alias["pid"], alias["starttime"]) != (
            workload["pid"],
            workload["starttime"],
        ), crossing
    assert crossing["host_can_signal"] is True, crossing
    assert crossing["stop"]["pidfd"] is True, crossing
    # And the inventory says WHICH of the consumer's callsites would hand
    # such a number to a host API: none of them.
    record = _consumer_scenario("pid-inventory")
    signalling = {"os.kill", "os.killpg", "os.waitpid", "os.waitid", "os.pidfd_open"}
    host_signals = [
        item
        for item in record["callsites"]
        if item["call"] in signalling and item["class"] == "host-pid"
    ]
    assert host_signals == [], record
    # The pidfd is the verified signal path, and the kill by pid that the
    # bound keeps as a fallback is NAMED as such.
    pidfds = [item for item in record["callsites"] if item["call"] == "os.pidfd_open"]
    assert len(pidfds) == 1, record
    kills = [item for item in record["callsites"] if item["call"] in ("os.kill", "os.killpg")]
    assert kills, record
    assert all(item["scope"] == "BOUND_SCRIPT" for item in kills), record


# --- The measurement of the syscall surface: it is measured or it is not ---


def _hang_program() -> list[str]:
    """A workload that never ends on its own."""

    return [sys.executable, "-I", "-c", "import signal; signal.pause()"]


def _short_program() -> list[str]:
    """A workload that ends on its own, right away."""

    return [sys.executable, "-I", "-c", "pass"]


class _MarkerOnly:
    """The only thing `measure_surface` needs of a scratch: the marker."""

    def __init__(self, marker: Path) -> None:
        self.marker = marker


def test_the_syscall_surface_of_a_tracee_that_hangs_ends_with_the_deadline() -> None:
    """The deadline of the walk is a deadline, and not a wish.

    The old tracer waited for the tracee WITHOUT a bound, so a tracee that
    never ended held the measurement forever: the deadline was checked
    before a wait that could block without an end.
    """

    import syscall_surface

    started = time.monotonic()
    record = syscall_surface.trace(_hang_program(), timeout=2.0, cleanup_timeout=3.0)
    elapsed = time.monotonic() - started
    # The walk ends within the deadline, and the cleanup has its OWN
    # budget on top of it - both of them are bounded.
    assert elapsed < 2.0 + 3.0 + 5.0, (elapsed, record)
    assert record["timed_out"] is True, record
    # A trace that did not finish is not a measurement: the syscalls that
    # were seen before the timeout are not a surface.
    assert record["measured"] is False, record
    assert record["error"], record
    # And the tracee the tracer owned was killed and reaped.
    assert record["cleanup"]["leftover"] == [], record


def test_the_syscall_surface_kills_and_reaps_every_descendant_of_the_workload() -> None:
    """Every process of the tree belongs to the tracer, and is cleaned up."""

    import syscall_surface

    program = (
        "import os, signal\nchild = os.fork()\nif child == 0:\n    signal.pause()\nsignal.pause()\n"
    )
    record = syscall_surface.trace(
        [sys.executable, "-I", "-c", program], timeout=3.0, cleanup_timeout=5.0
    )
    assert record["timed_out"] is True, record
    cleanup = record["cleanup"]
    # NOTHING is left: the tracer owns every tracee, and the cleanup ends
    # with the reaping of all of them.
    assert cleanup["leftover"] == [], cleanup
    assert cleanup["error"] == "", cleanup
    # The child of the child was seen by the tracer: the walk covered the
    # whole tree and not only the process it started.
    assert len(record["seen"]) >= 2, record
    assert set(record["seen"]) <= set(cleanup["reaped"]), record


def test_the_syscall_surface_survives_an_interrupted_wait(monkeypatch) -> None:
    """An interrupted wait is not the end of the measurement.

    The old tracer broke out of the walk when `waitpid` failed, and it
    failed on a signal that arrived in the middle of the wait: the walk
    ended early and the measurement said so with a partial surface.
    """

    import syscall_surface

    original = syscall_surface._Libc.waitpid_any
    calls = {"count": 0}

    def interrupted(self):
        calls["count"] += 1
        if calls["count"] == 1:
            ctypes.set_errno(errno.EINTR)
            return -1
        return original(self)

    monkeypatch.setattr(syscall_surface._Libc, "waitpid_any", interrupted)
    record = syscall_surface.trace(_short_program(), timeout=30.0)
    # The wait was interrupted, and the walk CONTINUED.
    assert calls["count"] > 1, calls
    assert record["timed_out"] is False, record
    assert record["measured"] is True, record


def test_the_syscall_surface_of_a_failed_ptrace_call_is_not_a_measurement(monkeypatch) -> None:
    """A tracer that fails does not report the syscalls it did not see."""

    import syscall_surface

    def broken(self, pid):
        ctypes.set_errno(errno.EIO)
        return -1, syscall_surface._SyscallInfo()

    monkeypatch.setattr(syscall_surface._Libc, "syscall_info", broken)
    record = syscall_surface.trace(_short_program(), timeout=30.0)
    # The failure of the tracer is visible, and the measurement is NOT
    # successful: an error is not the absence of a syscall.
    assert record["measured"] is False, record
    assert record["error"], record
    assert "PTRACE_GET_SYSCALL_INFO" in record["error"], record
    # The tracee the tracer owned was still cleaned up.
    assert record["cleanup"]["leftover"] == [], record


def test_the_syscall_surface_whose_cleanup_failed_is_not_a_surface(monkeypatch) -> None:
    """A cleanup that failed is a failure of the measurement."""

    import syscall_surface

    original = syscall_surface._cleanup

    def failing(libc, live, budget):
        result = original(libc, live, budget)
        result["error"] = "the tracee 999999 was not reaped"
        return result

    monkeypatch.setattr(syscall_surface, "_cleanup", failing)
    record = syscall_surface.trace(_short_program(), timeout=30.0)
    assert record["measured"] is False, record
    assert record["cleanup"]["error"], record
    assert record["error"], record


def test_the_syscall_surface_of_a_workload_that_timed_out_is_not_a_surface(tmp_path: Path) -> None:
    """A timeout cannot turn into a successful measurement."""

    import agent_workflow

    marker = tmp_path / "marker"
    marker.write_text("1")
    record = agent_workflow.measure_surface(_hang_program(), _MarkerOnly(marker), timeout=2.0)
    assert record["measured"] is False, record
    assert record["kind"] == "incomplete", record
    assert record["reason"], record
    # The reason says that the trace did not finish - and the names that
    # were seen before the timeout are NOT a surface.
    assert "names" not in record, record


def test_the_syscall_surface_with_a_marker_and_an_incomplete_trace_is_not_a_surface(
    monkeypatch, tmp_path: Path
) -> None:
    """A marker is not a proof that the walk was complete.

    The old code took the marker, took the sequences of the trace and
    reported `measured: True` - even when the trace had timed out and even
    when the workload was not among the processes the tracer saw.
    """

    import agent_workflow
    import syscall_surface

    marker = tmp_path / "marker"
    marker.write_text("4242")

    def incomplete(argv, **_kwargs):
        return {
            "available": True,
            "measured": True,
            "timed_out": False,
            "error": "",
            "syscalls": {"4242": {}},
            "sequences": {"4242": ["write"]},
            "children": {},
            "seen": [],
            "cleanup": {"killed": [], "reaped": [], "leftover": [], "error": ""},
        }

    monkeypatch.setattr(syscall_surface, "trace", incomplete)
    record = agent_workflow.measure_surface(_short_program(), _MarkerOnly(marker))
    assert record["measured"] is False, record
    assert record["kind"] == "incomplete", record
    assert "not among the traced" in record["reason"], record


def test_the_syscall_surface_of_an_incomplete_process_tree_is_not_a_surface(
    monkeypatch, tmp_path: Path
) -> None:
    """A tree that was not walked completely is not a surface."""

    import agent_workflow
    import syscall_surface

    marker = tmp_path / "marker"
    marker.write_text("4242")

    def partial(argv, **_kwargs):
        return {
            "available": True,
            "measured": True,
            "timed_out": False,
            "error": "",
            "syscalls": {"4242": {}, "4243": {}},
            "sequences": {"4242": ["write"], "4243": ["execve"]},
            "children": {"4242": [4243]},
            "seen": [4242],
            "cleanup": {"killed": [], "reaped": [], "leftover": [], "error": ""},
        }

    monkeypatch.setattr(syscall_surface, "trace", partial)
    record = agent_workflow.measure_surface(_short_program(), _MarkerOnly(marker))
    assert record["measured"] is False, record
    assert "not walked completely" in record["reason"], record


def test_the_syscall_policy_refuses_a_surface_that_was_not_measured() -> None:
    """An unmeasured surface does not become a policy."""

    import syscall_policy

    unavailable = {
        "measured": False,
        "kind": "unavailable",
        "reason": "this host does not let the experiment trace its own child",
    }
    state, reason = syscall_policy._verdict({"surface": unavailable, "problems": []})
    assert state == "not-tested", (state, reason)
    assert reason, reason

    incomplete = {
        "measured": False,
        "kind": "incomplete",
        "reason": "the syscall trace did not finish in time",
    }
    state, reason = syscall_policy._verdict({"surface": incomplete, "problems": []})
    # A trace that ran and did not finish is a FAILURE, and not a host that
    # cannot do the measurement: the host CAN trace, the walk failed.
    assert state == "failed", (state, reason)
    assert "did not finish" in reason, reason


def test_the_syscall_policy_of_an_unmeasured_surface_has_no_syscalls() -> None:
    """The lists of the policy stay empty when there is no measurement."""

    import agent_workflow
    import syscall_policy

    repo = _consumer_repo_or_skip()

    def incomplete(argv, scratch, **_kwargs):
        return {
            "measured": False,
            "kind": "incomplete",
            "reason": "the syscall trace did not finish in time",
            "names": {},
        }

    original = agent_workflow.measure_surface
    agent_workflow.measure_surface = incomplete  # type: ignore[assignment]
    try:
        record = syscall_policy.classify(repo)
    finally:
        agent_workflow.measure_surface = original  # type: ignore[assignment]
    assert record["measured"] is False, record
    assert record["state"] == "failed", record
    # A surface that was not measured does NOT become an allow list: the
    # names of a partial trace are not a policy.
    assert record["required"] == [], record
    assert record["optional"] == [], record
    assert record["reason"], record


# --- The PID inventory: completeness AND correctness are two proofs --------


def _consumer_repo_or_skip() -> Path:
    """The pinned consumer checkout, or a skip when there is none."""

    raw = os.environ.get("AGENT_ISOLATION_REPO")
    if not raw:
        _skip_not_tested(
            "the pinned consumer checkout was not provided; "
            "set AGENT_ISOLATION_REPO to measure the inventory"
        )
    repo = Path(raw)
    if not (repo / "src" / "agent_isolation").is_dir():
        _skip_not_tested(f"{repo} does not contain src/agent_isolation")
    return repo


def test_the_pid_inventory_notices_a_class_that_does_not_follow_from_the_code() -> None:
    """A table that swapped two classes is still a complete table.

    The old check asked whether the class of a row was ONE OF the three
    classes: a row that said `namespace-local` where the code says
    `host-pid` passed it.  The derivation is what notices.
    """

    import pid_inventory

    repo = _consumer_repo_or_skip()
    doc = DOCS / "pid-inventory.md"
    text = doc.read_text(encoding="utf-8")
    found = pid_inventory.scan(repo)
    table = pid_inventory.checked_table(doc)
    unsupported = pid_inventory._named_unsupported(text)
    decided = []
    for item in found:
        derived, _reason = pid_inventory._derived_class(item, item.get("facts") or {})
        if derived != pid_inventory.READER_RELATIVE:
            decided.append((item["id"], derived))
    assert decided, "the pinned checkout has no row whose class the code decides"
    item_id, derived = decided[0]
    # Another class that is ALLOWED by the old check.
    other = next(name for name in pid_inventory.CLASSES if name != derived)
    broken = {key: dict(value) for key, value in table.items()}
    broken[item_id] = dict(broken[item_id])
    broken[item_id]["class"] = other
    errors = pid_inventory._semantic_errors(found, broken, unsupported)
    assert any(error["id"] == item_id for error in errors), (item_id, derived, other, errors)


def test_the_pid_inventory_notices_a_callsite_the_table_does_not_name(tmp_path: Path) -> None:
    """A callsite that appeared after the table was written is a DRIFT."""

    import pid_inventory

    repo = _consumer_repo_or_skip()
    copy = tmp_path / "consumer"
    shutil.copytree(repo / "src" / "agent_isolation", copy / "src" / "agent_isolation")
    path = copy / "src" / "agent_isolation" / "quarantine.py"
    path.write_text(
        path.read_text(encoding="utf-8")
        + "\n\ndef _a_call_the_table_does_not_name():\n    os.kill(1234, 15)\n",
        encoding="utf-8",
    )
    record = pid_inventory.inventory(copy, DOCS / "pid-inventory.md")
    assert record["unclassified"], record
    assert record["drift"] is True, record
    assert any("quarantine.py" in name for name in record["unclassified"]), record


def test_the_pid_inventory_notices_a_row_the_code_does_not_have(tmp_path: Path) -> None:
    """A row of a callsite that is not there any more is a STALE row."""

    import pid_inventory

    repo = _consumer_repo_or_skip()
    doc = tmp_path / "pid-inventory.md"
    lines = (DOCS / "pid-inventory.md").read_text(encoding="utf-8").splitlines()
    index = next(i for i, line in enumerate(lines) if line.strip() == pid_inventory.SECTION)
    lines.insert(
        index + 4,
        "| `ghost.py:_nowhere:os.kill#1` | namespace-local | none | a row of a callsite "
        "that is not there |",
    )
    doc.write_text("\n".join(lines) + "\n", encoding="utf-8")
    record = pid_inventory.inventory(repo, doc)
    assert record["stale"], record
    assert record["drift"] is True, record


def test_the_namespace_local_pid_fallback_keeps_issue_35_open() -> None:
    """The `kill(pid)` fallback is still there, and #35 is still open.

    Naming the fallback is not removing it: the acceptance criteria of
    issue #35 ask that there is no `kill(pid)` fallback, and the pinned
    checkout still has one.  This PR does not change the consumer, so it
    does NOT close #35 - and it says so where a reader of the PR will see
    it.
    """

    repo = _consumer_repo_or_skip()
    source = (repo / "src" / "agent_isolation" / "systemd.py").read_text(encoding="utf-8")
    # The fallback is in the pinned checkout: the requirement of #35 is NOT
    # met by this PR, and the PR must not pretend that it is.
    assert "os.kill(pid, signum)" in source, "the pinned checkout has no kill(pid) fallback"
    # The documents of this PR say the same, in the same words, so that the
    # claim of the PR and the state of the consumer cannot drift apart.
    for name in (
        "README.md",
        "docs/pid-inventory.md",
        "experiments/namespaces/README.md",
    ):
        # The words are read over the line breaks of the prose: the claim
        # is a claim about the PR, and it must not depend on how the
        # paragraph is wrapped.
        text = " ".join((ROOT / name).read_text(encoding="utf-8").split())
        assert "issue #35 stays open" in text, name
