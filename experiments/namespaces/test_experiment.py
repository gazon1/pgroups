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

import errno
import json
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import layers  # noqa: E402
import scenarios  # noqa: E402

TIMEOUT = 120
RECORDS: dict[str, dict] = {}

HOST_ONLY = """This experiment needs unprivileged user namespaces.

On a host without them it measures nothing, and the two prior experiments
of this repository (#7, #14) already need a real host for their own
measurements.  Run it on a host that gives them - every Fedora, Ubuntu and
Debian host of recent years does, unless the sysctl was turned off."""


def _run(name: str) -> dict:
    """Run one scenario and return its record, or skip with its reason."""

    if name in RECORDS:
        return RECORDS[name]
    result = subprocess.run(
        [sys.executable, "-I", str(HERE / "scenarios.py"), name],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    if not lines:
        pytest.fail(f"the scenario {name!r} said nothing: {result.stderr.strip()}")
    try:
        record = json.loads(lines[-1])
    except ValueError:
        pytest.fail(f"the scenario {name!r} said something that is not JSON: {lines[-1]!r}")
    if not isinstance(record, dict):
        pytest.fail(f"the scenario {name!r} said something that is not a record: {lines[-1]!r}")
    if result.returncode == scenarios.UNSUPPORTED_EXIT and record.get("unsupported"):
        pytest.skip(f"{record['unsupported']}\n\n{HOST_ONLY}")
    if result.returncode != 0:
        pytest.fail(
            f"the scenario {name!r} failed ({result.returncode}): "
            f"{record.get('broken') or lines[-1]}\n{result.stderr.strip()}"
        )
    RECORDS[name] = record
    return record


def _host() -> layers.Host:
    return layers.detect()


def _needs_userns() -> None:
    host = _host()
    if not host.layers["user"].available:
        reason = host.layers["user"].reason or "this host gives no user namespace"
        pytest.skip(f"{reason}\n\n{HOST_ONLY}")


def _needs(layer: str) -> None:
    host = _host()
    answer = host.layers[layer]
    if not answer.available:
        pytest.skip(f"this host gives no {layer} namespace: {answer.reason}\n\n{HOST_ONLY}")


# --- The host matrix --------------------------------------------------------


def test_the_host_is_reported_with_what_it_gives() -> None:
    record = _run("host")
    assert record["kernel"]
    assert record["uid"] == __import__("os").getuid()
    # Every layer has an answer, and the answer says whether it is available.
    assert set(record["layers"]) == set(layers.ENTER_ORDER)
    for name, answer in record["layers"].items():
        assert isinstance(answer["available"], bool), name
        if not answer["available"]:
            assert answer["reason"], f"the layer {name} is refused without a reason"
            # The kernel's errno is kept as a NUMBER, not only as prose: a
            # refusal without an errno is a refusal of nothing measurable.
            assert isinstance(answer["errno"], int), (name, answer)
        else:
            assert answer["errno"] is None, (name, answer)


def test_a_layer_is_available_only_if_it_can_really_be_entered() -> None:
    # The report is measured by DOING, and this test repeats the measurement:
    # a layer reported available is one this child can really create - either
    # DIRECTLY, or inside a user namespace when the host gives one.  The two
    # ways are reported apart, so a privileged host that can do it directly is
    # not described as one that needs a user namespace.  A host that reports a
    # layer as available and then refuses both would be a report that lies.
    record = _run("host")
    userns = record["unprivileged_userns"]
    for name, answer in record["layers"].items():
        if not answer["available"]:
            continue
        if name == "user":
            ok, why, _err = layers._can_unshare(layers.CLONE[name])
        else:
            ok, why, _err = layers._can_unshare(layers.CLONE[name])
            if not ok and userns:
                ok, why, _err = layers._can_unshare_in_userns(layers.CLONE[name])
        assert ok, f"the host reported {name} as available, and it is not: {why}"
    # The two privilege models are in the record, and the direct one is a
    # subset of the one actually used: a layer that works directly is never
    # reported as unavailable.
    assert set(record["layers_direct"]) == set(layers.ENTER_ORDER)
    for name, direct in record["layers_direct"].items():
        if direct["available"]:
            assert record["layers"][name]["available"], name


def test_no_new_privs_does_not_by_itself_forbid_a_namespace() -> None:
    # The measurable part of the #14 baseline: a workload runs with
    # `no_new_privs=1` and no capabilities.  Does that flag alone stop it
    # making a namespace?  Measured inside a user namespace, which is where an
    # unprivileged process can make the others - so the answer is about the
    # BASELINE and not about the user namespace doing the work.
    record = _run("host")
    after = record["layers_after_no_new_privs"]
    assert set(after) == set(layers.ENTER_ORDER) - {"user"}
    for name, answer in after.items():
        # Whatever the host gives, the record is a real answer for each layer:
        # available (with no errno) or refused (with the kernel's errno).
        if answer["available"]:
            assert answer["errno"] is None, (name, answer)
        else:
            assert isinstance(answer["errno"], int), (name, answer)
    # This test records whether no_new_privs changed the answer on this
    # host; it does not claim the flag never forbids a namespace.  README
    # must not state a stronger conclusion.
    for name, answer in after.items():
        plain = record["layers"][name]
        if plain["available"] and not answer["available"]:
            assert answer["reason"], (name, answer)


# --- The layers, one at a time ---------------------------------------------


def _assert_independent(record: dict, asked: set[str]) -> None:
    """Every layer changed exactly when it was asked to, and no other."""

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
    assert ownership["reaped"] == "REAPED", ownership
    assert ownership["host_sees_uid"] is not None, ownership
    assert ownership["host_sees_uid"] == ownership["host_uid"], ownership
    if ownership["host_uid"] != 0:
        assert ownership["host_sees_uid"] != 0, ownership
    # The ACL translates too, or the record says it could not be measured: an
    # entry granted inside the namespace is read on the host, and the uid it
    # names is the MAPPED one - a namespace uid that is not mapped is not
    # silently shown as a host user.
    acl = ownership["acl"]
    if acl["measured"]:
        assert "host_entries" in acl, acl
        if acl["names_the_inside_uid"]:
            # Only possible when the namespace uid is mapped to a host uid.
            assert ownership["host_uid"] != 0 or acl["inside_uid"] == 0, acl
    # The ORDER of the mapping is a prerequisite and not a style: the gid
    # map is refused before setgroups is denied.
    order = record["setgroups_before_gid_map"]
    assert order["gid_map_first"].startswith("refused"), order
    assert order["setgroups_after"] == "accepted", order


def test_the_mount_namespace_makes_the_root_private_and_mounts() -> None:
    _needs("mount")
    record = _run("mount")
    _assert_independent(record, set(record["profile"]["layers"]))
    setup = record["report"]["setup"]
    # The root of the namespace is private after the setup: it is not
    # shared with the host any more, so a mount here cannot propagate back.
    private = setup["mount-private"]
    assert private["ok"], private
    # The root of the namespace is private after the setup, whatever it was
    # before: a host whose root was already private has nothing to
    # propagate, and that is a satisfied precondition and not a failure -
    # the transition from shared to private is only MEASURABLE when the
    # root was shared, and the record says which of the two happened.
    assert private["after"][0]["propagation"] == [], "the root is still shared with the host"
    transition_measured = bool(private["before"][0]["propagation"])
    assert transition_measured or private["before"][0]["propagation"] == [], private
    # A bind mount works, and its content is visible through it.
    bind = setup["bind"]
    assert bind["bind"] == "ok", bind
    assert "one" in bind["visible"], bind
    # The read-only REMOUNT is a separate fact, and the write probe follows it:
    # a remount that succeeded must make the bind unwritable, and a remount
    # that was refused leaves it writable.  Either answer is accepted as a
    # fact of the host - but the pair has to be consistent.
    assert bind["readonly"] in ("ok", "refused"), bind
    if bind["readonly"] == "ok":
        # A successful remount makes the bind unwritable, and the WRITE has to
        # say why: EROFS is the read-only mount, and any other error is not a
        # proof of it.
        assert bind["writable"] is False, bind
        assert bind["write_errno"] == errno.EROFS, bind
    else:
        assert bind["writable"] is True, bind
    # A symlink in the source is SEEN through the bind and RESOLVES inside it,
    # against the tree the mount is made from.
    link = bind["symlink_source"]
    assert link["created"], link
    assert link["target"] == "one", link
    assert link["resolves_to"] is not None and link["resolves_to"].endswith("/one"), link
    # The mount did NOT propagate back to the host: the host's target path is
    # not a mount point of the host's mount table, and its content is not the
    # source's.  The private root above is the reason; this is the effect.
    assert record["host_mount_at_target"] is False, record
    assert record["host_sees_bind_target"] is False, record
    # The procfs mounted by the child shows the child as pid 1.
    assert setup["pid-child"]["proc"]["entries"] == ["1"], setup["pid-child"]

    # A bind and a read-only remount are TWO mounts, and the experiment tells
    # the failure of the first from the refusal of the second: when the bind is
    # refused the record says why, and the read-only is not reported at all -
    # a read-only refusal of a bind that never happened would be a fiction.
    assert "readonly_errno" not in bind or bind["bind"] == "ok", bind
    if bind["readonly"] == "refused":
        # The refusal is the kernel's, with its errno - not a missing path.
        assert isinstance(bind["readonly_errno"], int), bind
        assert bind["readonly_errno"] != errno.ENOENT, bind


def test_every_profile_sets_no_new_privs() -> None:
    # `no_new_privs` is the baseline of #14 and not a layer: it is set for
    # EVERY profile, including the baseline and a profile of namespaces alone.
    _needs_userns()
    record = _run("profiles")
    for name, profile in record.items():
        if not profile["measured"]:
            # A profile this host cannot measure is reported, not asserted.
            assert profile["unavailable"], (name, profile)
            continue
        nnp = profile.get("no_new_privs")
        assert nnp and nnp["set"] is True, (name, nnp)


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
    assert int(nspid[0]) > 1, record["nspid"]
    # The fresh procfs shows exactly one process: the child itself.
    assert record["proc_entries"] == ["1"], record["proc_entries"]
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
    # The egress is REFUSED because there is no route - the errno is
    # ENETUNREACH, and not any other failure that would hide behind
    # "connected is false" (a policy, an LSM, a permission).
    assert record["egress"]["connected"] is False, record["egress"]
    assert record["egress"]["errno"] == errno.ENETUNREACH, record["egress"]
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
    assert inherited["new_errno"] == errno.ENETUNREACH, inherited


def test_the_ipc_namespace_holds_its_own_segments() -> None:
    _needs("ipc")
    record = _run("ipc")
    _assert_independent(record, set(record["profile"]["layers"]))
    assert record["shm"]["ok"], record["shm"]
    # The segment the workload made is in ITS namespace, and the host's
    # listing did not grow by it: the segment is local to the namespace.
    assert record["host_sysvipc_before"] == record["host_sysvipc_after"], record
    assert len(record["shm"]["sysvipc"]) == 1, record["shm"]


def test_the_uts_namespace_has_its_own_hostname() -> None:
    _needs("uts")
    record = _run("uts")
    _assert_independent(record, set(record["profile"]["layers"]))
    assert record["hostname"]["ok"], record["hostname"]
    assert record["hostname"]["after"] == "poc-uts", record["hostname"]
    assert record["hostname"]["before"] != "poc-uts", record["hostname"]


# --- Seccomp and the LSM ---------------------------------------------------


def test_seccomp_allow_deny_and_an_uninstallable_profile() -> None:
    host = _host()
    if not host.seccomp:
        pytest.skip(f"{host.seccomp_reason}\n\n{HOST_ONLY}")
    arch_ok, arch_why = layers.seccomp_supported()
    if not arch_ok:
        pytest.skip(f"{arch_why}\n\n{HOST_ONLY}")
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
    deny = record["profiles"]["deny"]
    assert deny["installed"], deny
    assert deny["control"]["succeeded"] is True, deny["control"]
    # The deny filter refuses the syscall with EPERM - and the call is the same
    # one the control made successfully.
    assert deny["probe"]["succeeded"] is False, deny["probe"]
    assert deny["probe"]["errno"] == errno.EPERM, deny["probe"]
    # A profile that cannot be installed is REFUSED and not silently
    # skipped: the experiment fails CLOSED. With the libseccomp engine this is
    # a compile/construction refusal before install; with legacy BPF the kernel
    # rejects the program (EINVAL). Both are fail-closed.
    invalid = record["profiles"]["invalid"]
    assert invalid["installed"] is False, invalid
    err = (invalid.get("error") or "") + " " + (invalid.get("compile_error") or "")
    assert (
        invalid.get("errno") == errno.EINVAL
        or "invalid" in err.lower()
        or invalid.get("compile_error")
    ), invalid
    # MECHANISM vs USABILITY: under a filter that permits everything, an
    # ordinary agent-like workflow - fork/exec, signal, wait, file I/O, exit -
    # still runs.  A filter is only usable if it does not break that.
    allow_flow = allow["workflow"]
    assert allow_flow.get("fork") == "ok", allow_flow
    assert allow_flow.get("exec_in_child") == "child", allow_flow
    assert allow_flow.get("signal") == "ok", allow_flow
    assert allow_flow.get("wait") == "ok", allow_flow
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
    # The label of the workload is the one it inherited: a namespace does not
    # change the LSM label, and the experiment records the label instead of
    # claiming isolation it does not have.  A layer that was measured carries
    # the same label as the host - a policy that CHANGED it would be a fact
    # the experiment has to report, not one it may assume away.
    for name, answer in record["per_layer"].items():
        if not answer["measured"]:
            assert answer["reason"], name
            continue
        assert answer["label"] == record["host_label"], (name, answer["label"])
        # The layer was asked for and it happened - or the label would be of a
        # profile that measured nothing.
        assert answer["layers"][name]["changed"], (name, answer["layers"][name])
    # An LSM denial and a capability denial are told apart by more than the
    # errno: both are EPERM/EACCES, and the record keeps the label and the
    # audit answer beside each.  What is ASSERTED is only what was measured:
    # the capability denial is the kernel's, and the LSM access carries its
    # SELinux type - not a claim that the policy was the cause, which an
    # errno alone does not prove.
    sources = record["denial_sources"]
    assert sources["selinux"] in ("enforcing", "permissive", "absent", "unknown")
    assert sources["capability_denial"]["errno"] == errno.EPERM, sources
    access = sources["lsm_access"]
    if access.get("type"):
        # The access was made against a labeled file, and the outcome is
        # whatever the enforcing policy did - allowed under an unconfined
        # domain, or refused with an errno.
        assert access.get("allowed") is True or isinstance(access.get("errno"), int), sources
    # AppArmor is measured only where it is present.  On a host without it there
    # is nothing to measure, and the README records that as a limitation - the
    # experiment makes no claim of AppArmor compatibility it did not measure.
    assert sources["apparmor"] in ("enabled", "disabled", "absent")


# --- The independent-option matrix ------------------------------------------


def test_a_named_profile_enables_exactly_its_layers() -> None:
    _needs_userns()
    record = _run("profiles")
    for name, profile in record.items():
        if not profile["measured"]:
            continue
        asked = set(scenarios.PROFILES[name])
        for layer, answer in profile["layers"].items():
            assert answer["changed"] == (layer in asked), (
                f"the profile {name!r} changed the layer {layer!r} "
                f"(asked={layer in asked}, changed={answer['changed']})"
            )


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
    # The workload has TWO numbers: the host's and the one of its own
    # namespace, and they are not equal.
    assert record["host_pid_of_the_workload"], record
    assert record["local_pid_of_the_workload"] == 1, record
    assert record["local_equals_host"] is False, record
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
    # The stop is by the host pid and it works.
    assert record["stop"] == "killed by the host pid", record
    assert record["runner_reaped"] == "REAPED", record


# --- The comparison with Bubblewrap ----------------------------------------


def test_bubblewrap_gives_all_the_namespaces_by_default() -> None:
    host = _host()
    if not host.bwrap:
        pytest.skip("bwrap is not on this host")
    record = _run("bwrap")
    done = record["unshare_all"]
    if done["returncode"] != 0 and done["refusal_reason"].startswith("unexpected"):
        pytest.fail(f"bwrap --unshare-all failed for an unrelated reason: {done}")
    if done["returncode"] != 0:
        # The host refused it - a skip, with the reason it gave.
        pytest.skip(f"bwrap --unshare-all was refused: {done['stderr']}")
    # bwrap with --unshare-all gives every namespace, and `no_new_privs`.
    assert "NoNewPrivs:\t1" in done["stdout"], done
    for namespace in ("mnt", "pid", "net", "ipc", "uts", "user"):
        assert f"{namespace}:[" in done["stdout"], (namespace, done)


def test_bubblewrap_can_be_asked_for_a_subset() -> None:
    host = _host()
    if not host.bwrap:
        pytest.skip("bwrap is not on this host")
    record = _run("bwrap")
    subset = record["user_mount_ipc"]
    # bwrap is the backend agent-isolation uses.  The subset is either MADE or
    # REFUSED, and the two are told apart by its own output, not by the
    # exit code alone: a run that was made gives the user and the mount
    # namespace, and a run that was refused gives a reason on stderr - and an
    # UNRELATED failure (a missing file, a bad flag) is neither, so it fails.
    if subset["refused"]:
        assert subset["stderr"], subset
        assert subset["refusal_reason"] and not subset["refusal_reason"].startswith("unexpected"), (
            subset
        )
        return
    assert subset["returncode"] == 0, subset
    # The namespaces that were ASKED for are the ones the run made - the user
    # namespace bwrap was told to create, the mount one it always makes, and
    # the IPC one - and the ones it was NOT asked for keep the HOST's inode.
    # The comparison is against the host's inode and not against "absent": a
    # process lists every namespace it has, inherited ones included.
    host_namespaces = subset["host_namespaces"]

    asked = {"user": "user", "mnt": "mnt", "ipc": "ipc"}
    for key, inode_name in asked.items():
        assert key in subset["namespaces"], (key, subset)
        assert subset["namespaces"][key] != layers.inode(host_namespaces.get(inode_name)), (
            key,
            subset,
        )
    for not_asked in ("net", "pid", "uts"):
        got = subset["namespaces"].get(not_asked)
        assert got == layers.inode(host_namespaces.get(not_asked)), (not_asked, subset)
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
    # The backend's own limitations, MEASURED: with NO namespace asked for,
    # bwrap still makes a mount namespace (it must, to build the sandbox) and,
    # on this unprivileged host, a user namespace.  A profile cannot promise
    # the absence of a namespace the backend creates by itself - the effective
    # capabilities have to carry this (I2), and the record is what proves it.
    minimal = record["no_namespace_asked"]
    if minimal["returncode"] == 0:
        assert minimal["changed"]["mnt"] is True, minimal
        assert minimal["changed"]["user"] is True, minimal
        # The namespaces it did NOT make stay the host's: the measurement is a
        # comparison with the host, not a claim that bwrap makes everything.
        for untouched in ("net", "pid", "ipc", "uts"):
            assert minimal["changed"][untouched] is False, (untouched, minimal)
    else:
        # A refused run is a skip only if bwrap SAID it refused; an unrelated
        # failure is a failure.
        assert not minimal["refusal_reason"].startswith("unexpected"), minimal


def test_the_sandbox_matches_what_agent_isolation_really_builds() -> None:
    # Parity with the REAL consumer argv, read from agent_isolation itself.
    host = _host()
    if not host.bwrap:
        pytest.skip("bwrap is not on this host")
    record = _run("parity")
    if not record.get("measured"):
        # Local mode without consumer is not-tested. Required CI mode must
        # provide AGENT_ISOLATION_REPO and this becomes a failure, not skip.
        required = __import__("os").environ.get("NAMESPACE_EXPERIMENT_REQUIRED", "").lower() in {
            "1", "true", "yes", "required"
        }
        if required or record.get("state") == "failed":
            pytest.fail(f"parity was not measured: {record}")
        pytest.skip(f"parity not measured (not-tested): {record.get('reason')}")
    # Filesystem visibility: the runtime baseline is there, an unnamed path is
    # not.
    assert record["usr_present"] is True, record
    assert record["root_visible"] is False, record
    # Read-only: the ro-bind refuses a write with EROFS - and no other errno is
    # accepted as proof of read-only.
    assert record["usr_write_errno"] == errno.EROFS, record
    # Bind ordering: the tmpfs hid the home, and the LATER bind from the
    # original path still bound the real file.
    assert record["home_is_tmpfs"] is True, record
    assert record["bound_file"] == "the real file", record
    # Symlink resolution inside the sandbox.
    assert record["link_reads_as"] == "usr", record
    assert record["link_resolves"] == "/usr", record
    # No propagation to the host.
    assert record["root_propagation"] == [], record
    # No unexpected extra namespaces: agent-isolation does not unshare pid,
    # net, ipc or uts, so they keep the host's inode.
    for name in ("pid", "net", "ipc", "uts"):
        assert layers.inode(record["ns"][name]) == layers.inode(record["host_namespaces"][name]), (
            name,
            record,
        )


def test_the_workload_dies_with_its_supervisor() -> None:
    # The SUPERVISOR is the process killed, not bwrap: a supervisor that dies
    # without a chance to clean up cannot signal anything, and what covers it
    # is the kernel's own --die-with-parent, measured through the whole chain
    # supervisor -> bwrap -> workload -> descendant.
    host = _host()
    if not host.bwrap:
        pytest.skip("bwrap is not on this host")
    record = _run("supervisor-death")
    for mode in ("plain", "pid"):
        measured = record[mode]
        assert "error" not in measured, (mode, measured)
        # The supervisor really was SIGKILLed, and the chain was really up
        # before it was: a test of a chain that never started proves nothing.
        assert measured["supervisor_killed"] is True, (mode, measured)
        assert measured["bwrap_alive_before"] is True, (mode, measured)
        # The workload and its descendant were alive before the kill.
        assert len(measured["before"]) >= 3, (mode, measured)  # supervisor, bwrap, workload...
        # bwrap died with the supervisor - the whole point of the test - and
        # the workload leader died with bwrap.
        after = measured["after"]
        assert measured["bwrap"] not in after, (mode, measured)
    # With a PID namespace, bwrap is the init of the namespace and an init that
    # dies takes every process of its namespace with it: nothing survives.
    assert record["pid"]["after"] == {}, record["pid"]
    # Without one, a descendant that reparented away from the workload leader
    # is NOT covered by --die-with-parent: bwrap and the leader die, but the
    # descendant survives.  That is a real limit, recorded and not hidden -
    # it is why a PID namespace is not "just another namespace" for cleanup,
    # and why cgroup ownership (I4) is still the answer for the whole workload.
    plain_after = record["plain"]["after"]
    assert plain_after, (
        "no descendant survived without a PID namespace - if the host changed, "
        "the record is the evidence, not this assumption",
        record["plain"],
    )


# --- Target privilege model --------------------------------------------------
# The root/systemd/Delegate=yes integration scenario is intentionally NOT
# run in the unprivileged unit tests.  It requires a real root-enabled host
# with a delegated cgroup subtree; see experiments/namespaces/README.md and
# the dedicated integration job.  Its absence here is `not-tested`, not
# `supported` and not `unsupported`.


# --- PID inventory -----------------------------------------------------------


def test_pid_inventory_audits_real_callsites() -> None:
    """The PID inventory is a real audit of callsites, not a hand-written list."""

    from pathlib import Path
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import pid_inventory as pi

    repo_root = Path(__file__).resolve().parents[2]
    findings = pi.audit_repo(repo_root)
    assert findings, "the PID audit found no callsites - it is not auditing the code"

    # The audit must cover the real lifecycle implementation, not only itself.
    audited_paths = {f.path for f in findings}
    assert any("experiments/host_root/supervisor.py" in p for p in audited_paths), audited_paths
    assert any("experiments/host_root/driver.py" in p for p in audited_paths), audited_paths

    # Every finding carries a location and an identity classification.
    for item in findings:
        assert item.path
        assert item.line > 0
        assert item.operation
        assert item.pid_identity in {"host", "local", "unknown"}
        assert item.snippet

    # No host-side control operation may use a namespace-local PID.
    violations = pi.local_pid_violations(findings)
    assert violations == [], [v.record() for v in violations]

    # Unknown identity on host-control paths is a gap in the audit, not success.
    control_ops = {"signal", "wait", "pidfd", "procfs", "systemd", "cgroup"}
    unknown = [f for f in findings if f.operation in control_ops and f.pid_identity == "unknown"]
    assert unknown == [], [u.record() for u in unknown]
