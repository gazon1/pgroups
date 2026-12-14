"""The scenarios of the experiment: what each layer does, one record each.

Every scenario returns a record - a dictionary of MEASURED facts - and the
test reads the record and says what it means.  A scenario never says "it
works": it says what the kernel did, and the test is what turns a fact into
a proof.

Each scenario prints one line of JSON, so a human can pipe it through jq and
a test can read it.

The layers are measured ONE AT A TIME against the same workload, so that
"the layer is an independent option" is a fact about the record and not a
promise of the code: the scenario of a layer enters a profile with the user
namespace (which this host needs to create anything else) and THAT layer,
and no other, and it records the inode of every namespace before and after.
A layer that was enabled without being asked for would show up as a second
changed inode.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import layers
import linux
import process_identity
import results as results_module
from layers import LayerBroken, LayerNotTested, LayerUnavailable, Profile

UNSUPPORTED_EXIT = results_module.EXIT_NOT_MEASURED
"""The exit code of a scenario whose measurement did not happen.

The mapping lives in results.py (`exit_code_for`): supported=0, failed=1,
unsupported/not-tested=3. A scenario that says "this host cannot do it" and
then fails is a failure, and a failure read as an unsupported host hides the
failures of the experiment behind the failures of the host.
"""


class _Scratch:
    """The temporary files of one scenario, and their removal.

    Everything a scenario writes goes into a directory of its own, and the
    directory goes away when the scenario is over. The base dir can be set by
    the test harness (POC_NS_SCRATCH_BASE) so a timed-out scenario's leftovers
    can be removed by the owner of the subprocess.
    """

    def __init__(self) -> None:
        base = os.environ.get("POC_NS_SCRATCH_BASE")
        if base:
            Path(base).mkdir(parents=True, exist_ok=True)
        self.directory = Path(tempfile.mkdtemp(prefix="poc-ns-", dir=base))
        try:
            self.directory.chmod(0o755)
        except OSError as exc:
            cleanup_error = linux.remove_tree(self.directory)
            if cleanup_error:
                raise OSError(f"{exc}; additionally, {cleanup_error}") from exc
            raise

    def report(self, name: str) -> Path:
        return self.directory / f"report-{name}.json"

    def close(self) -> str:
        return linux.remove_tree(self.directory)


def _host_control_keys() -> list[int]:
    seed = ((os.getpid() << 16) ^ time.monotonic_ns()) & 0x7FFFFFFF
    return [((seed + offset) & 0x7FFFFFFF) or 1 for offset in range(32)]


def _create_host_control_segment(keys: list[int] | None = None) -> dict:
    """Create an owned host IPC segment, never reusing a foreign key."""

    for key in keys or _host_control_keys():
        if key == 0:
            continue
        try:
            identifier = linux.shmget(
                key,
                4096,
                linux.IPC_CREAT | linux.IPC_EXCL | 0o600,
            )
        except OSError as exc:
            if exc.errno == errno.EEXIST:
                continue
            raise LayerBroken(f"the host control segment could not be created: {exc}") from exc
        return {"created": True, "key": key, "id": identifier}
    raise LayerBroken("could not allocate a unique System V shared-memory key")


def _remove_owned_host_control_segment(control: dict | None) -> str:
    """Remove only the segment this scenario proved it created."""

    if not control or not control.get("created"):
        return ""
    try:
        linux.shm_remove(int(control["id"]))
    except OSError as exc:
        return f"the owned host control segment {control['id']} was not removed: {exc}"
    return ""


def _run(
    profile: Profile,
    setup: dict | None = None,
    scratch: _Scratch | None = None,
    *,
    measure_seccomp_refusal: bool = False,
) -> dict:
    """Run one profile, wait for it, and read its report.

    The child is ALWAYS reaped: a child that was not reaped is a corpse of
    this process.  A child that did not write its report is an ERROR and
    not an empty measurement: a report that is missing says nothing about
    the layers, and an empty record would say that nothing happened.
    """

    own = scratch is None
    scratch = scratch or _Scratch()
    record: dict | None = None
    try:
        report_path = scratch.report(f"{os.getpid()}-{time.monotonic_ns()}")
        spec = {
            "report": str(report_path),
            "setup": setup or {},
            "profile": profile.record(),
            "measure_seccomp_refusal": measure_seccomp_refusal,
        }
        if profile.seccomp:
            spec["seccomp"] = profile.seccomp
        record_host_ns = layers.ns_inodes()
        pid = layers.spawn(profile, spec, scratch.directory)
        reaped = layers.reap_status(pid)
        answer = reaped["state"]
        if answer == "TIMED OUT":
            # The runner did not end even after the kill: a report it may have
            # written is not a measurement from a runner that is gone, and the
            # guarantee of this function - the child is always reaped - is not
            # met.  It is an error, and the pid is in it.
            raise LayerBroken(
                f"the runner {pid} was not reaped (TIMED OUT): its report is not trusted"
            )
        if not report_path.exists():
            raise LayerBroken(
                f"the runner wrote no report (child {answer}): the profile was not measured"
            )
        record = json.loads(report_path.read_text())
        if record.get("refused"):
            # The runner refused to measure - it wrote the reason and stopped.
            # A record with a refusal is not a measurement, and the scenario
            # fails with the reason instead of reading the half-empty report.
            raise LayerBroken(f"the runner refused to measure: {record['refused']}")
        if reaped.get("exit_code") not in (0, None) or reaped.get("signal") is not None:
            raise LayerBroken(f"the runner exited abnormally: {reaped}")
        record["reaped"] = answer
        record["host_ns"] = record_host_ns
        return record
    finally:
        if own:
            # A cleanup failure is reported, never swallowed: it goes to
            # stderr AND is attached to the record by the caller path that
            # built one. It must not replace the primary error.
            record_scratch = scratch.close()
            if record_scratch:
                if record is not None:
                    record["scratch_cleanup_error"] = record_scratch
                else:
                    print(record_scratch, file=sys.stderr)


def _layers_of(record: dict, profile: Profile) -> dict:
    """What each layer did, read from the inode of the namespace.

    The comparison is against the HOST's namespaces and not against the
    reading of the runner: the runner is started INSIDE the profile, so its
    own reading is the "after", and the host's is the "before".
    """

    wanted = set(profile.layers)
    compared = layers.compare_namespaces(
        record["host_ns"],
        record["ns"],
        requested=wanted,
        pid_from_children="pid" in wanted,
    )
    result: dict[str, dict] = {}
    for name in layers.ENTER_ORDER:
        did_change = compared["changed"].get(name)
        result[name] = {
            "asked": name in wanted,
            "changed": did_change,
            # A layer is INDEPENDENT when it changed exactly when it was
            # asked: changed and not asked is a layer enabled behind the
            # caller's back, and asked and not changed is a layer that did
            # not happen.
            "independent": did_change == (name in wanted),
        }
    result["_capabilities"] = compared
    return result


def _profile_record(profile: Profile, record: dict) -> dict:
    baseline = record.get("baseline") or {}
    capability_rows = _layers_of(record, profile)
    capabilities = capability_rows.pop("_capabilities")
    result = {
        "profile": profile.record(),
        "pid": record.get("pid"),
        "reaped": record.get("reaped"),
        "layers": capability_rows,
        "capabilities": capabilities,
        "baseline": baseline,
        "no_new_privs": record.get("no_new_privs"),
    }
    if record.get("scratch_cleanup_error"):
        result["scratch_cleanup_error"] = record["scratch_cleanup_error"]
    return result


def scenario_integration() -> dict:
    """End-to-end: Bubblewrap workload under the real host_root Supervisor.

    This does NOT use the research unshare() path. It launches bwrap through
    the #14 Supervisor so credentials, FD hygiene, cgroup ownership and
    cleanup are the real production baseline.
    """

    import integration

    return integration.run_bwrap_under_supervisor()


def scenario_host() -> dict:
    """What the host is, and what each layer needs from it."""

    host = layers.detect()
    record = host.record()
    broken = {
        name: answer.record()
        for name, answer in host.layers.items()
        if answer.state == results_module.FAILED
    }
    broken.update(
        {
            f"no-new-privs:{name}": answer
            for name, answer in host.after_no_new_privs.items()
            if answer.get("state") == results_module.FAILED
        }
    )
    if host.seccomp_state == results_module.FAILED:
        broken["seccomp"] = {"state": host.seccomp_state, "reason": host.seccomp_reason}
    if broken:
        raise LayerBroken(f"host capability measurement failed: {broken}")
    return record


def scenario_parity() -> dict:
    """Parity with the Bubblewrap sandbox agent-isolation really builds.

    It is a module of its own (`parity.py`) because it reads the CONSUMER's
    argv from the consumer, and a limitation of that reading is a limitation
    of the measurement - reported, never a success.
    """

    import parity

    return parity.measure()


def _consumer_or_record(capability: str) -> tuple[Path | None, dict | None]:
    """The pinned consumer, or the record of why there is none.

    The consumer checkout is a PREREQUISITE, not a failure: without it the
    measurement did not happen, and it says so - unless the run is a
    REQUIRED one, where a missing prerequisite is a failure.
    """

    import parity

    repo, result = parity._consumer_repo()
    if repo is not None:
        return repo, None
    assert result is not None
    record = result.record()
    record["capability"] = capability
    record["measured"] = False
    return None, record


def scenario_syscall_policy() -> dict:
    """The syscall policy of the REAL agent workflow, measured here.

    The workload runs inside the consumer's own sandbox under an allow-list
    policy, and the syscalls it does not need are refused with `EPERM`.
    """

    import syscall_policy

    repo, record = _consumer_or_record("syscall-policy")
    if repo is None:
        assert record is not None
        return record
    record = syscall_policy.measure(repo)
    record["capability"] = "syscall-policy"
    return record


def scenario_syscall_surface() -> dict:
    """Which syscalls the workflow NEEDS, and which it only happens to make.

    Every measured syscall is denied on its own and the workflow is run
    again: the syscalls the workflow survives without are the optional ones,
    and they are not in the policy.
    """

    import syscall_policy

    repo, record = _consumer_or_record("syscall-surface")
    if repo is None:
        assert record is not None
        return record
    record = syscall_policy.classify(repo)
    record["capability"] = "syscall-surface"
    return record


def scenario_pid_inventory() -> dict:
    """Every PID producer and consumer of the pinned consumer, checked.

    The table of `docs/pid-inventory.md` is the inventory; the AST of the
    pinned checkout is what it is checked against.  A callsite the table
    does not name, or a row the code does not have, is a drift.
    """

    import pid_inventory

    repo, record = _consumer_or_record("pid-inventory")
    if repo is None:
        assert record is not None
        return record
    doc = Path(__file__).resolve().parents[2] / "docs" / "pid-inventory.md"
    record = pid_inventory.inventory(repo, doc)
    record["capability"] = "pid-inventory"
    record["state"] = "failed" if record["drift"] else "supported"
    record["measured"] = not record["drift"]
    if record["drift"]:
        record["reason"] = (
            "the inventory does not match the consumer: "
            f"unclassified={record['unclassified']}, stale={record['stale']}, "
            f"wrong_class={record['wrong_class']}, misclassified={record['misclassified']}"
        )
    return record


def _profile(*names: str) -> Profile:
    """A profile of the given layers, in the privilege model of this host.

    The user namespace is asked for only when a requested layer NEEDS it - a
    layer that this host can create directly is measured directly, and one
    that it cannot is measured inside a user namespace when the host gives
    one.  On a privileged host that can create the namespaces directly,
    asking for a user namespace it does not need would measure a different
    privilege model than the one the host actually offers.

    Every requested layer is checked, and a layer the host refuses is a
    REFUSAL with its reason - not a child that dies entering the profile.
    A host that gives `mount` and refuses `pid` is a host that cannot measure
    the PID scenario, and it says so instead of failing the run.
    """

    host = layers.detect()
    for name in names:
        answer = host.layers[name]
        if not answer.available:
            if answer.state == results_module.UNSUPPORTED:
                raise LayerUnavailable(f"this host gives no {name} namespace: {answer.reason}")
            if answer.state == results_module.NOT_TESTED:
                raise LayerNotTested(f"the {name} layer was not tested: {answer.reason}")
            raise LayerBroken(f"the capability probe for {name} failed: {answer.reason}")
    needs_user = any(not host.direct[name].available for name in names)
    wanted = ["user"] if needs_user and host.layers["user"].available else []
    wanted += [name for name in names if name not in wanted]
    return Profile(layers=tuple(wanted))


def scenario_user() -> dict:
    """The user namespace: the mapping, the setgroups order, the ownership."""

    host = layers.detect()
    if not host.layers["user"].available:
        if host.layers["user"].state == results_module.FAILED:
            raise LayerBroken(host.layers["user"].reason)
        if host.layers["user"].state == results_module.NOT_TESTED:
            raise LayerNotTested(host.layers["user"].reason)
        raise LayerUnavailable(host.layers["user"].reason or "this host gives no user namespace")
    single = Profile(layers=("user",))
    record = _run(single)
    result = _profile_record(single, record)
    # The mapping of a RANGE needs newuidmap and a subordinate id range.
    range_available = host.subuid is not None and host.subgid is not None and host.mappers
    result["range_mapping_available"] = range_available
    if range_available:
        ranged = Profile(layers=("user",), uid_map="range")
        range_record = _run(ranged)
        result["range"] = {
            "profile": ranged.record(),
            "identity": range_record["identity"],
            "status": range_record["status"],
        }
    result["report"] = record
    # The OWNERSHIP of a file made inside the mapping, read from both sides:
    # a file created in the user namespace is owned by namespace uid 0, and
    # the HOST sees it owned by the uid that 0 is mapped to.  A mapping that
    # only looks right in /proc/self/uid_map can still hand a consumer a file
    # it does not own.
    result["file_ownership"] = _file_ownership()
    # The ORDER of the mapping: setgroups before the gid map.  Measured by
    # a child that tries the two writes in the wrong order and reports the
    # kernel's answer.
    result["setgroups_before_gid_map"] = _setgroups_order()
    return result


def _file_ownership() -> dict:
    """Read the HOST ownership of a file created as namespace uid 0."""

    directory = Path(tempfile.mkdtemp(prefix="poc-ns-owner-"))
    result: dict = {}
    try:
        # The directory stays PRIVATE: the workload writes as namespace uid 0,
        # which is the caller's own uid on the host.
        target = directory / "owned"
        profile = Profile(layers=("user",))
        script_path = directory / "make.py"
        script_path.write_text(
            f"import pathlib\npath = pathlib.Path({str(target)!r})\npath.write_text('x')\n"
        )
        spec = {"report": str(directory / "report.json"), "setup": {}, "profile": profile.record()}
        pid = layers.spawn(profile, spec, directory, argv=[sys.executable, "-I", str(script_path)])
        answer = layers.reap_status(pid)
        result = {
            "reaped": answer,
            "host_uid": os.getuid(),
            "host_sees_uid": target.stat().st_uid if target.exists() else None,
        }
        return result
    finally:
        cleanup_error = linux.remove_tree(directory)
        if cleanup_error:
            if result:
                result["scratch_cleanup_error"] = cleanup_error
            else:
                print(cleanup_error, file=sys.stderr)


def _setgroups_order() -> dict:
    """Write the gid map BEFORE setgroups, and record the kernel's answer.

    The kernel refuses the gid map of an unprivileged writer while
    setgroups is still allowed, and the refusal is the reason the order is a
    prerequisite and not a style.
    """

    read_fd, write_fd = os.pipe()
    try:
        pid = os.fork()
    except OSError:
        os.close(read_fd)
        os.close(write_fd)
        raise
    if pid == 0:  # pragma: no cover - the child never returns
        os.close(read_fd)
        answer: dict = {}
        try:
            os.unshare(os.CLONE_NEWUSER)
            entry = f"0 {os.getgid()} 1"
            try:
                Path("/proc/self/gid_map").write_text(entry)
                answer["gid_map_first"] = "accepted"
            except OSError as exc:
                answer["gid_map_first"] = f"refused {exc.errno}: {exc.strerror}"
            try:
                Path("/proc/self/setgroups").write_text("deny")
                answer["setgroups_after"] = "accepted"
                answer["setgroups_after_errno"] = None
            except OSError as exc:
                answer["setgroups_after"] = f"refused {exc.errno}: {exc.strerror}"
                answer["setgroups_after_errno"] = exc.errno
            try:
                Path("/proc/self/gid_map").write_text(entry)
                answer["gid_map_after_setgroups"] = "accepted"
            except OSError as exc:
                answer["gid_map_after_setgroups"] = f"refused {exc.errno}: {exc.strerror}"
        finally:
            os.write(write_fd, json.dumps(answer).encode())
            os.close(write_fd)
            os._exit(0)
    os.close(write_fd)
    chunks = []
    # Bounded read: the child writes once and exits; a child that neither
    # writes nor exits must not hang the scenario (and its caller) forever.
    import select as _select

    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        ready, _, _ = _select.select([read_fd], [], [], max(0.0, deadline - time.monotonic()))
        if not ready:
            break
        chunk = os.read(read_fd, 4096)
        if not chunk:
            break
        chunks.append(chunk)
    os.close(read_fd)
    if layers.reap(pid) == "TIMED OUT":
        return {"error": "the setgroups-order child did not finish within 10s"}
    try:
        return json.loads(b"".join(chunks))
    except ValueError:
        return {"error": b"".join(chunks).decode(errors="replace")}


def scenario_mount() -> dict:
    """The mount namespace: propagation, a private root, a bind mount, procfs."""

    scratch = _Scratch()
    bind_source = scratch.directory / "bind-source"
    bind_source.mkdir()
    (bind_source / "one").write_text("1")
    bind_target = scratch.directory / "bind-target"
    proc_target = scratch.directory / "proc"
    setup = {
        "mount-private": True,
        "bind": [str(bind_source), str(bind_target), True],
        "pid-child": str(proc_target),
    }
    result: dict = {}
    try:
        profile = _profile("mount", "pid")
        record = _run(profile, setup, scratch)
        result = _profile_record(profile, record)
        # The host side of the bind: a mount made inside the namespace must not
        # propagate back.  The host reads the target path AFTER the run, and it
        # must NOT see the source's content through it - and it must not be a
        # mount point of this process's mount table at all.
        result["host_sees_bind_target"] = bind_target.exists() and ((bind_target / "one").exists())
        result["host_mount_at_target"] = _is_a_mount_point(str(bind_target))
        result["report"] = record
        return result
    finally:
        result_scratch = scratch.close()
        if result_scratch:
            if result:
                result["scratch_cleanup_error"] = result_scratch
            else:
                print(result_scratch, file=sys.stderr)


def _is_a_mount_point(path: str) -> bool:
    """Whether `path` is a mount point of THIS (host) process, by mountinfo.

    A mount table that cannot be read is an ERROR of this measurement: the
    answer is not `False`, because a false answer would be a proof that
    nothing is mounted there.  The error travels to the caller, and the
    scenario fails instead of reporting an absence nobody observed.
    """

    resolved = os.path.realpath(path)
    return any(row["mount_point"] == resolved for row in linux.mountinfo())


def scenario_pid() -> dict:
    """The PID namespace: the local pid, NSpid, procfs and the host correlation."""

    scratch = _Scratch()
    proc_target = scratch.directory / "proc"
    result: dict = {}
    try:
        profile = _profile("pid", "mount")
        record = _run(profile, {"pid-child": str(proc_target)}, scratch)
        result = _profile_record(profile, record)
        child = record["setup"].get("pid-child", {})
        # The HOST pid of the workload is the fork's answer in this process -
        # the runner is inside the namespace and its own pid is the local one.
        result["host_pid"] = child.get("host_pid")
        result["host_identity"] = child.get("host_identity")
        result["nspid"] = child.get("nspid")
        result["pid_in_namespace"] = child.get("pid_in_namespace")
        result["ppid_in_namespace"] = child.get("ppid_in_namespace")
        result["proc_entries"] = child.get("proc", {}).get("entries")
        result["workload_no_new_privs"] = child.get("no_new_privs")
        # `pid_for_children` is the namespace the runner's children entered, and
        # it is the fact that proves the PID layer: the runner keeps its own
        # `pid` namespace, and only the children get the new one.
        result["pid_for_children"] = record.get("ns", {}).get("pid_for_children")
        result["runner_pid_inode"] = record.get("ns", {}).get("pid")
        result["host_pid_inode"] = layers.ns_inodes().get("pid")
        result["host_pid_for_children_inode"] = layers.ns_inodes().get("pid_for_children")
        # The host-side lookup by HOST pid is measured on a workload that STAYS
        # alive (`pid-paths`): this child exits as soon as it has reported, and
        # a lookup of a process that is already gone would prove nothing.
        result["report"] = record
        return result
    finally:
        result_scratch = scratch.close()
        if result_scratch:
            if result:
                result["scratch_cleanup_error"] = result_scratch
            else:
                print(result_scratch, file=sys.stderr)


def scenario_net() -> dict:
    """The network namespace: an empty one, the loopback, and egress."""

    profile = _profile("net")
    record = _run(profile, {"lo-up": True})
    result = _profile_record(profile, record)
    result["interfaces"] = record["interfaces"]
    result["egress"] = record["egress"]
    result["lo"] = record["setup"].get("lo-up")
    # The difference between an EMPTY namespace and an ENFORCED deny policy:
    # can this process JOIN the host's network namespace?  The descriptor is
    # opened by the SCENARIO, on the host, and handed to the runner by number:
    # an unprivileged runner may not open /proc/1/ns/net itself, and a probe
    # that could not open it would prove nothing about the join.
    host = layers.detect()
    result["host_net_inode"] = host.namespaces.get("net", "")
    net_fd, net_identity = _open_host_net()
    result["host_net_fd"] = net_identity
    result["join_the_host"] = _join(profile, net_fd)
    result["inherited"] = _inherited_connection(profile)
    result["report"] = record
    return result


def _inherited_connection(profile: Profile) -> dict:
    """An already-open host connection, handed into the namespace.

    The two halves of the network boundary are measured apart: an INHERITED
    socket still carries data, and a NEW connection to the same listener does
    not.  The listener lives in THIS process and answers while the runner
    runs; the connected client socket is handed in by number.
    """

    import socket
    import threading

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(0.2)
    address = list(listener.getsockname())
    stop = threading.Event()
    ready = threading.Event()

    def serve() -> None:
        ready.set()
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with conn:
                try:
                    data = conn.recv(16)
                    if data:
                        conn.sendall(data)
                except OSError:
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    if not ready.wait(10):
        stop.set()
        listener.close()
        thread.join(timeout=10)
        raise LayerBroken("the inherited-connection server did not become ready")
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.settimeout(10)
    try:
        client.connect(tuple(address))
        fd = client.fileno()
        os.set_inheritable(fd, True)
        record = _run(profile, {"inherited_connection": [fd, address]})
        result = record["setup"].get("inherited_connection", {})
        result["fd_was_open"] = fd
        return result
    finally:
        # The runner holds its own copy of the descriptor only if the child
        # inherited it: close OURS, stop the server, and let the thread end.
        client.close()
        stop.set()
        listener.close()
        thread.join(timeout=10)
        if thread.is_alive() and sys.exc_info()[1] is None:
            raise LayerBroken("the inherited-connection server thread did not stop")


def _open_host_net() -> tuple[int | None, dict]:
    """A descriptor of the host's network namespace, and what it really is.

    The descriptor is opened on the HOST and its identity is read back from
    `/proc/self/fd`: the `setns` refusal is a measurement of the boundary
    only if the descriptor is really the host's network namespace, and an
    unreadable one is not silently reported as a refusal.
    """

    last_error: dict = {}
    for path in ("/proc/self/ns/net", "/proc/1/ns/net"):
        try:
            fd = os.open(path, os.O_RDONLY)
        except OSError as exc:
            last_error = {"opened": False, "path": path, "errno": exc.errno}
            continue
        try:
            target = os.readlink(f"/proc/self/fd/{fd}")
        except OSError as exc:
            os.close(fd)
            return None, {"opened": False, "path": path, "errno": exc.errno, "why": "no identity"}
        return fd, {"opened": True, "path": path, "target": target}
    return None, last_error or {"opened": False, "why": "no candidate path"}


def _join(profile: Profile, net_fd: int | None) -> dict:
    if net_fd is None:
        return {
            "joined": False,
            "opened": False,
            "setns_attempted": False,
            "error": "the host netns could not be opened",
        }
    try:
        # The descriptor is inherited by the child: the runner joins by NUMBER.
        os.set_inheritable(net_fd, True)
        record = _run(profile, {"setns_fd": net_fd})
        return record["setup"].get("setns", {})
    finally:
        os.close(net_fd)


def scenario_ipc() -> dict:
    """The IPC namespace: a System V segment is local to it."""

    profile = _profile("ipc")
    result: dict = {}
    control: dict | None = None
    try:
        control = _create_host_control_segment()
        result["host_control_segment"] = control
        record = _run(profile, {"shm": control["key"]})
        result.update(_profile_record(profile, record))
        shm = record["setup"].get("shm") or {}
        result["shm"] = shm
        return result
    finally:
        cleanup_error = _remove_owned_host_control_segment(control)
        if cleanup_error:
            if sys.exc_info()[1] is not None:
                print(cleanup_error, file=sys.stderr)
            else:
                result["host_control_cleanup_error"] = cleanup_error


def scenario_uts() -> dict:
    """The UTS namespace: the hostname is local to it."""

    profile = _profile("uts")
    name = f"poc-uts-{os.getpid()}-{time.monotonic_ns() & 0xFFFFFFF:x}"[:63]
    host_before = __import__("socket").gethostname()
    record = _run(profile, {"hostname": name})
    result = _profile_record(profile, record)
    hostname = record["setup"].get("hostname") or {}
    result["hostname"] = hostname
    result["host_hostname_before"] = host_before
    # Host hostname is read after the run; it must not have changed.
    result["host_hostname_after"] = __import__("socket").gethostname()
    result["expected_hostname"] = name
    result["report"] = record
    return result


def scenario_seccomp() -> dict:
    """The seccomp filter: allow, deny, and a profile that cannot be installed."""

    answer = layers.seccomp_supported()
    if not answer.available:
        if answer.state == results_module.UNSUPPORTED:
            raise LayerUnavailable(answer.reason)
        if answer.state == results_module.NOT_TESTED:
            raise LayerNotTested(answer.reason)
        raise LayerBroken(answer.reason)
    if not layers.libseccomp_available():
        raise LayerNotTested("libseccomp is not available (required for the seccomp experiment)")
    result: dict = {"profiles": {}, "namespace_evidence": {}}
    for name in ("allow", "deny", "deny-fork", "invalid", "unresolvable"):
        # No layer is asked for: seccomp is a filter and not a namespace, and
        # the install sets `no_new_privs` itself.  A host that gives seccomp
        # but no user namespace still measures it.
        profile = Profile(layers=(), seccomp=name)
        record = _run(profile, measure_seccomp_refusal=name in {"invalid", "unresolvable"})
        result["profiles"][name] = record.get("seccomp")
        result["namespace_evidence"][name] = _layers_of(record, profile)
    return result


def scenario_lsm() -> dict:
    """Record observable LSM metadata without claiming enforcement."""

    host = layers.detect()
    result = {
        "lsm": host.lsm,
        "selinux": host.selinux,
        "apparmor": host.apparmor,
        "host_label": linux.lsm_label(),
        "per_layer": {},
    }
    for name in layers.ENTER_ORDER:
        answer = host.layers[name]
        if not answer.available:
            if answer.state == results_module.FAILED:
                raise LayerBroken(f"the {name} capability probe failed: {answer.reason}")
            result["per_layer"][name] = {
                "state": answer.state,
                "measured": False,
                "reason": answer.reason,
            }
            continue
        profile = _profile(name)
        record = _run(profile)
        result["per_layer"][name] = {
            "state": results_module.SUPPORTED,
            "measured": True,
            "label": record.get("lsm"),
            "layers": _profile_record(profile, record)["layers"],
        }
    result["enforcement"] = _lsm_enforcement(host, result["per_layer"])
    return result


def _lsm_enforcement(host: layers.Host, per_layer: dict) -> dict:
    """Keep enforcement not-tested until a controlled denial experiment exists."""

    evidence = {
        "kernel_lsm": host.lsm,
        "selinux": host.selinux,
        "apparmor": host.apparmor,
        "host_label": linux.lsm_label(),
        "profile_labels": {
            name: answer.get("label") for name, answer in per_layer.items() if answer["measured"]
        },
    }
    result = results_module.not_tested(
        "no controlled action was proven to be denied by an LSM; labels and errno "
        "do not establish enforcement",
        **evidence,
    ).record()
    result["capability"] = "lsm-enforcement"
    return result


def _bwrap_runtime_binds() -> list[str]:
    """The read-only system paths every bwrap probe needs to start a shell."""

    argv: list[str] = []
    for path in ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc/passwd"):
        if Path(path).exists():
            argv.extend(["--ro-bind", path, path])
    return argv


def _bwrap_preflight(bwrap: str) -> dict:
    """Confirm that this bwrap can enter its sandbox and execute a payload."""

    try:
        version = subprocess.run([bwrap, "--version"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise LayerBroken(f"bubblewrap could not be executed: {exc}") from exc
    if version.returncode != 0:
        raise LayerBroken(f"bubblewrap --version failed: {version.stderr.strip()}")

    scratch = Path(tempfile.mkdtemp(prefix="poc-bwrap-preflight-"))
    ready = scratch / "ready"
    command = [
        bwrap,
        "--die-with-parent",
        "--unshare-user",
        *_bwrap_runtime_binds(),
        "--bind",
        str(scratch),
        "/probe",
        "--",
        "/bin/sh",
        "-c",
        "printf ok > /probe/ready",
    ]
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=30)
        if done.returncode != 0 and not ready.exists():
            raise LayerUnavailable(f"bubblewrap could not start its sandbox: {done.stderr.strip()}")
        if not ready.exists():
            raise LayerBroken("bubblewrap exited without running the preflight payload")
        if done.returncode != 0:
            raise LayerBroken(f"bubblewrap failed after running its payload: {done.stderr.strip()}")
        return {
            "state": results_module.SUPPORTED,
            "version": version.stdout.strip(),
            "stdout": done.stdout,
            "stderr": done.stderr,
        }
    except subprocess.TimeoutExpired as exc:
        raise LayerBroken(f"bubblewrap preflight timed out after {exc.timeout}s") from exc
    finally:
        cleanup_error = linux.remove_tree(scratch)
        if cleanup_error:
            if sys.exc_info()[1] is None:
                raise LayerBroken(cleanup_error)
            print(cleanup_error, file=sys.stderr)


def scenario_bwrap() -> dict:
    """The guarantees of Bubblewrap, beside the layers this experiment measures.

    agent-isolation uses Bubblewrap today, and the issue asks for the mount
    and user namespace behaviour to be COMPARED with it - not weakened.
    """

    host = layers.detect()
    if not host.bwrap:
        raise LayerNotTested("bwrap is not on this host")
    result: dict = {"bwrap": host.bwrap, "preflight": _bwrap_preflight(host.bwrap)}
    # The default of bwrap: everything unshared.
    command = [
        host.bwrap,
        *_bwrap_runtime_binds(),
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--unshare-all",
        "--",
        "/usr/bin/sh",
        "-c",
        'echo "uid=$(id -u)"; readlink /proc/self/ns/*; '
        "grep -E '^(CapEff|NoNewPrivs|Seccomp):' /proc/self/status; "
        'awk \'$5=="/"{print "root " $7}\' /proc/self/mountinfo; '
        "ls /sys/class/net; cat /proc/sys/kernel/hostname",
    ]
    done = subprocess.run(command, capture_output=True, text=True, timeout=30)
    all_namespaces, all_uid = _parse_bwrap_namespaces(done.stdout)
    result["unshare_all"] = {
        "returncode": done.returncode,
        "stdout": done.stdout,
        "stderr": done.stderr.strip(),
        "uid": all_uid,
        "host_uid": os.getuid(),
        "namespaces": all_namespaces,
        "host_namespaces": host.namespaces,
        "capabilities": layers.compare_namespaces(
            host.namespaces,
            all_namespaces,
            requested=set(layers.ENTER_ORDER),
        ),
    }
    # A bwrap that asks for the user and the mount namespace only, and the
    # FILESYSTEM guarantees are measured in it beside the namespaces: the
    # issue asks that the ro-bind, the propagation and the symlink handling
    # not be weakened, and a run that made the namespaces but left a bind
    # writable would be exactly that weakening.  `--proc` is there because the
    # measurement reads /proc/self/mountinfo INSIDE the sandbox.
    command = [
        host.bwrap,
        *_bwrap_runtime_binds(),
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        # bwrap ALWAYS makes the mount namespace; the subset asks for the user
        # namespace and the IPC one, and NOT the network, the PID or the UTS
        # one - the record says which namespaces the run really made.
        "--unshare-user",
        "--unshare-ipc",
        "--",
        "/usr/bin/sh",
        "-c",
        'echo "uid=$(id -u)"; readlink /proc/self/ns/*',
    ]
    done = subprocess.run(command, capture_output=True, text=True, timeout=30)
    namespaces, subset_uid = _parse_bwrap_namespaces(done.stdout)
    result["user_mount_ipc"] = {
        "returncode": done.returncode,
        "stdout": done.stdout,
        "uid": subset_uid,
        "host_uid": os.getuid(),
        "stderr": done.stderr.strip(),
        # The namespaces the run really made, read from its own output: the
        # exit code alone cannot tell a subset from a refusal.
        "namespaces": namespaces,
        # The HOST's inodes, so a namespace the run did NOT ask for is read as
        # "still the host's" and not as "absent from the listing" - bwrap lists
        # every namespace of the process, inherited ones included.
        "host_namespaces": host.namespaces,
        "capabilities": layers.compare_namespaces(
            host.namespaces,
            namespaces,
            requested={"user", "ipc"},
            implicit={"mount"},
        ),
        "refused": done.returncode != 0,
    }
    result["filesystem"] = _bwrap_filesystem(host) if done.returncode == 0 else {"measured": False}
    # What bwrap creates when it is asked for NO namespace: the backend's own
    # limitations, MEASURED instead of assumed.  bwrap always makes a mount
    # namespace (it has to, to build the sandbox), and on an unprivileged host
    # it may also make a user namespace by itself.  A profile that promises
    # "no mount namespace" would be promising something the backend does not
    # do, so the effective capabilities have to say what is really there.
    minimal = [
        host.bwrap,
        *_bwrap_runtime_binds(),
        "--proc",
        "/proc",
        "--",
        "/usr/bin/sh",
        "-c",
        'echo "uid=$(id -u)"; readlink /proc/self/ns/*',
    ]
    done = subprocess.run(minimal, capture_output=True, text=True, timeout=30)
    minimal_namespaces, minimal_uid = _parse_bwrap_namespaces(done.stdout)

    result["no_namespace_asked"] = {
        "returncode": done.returncode,
        "uid": minimal_uid,
        "host_uid": os.getuid(),
        "stderr": done.stderr.strip(),
        "namespaces": minimal_namespaces,
        "host_namespaces": host.namespaces,
        "capabilities": layers.compare_namespaces(
            host.namespaces,
            minimal_namespaces,
            requested=set(),
            implicit={"mount"},
            conditional={"user"},
        ),
    }
    return result


def _parse_bwrap_namespaces(stdout: str) -> tuple[dict[str, str], int | None]:
    """Parse the uid and `readlink /proc/self/ns/*` output of a bwrap probe."""

    namespaces: dict[str, str] = {}
    uid: int | None = None
    for line in stdout.splitlines():
        if line.startswith("uid="):
            try:
                uid = int(line.removeprefix("uid="))
            except ValueError:
                uid = None
            continue
        name, _, rest = line.partition(":")
        if rest:
            namespaces[name] = rest
    return namespaces, uid


_BWRAP_PARENT_PROBE = r"""
import json, os, signal, subprocess, sys, time
token, record, ready_dir, mode = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

def write_json(path, obj):
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(obj, f)
    os.replace(tmp, path)

def proc_identity(pid):
    try:
        with open(f'/proc/{pid}/stat') as f:
            stat = f.read().rsplit(')', 1)[1].split()
        with open(f'/proc/{pid}/comm') as f:
            comm = f.read().strip()
        with open(f'/proc/{pid}/cmdline', 'rb') as f:
            cmdline = f.read().replace(b'\x00', b' ').decode(errors='replace')
        starttime = stat[19]
        return {'pid': pid, 'starttime': starttime, 'ppid': int(stat[1]),
                'state': stat[0], 'comm': comm, 'cmdline': cmdline}
    except OSError as exc:
        return {'pid': pid, 'missing': str(exc)}

def procs_with(t):
    found = {}
    for entry in os.listdir('/proc'):
        if not entry.isdigit():
            continue
        try:
            with open(f'/proc/{entry}/cmdline', 'rb') as f:
                cmdline = f.read().replace(b'\x00', b' ')
        except OSError:
            continue
        if t.encode() in cmdline:
            pid = int(entry)
            found[str(pid)] = proc_identity(pid)
    return found

workload = r'''
import json, os, signal, sys
ready_dir = sys.argv[2]

def write_json(path, obj):
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(obj, f)
    os.replace(tmp, path)

def ident(pid=None):
    pid = os.getpid() if pid is None else pid
    with open(f'/proc/{pid}/stat') as f:
        stat = f.read().rsplit(')', 1)[1].split()
    with open('/proc/self/status') as f:
        nspid = next((line.split(':', 1)[1].split() for line in f
                      if line.startswith('NSpid:')), [str(os.getpid())])
    return {'pid': int(nspid[0]), 'local_pid': int(nspid[-1]),
            'starttime': stat[19], 'ppid': int(stat[1]), 'sid': int(stat[3])}

child = os.fork()
if child == 0:
    write_json(os.path.join(ready_dir, 'descendant.ready'), ident())
    signal.pause()
else:
    write_json(os.path.join(ready_dir, 'leader.ready'),
               {'leader': ident(), 'descendant_pid': child})
    signal.pause()
'''

argv = [BWRAP, '--die-with-parent',
        '--ro-bind', '/usr', '/usr',
        '--ro-bind', '/lib64', '/lib64',
        '--ro-bind', '/lib', '/lib',
        '--proc', '/proc', '--dev', '/dev',
        '--bind', ready_dir, '/scratch']
if mode == 'pid':
    argv += ['--unshare-pid']
argv += ['--', PYTHON, '-I', '-c', workload, token, '/scratch']
child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL, start_new_session=False)

deadline = time.monotonic() + 10
leader_path = os.path.join(ready_dir, 'leader.ready')
desc_path = os.path.join(ready_dir, 'descendant.ready')
while time.monotonic() < deadline:
    if os.path.exists(leader_path) and os.path.exists(desc_path):
        break
    if child.poll() is not None:
        break
    time.sleep(0.05)

result = {
    'parent': proc_identity(os.getpid()),
    'bwrap_pid': child.pid,
    'bwrap_identity': proc_identity(child.pid),
    'token': token,
    'mode': mode,
    'bwrap_alive_before': child.poll() is None,
}
try:
    with open(leader_path) as f:
        leader_workload_view = json.load(f)
except Exception as exc:
    result['leader_ready_error'] = str(exc)
    leader_workload_view = {}
try:
    with open(desc_path) as f:
        descendant_workload_view = json.load(f)
except Exception as exc:
    result['descendant_ready_error'] = str(exc)
    descendant_workload_view = {}
before = procs_with(token)
others = {int(pid): item for pid, item in before.items()
          if int(pid) not in (os.getpid(), child.pid)}
workload_processes = [item for item in others.values() if item.get('comm') != 'bwrap']
workload_pids = {item['pid'] for item in workload_processes}
leader_candidates = [item for item in workload_processes
                     if item.get('ppid') not in workload_pids]
leader_host = leader_candidates[0] if leader_candidates else None
descendant_candidates = [item for item in workload_processes
                         if leader_host is not None and item.get('ppid') == leader_host['pid']]
descendant_host = descendant_candidates[0] if descendant_candidates else None
if leader_host is None:
    result['leader_identity_error'] = 'no host process has bwrap as its parent'
else:
    result['leader_ready'] = {
        'leader': leader_host,
        'workload_view': leader_workload_view,
    }
if descendant_host is None:
    result['descendant_identity_error'] = 'no host process has the leader as its parent'
else:
    result['descendant_ready'] = descendant_host
    result['descendant_workload_view'] = descendant_workload_view
result['readiness'] = {
    'ready': leader_host is not None and descendant_host is not None,
    'leader_ready_error': result.get('leader_ready_error') or result.get('leader_identity_error'),
    'descendant_ready_error': result.get('descendant_identity_error'),
}
result['before'] = before
write_json(record, result)
if not result['readiness']['ready']:
    sys.exit(12)
os.kill(os.getpid(), 9)
"""


def scenario_bwrap_parent_death() -> dict:
    """Measure Bubblewrap parent death, not systemd/cgroup lifecycle.

    A synthetic parent process starts bwrap, waits for the workload leader and
    descendant to report readiness, and then SIGKILLs itself.  This measures
    `--die-with-parent` and PID-namespace init death only.  Whole-workload
    lifecycle belongs to the existing host_root systemd/cgroup experiment.
    """

    host = layers.detect()
    if not host.bwrap:
        raise LayerNotTested("bwrap is not on this host")
    results: dict = {}
    for mode in ("plain", "pid"):
        results[mode] = _bwrap_parent_death_once(host, mode)
    return results


def _sandbox_python() -> str:
    """A Python interpreter that exists INSIDE the bwrap sandbox.

    The sandbox binds /usr, /lib and /lib64, so the interpreter has to be one
    under them: the interpreter of this process may be a virtual environment
    outside /usr, which the sandbox does not see - and a workload that cannot
    be executed would look like a chain that died, not like a missing path.
    """

    for candidate in ("/usr/bin/python3", "/usr/bin/python"):
        if Path(candidate).exists():
            return candidate
    raise LayerNotTested("no Python interpreter is visible inside the sandbox (/usr/bin)")


def _proc_identity(pid: int) -> dict:
    return process_identity.snapshot(pid)


def _wait_gone(identity: dict | None, *, deadline_seconds: float) -> dict:
    # An identity without a stable start time proves NOTHING: the wait says
    # "unknown", and it never says "gone".
    return process_identity.wait_gone(identity or {}, deadline_seconds)


def _signal_host_identity(identity: dict, signum: int) -> dict:
    """The single verified pidfd signal path used by the experiment."""

    return process_identity.signal_verified(identity, signum)


def _bwrap_parent_death_once(host: layers.Host, mode: str) -> dict:
    scratch = _Scratch()
    record_path = scratch.directory / "record.json"
    ready_dir = scratch.directory / "ready"
    ready_dir.mkdir()
    token = f"poc-bwrap-death-{os.getpid()}-{time.monotonic_ns()}"
    record: dict = {}
    program = _BWRAP_PARENT_PROBE.replace("BWRAP", repr(host.bwrap)).replace(
        "PYTHON", repr(_sandbox_python())
    )
    parent = None
    parent_identity: dict | None = None
    try:
        parent = subprocess.Popen(
            [sys.executable, "-I", "-c", program, token, str(record_path), str(ready_dir), mode],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        parent_identity = process_identity.snapshot(parent.pid)
        stdout, stderr = parent.communicate(timeout=15)
        exit_status = parent.returncode
        deadline = time.monotonic() + 5
        while not record_path.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        if not record_path.exists():
            return {
                "parent_exit": exit_status,
                "error": "the synthetic parent left no record",
                "stdout": stdout,
                "stderr": stderr,
            }
        record = json.loads(record_path.read_text())
        record["parent_exit"] = exit_status
        record["parent_killed"] = exit_status == -9
        record["parent_stdout"] = stdout
        record["parent_stderr"] = stderr
        if not (record.get("readiness") or {}).get("ready"):
            return {
                **record,
                "error": "readiness was not reached; parent death was not measured",
            }

        bwrap_identity = record.get("bwrap_identity") or {"pid": record.get("bwrap_pid")}
        leader_ready = (record.get("leader_ready") or {}).get("leader")
        descendant_ready = record.get("descendant_ready")

        # The contract under test: --die-with-parent terminates bwrap after its
        # synthetic parent is killed. Poll with a monotonic deadline.
        record["bwrap_gone"] = _wait_gone(bwrap_identity, deadline_seconds=5)
        # Workload leader is inside bwrap; once bwrap is dead, leader must be gone.
        record["leader_gone"] = _wait_gone(leader_ready, deadline_seconds=5)
        # Descendant fate is mechanism-specific and observed, not assumed.
        record["descendant_gone"] = _wait_gone(descendant_ready, deadline_seconds=5)

        survivors = _procs_with(token)
        record["after"] = survivors
        record["survivor_identities"] = {str(pid): identity for pid, identity in survivors.items()}
        return record
    finally:
        primary_error = sys.exc_info()[1] is not None
        cleanup_errors: list[str] = []
        # Stop the synthetic parent through its verified identity.  Bubblewrap
        # then follows --die-with-parent; any remaining token process is stopped
        # by its own pidfd and checked for disappearance.
        if parent is not None and parent.poll() is None and parent_identity is not None:
            _signal_host_identity(parent_identity, 9)
            with contextlib.suppress(Exception):
                parent.communicate(timeout=5)
        leaked = _procs_with(token)
        for identity in leaked.values():
            outcome = _signal_host_identity(identity, 9)
            gone = _wait_gone(identity, deadline_seconds=5)
            if not gone["gone"]:
                cleanup_errors.append(
                    f"the owned process {identity.get('pid')} was not stopped: {outcome} {gone}"
                )
        leaked_after = _procs_with(token)
        if leaked_after:
            cleanup_errors.append(f"bwrap-parent-death scenario leaked processes: {leaked_after}")
        record["cleanup"] = {
            "survivors_after": leaked_after,
            "complete": not leaked_after and not cleanup_errors,
        }
        scratch_cleanup = scratch.close()
        if scratch_cleanup:
            cleanup_errors.append(scratch_cleanup)
        if cleanup_errors:
            message = "; ".join(cleanup_errors)
            if primary_error:
                # Both reasons are kept: the original error travels as the
                # exception, and the cleanup failure is a NOTE of it.
                primary = sys.exc_info()[1]
                if primary is not None:
                    primary.add_note(message)
                print(message, file=sys.stderr)
            else:
                raise AssertionError(message)


def _procs_with(token: str) -> dict:
    """Processes whose argv carries the token, by pid, with stable identity."""

    found: dict = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            cmdline = Path(f"/proc/{entry}/cmdline").read_bytes().replace(b"\x00", b" ")
        except OSError:
            continue
        if token.encode() in cmdline:
            pid = int(entry)
            found[pid] = _proc_identity(pid)
    return found


def _bwrap_filesystem(host: layers.Host) -> dict:
    """The filesystem guarantees of bwrap, measured: ro-bind, propagation, symlink.

    The probe runs INSIDE the sandbox and reads the kernel's own answers: the
    options of the `/usr` mount (a read-only bind is `ro`), the write to it
    (EROFS is the proof, any other errno is not), the propagation of the root
    (a private root has none), and the resolution of a symlink bwrap made.
    """

    command = [
        host.bwrap,
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/lib64",
        "/lib64",
        "--ro-bind",
        "/lib",
        "/lib",
        "--ro-bind",
        "/etc/passwd",
        "/etc/passwd",
        "--symlink",
        "usr/bin",
        "/bin",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--unshare-user",
        "--",
        # `/usr` is what is bound, so the interpreter has to be the one under
        # it: the venv's python resolves outside the sandbox.
        _sandbox_python(),
        "-I",
        "-c",
        _BWrap_FS_PROBE,
    ]
    done = subprocess.run(command, capture_output=True, text=True, timeout=30)
    if done.returncode != 0:
        return {"measured": False, "returncode": done.returncode, "stderr": done.stderr.strip()}
    try:
        return {"measured": True, **json.loads(done.stdout)}
    except ValueError:
        return {"measured": False, "stdout": done.stdout, "stderr": done.stderr.strip()}


_BWrap_FS_PROBE = """
import errno, json, os

result = {}
try:
    with open("/usr/.poc-bwrap-write", "w") as handle:
        handle.write("x")
except OSError as exc:
    result["write_errno"] = exc.errno
    result["write_errno_name"] = errno.errorcode.get(exc.errno, "?")
else:
    result["write_errno"] = None
    os.unlink("/usr/.poc-bwrap-write")

rows = [line.split() for line in open("/proc/self/mountinfo")]
roots = [row for row in rows if row[4] == "/"]
result["root_propagation"] = [
    field
    for root in roots
    for field in root[6:root.index("-")]
    if field.split(":")[0] in ("shared", "master", "propagate_from", "unbindable")
]
usr = [row for row in rows if row[4] == "/usr"][0]
result["usr_options"] = usr[5]
result["bin_is_symlink"] = os.path.islink("/bin")
result["bin_resolves_to"] = os.path.realpath("/bin") if os.path.islink("/bin") else None
print(json.dumps(result))
"""


PROFILES = {
    "baseline": (),
    "user": ("user",),
    "user+uts": ("user", "uts"),
    "user+ipc": ("user", "ipc"),
    "user+pid": ("user", "pid"),
    "user+net": ("user", "net"),
    "user+mount": ("user", "mount"),
    "all-six": ("user", "mount", "pid", "net", "ipc", "uts"),
}
"""The named profiles of the experiment.

None of them is a DEFAULT: a profile names every layer it wants, and a
profile that names none is the host's own namespaces.  The named profiles
are the reviewed set of this experiment, and the issue says that a default
is only defined AFTER the capabilities are measured - which is what this
table is for and not what it decides.
"""


def scenario_profiles() -> dict:
    """Each named profile: which layers are on, and no layer that was not asked."""

    host = layers.detect()
    if not host.layers["user"].available:
        if host.layers["user"].state == results_module.FAILED:
            raise LayerBroken(host.layers["user"].reason)
        if host.layers["user"].state == results_module.NOT_TESTED:
            raise LayerNotTested(host.layers["user"].reason)
        raise LayerUnavailable(host.layers["user"].reason or "this host gives no user namespace")
    result: dict = {}
    for name, names in PROFILES.items():
        broken = [layer for layer in names if host.layers[layer].state == results_module.FAILED]
        if broken:
            raise LayerBroken(f"capability measurement failed for profiles: {broken}")
        missing = [layer for layer in names if not host.layers[layer].available]
        if missing:
            # A profile this host cannot measure is REPORTED as such, and not
            # attempted: the spawn would die entering the layer and the run
            # would be a failure instead of a statement about the host.  The
            # baseline and the other profiles are still measured.
            missing_states = [host.layers[layer].state for layer in missing]
            state = (
                results_module.UNSUPPORTED
                if all(item == results_module.UNSUPPORTED for item in missing_states)
                else results_module.NOT_TESTED
            )
            result[name] = {
                "profile": Profile(layers=names).record(),
                "unavailable": {layer: host.layers[layer].reason for layer in missing},
                "state": state,
                "measured": False,
            }
            continue
        profile = Profile(layers=names)
        record = _run(profile)
        result[name] = {
            **_profile_record(profile, record),
            "state": results_module.SUPPORTED,
            "measured": True,
        }
    return result


def scenario_pid_paths() -> dict:
    """The host PID lookup, and the stop paths, across the PID namespace.

    What is MEASURED is the generic path every consumer of a pid rests on:
    the HOST pid of the workload is the one the host side uses, the host can
    see and signal it by that number, and a namespace-local pid is never the
    one that is passed to a host kill.  The inventory of the issue - the
    session manager, the holder files, the diagnostics, the process
    inspection - is what that path FEEDS, and it is not measured here: each of
    those consumers stores and reads a pid, and the claim this scenario proves
    is about the pid itself, not about every consumer.  A consumer that
    stores a LOCAL pid would still be wrong, and this scenario does not
    detect it.
    """

    scratch = _Scratch()
    proc_target = scratch.directory / "proc"
    pid = 0
    result: dict = {}
    workload_identity: dict | None = None
    try:
        profile = _profile("pid", "mount")
        report_path = scratch.report("pid-paths")
        spec = {
            "report": str(report_path),
            "setup": {"pid-child": str(proc_target)},
            "profile": profile.record(),
            "linger": True,
        }
        pid = layers.spawn(profile, spec, scratch.directory)
        # Wait for the report, which the runner writes after the child is up.
        deadline = time.monotonic() + 30
        while not report_path.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        if not report_path.exists():
            raise LayerBroken("the PID workload wrote no readiness report")
        record = json.loads(report_path.read_text())
        child = record.get("setup", {}).get("pid-child", {})
        child_pid = child.get("host_pid")  # the HOST pid of the grandchild
        workload_identity = child.get("host_identity")
        result = {
            "host_pid_of_the_workload": child_pid,
            "host_identity": child.get("host_identity"),
            "local_pid_of_the_workload": child.get("pid_in_namespace"),
            "nspid": child.get("nspid"),
            "proc_entries": child.get("proc", {}).get("entries"),
        }
        # The HOST side can see and signal it by the host pid.
        if child_pid:
            result["host_sees_it"] = Path(f"/proc/{child_pid}").exists()
            result["host_proc_nspid"] = _nspid_of(child_pid)
            probe = _signal_host_identity(child.get("host_identity") or {}, 0)
            result["host_can_signal"] = probe.get("sent", False)
            result["host_signal_probe"] = probe
        # The namespace-local pid is NOT a host pid: if it differs from the
        # host pid, then a host kill by the local pid would reach a DIFFERENT
        # process (or nothing), and the experiment records both.  Nothing is
        # signalled here: the identities are read from /proc.
        if child_pid and child.get("pid_in_namespace") is not None:
            local = child.get("pid_in_namespace")
            result["a_host_kill_by_the_local_pid_would_reach"] = _what_pid_is(local)
            # The identity of the workload itself, so that the test compares
            # the local pid with the workload and not with a name of this host.
            workload_identity = workload_identity or _what_pid_is(child_pid)
            result["workload_identity"] = workload_identity
            # The IDENTITY that survives reuse is (pid, start time) and not the
            # pid: the kernel reuses pids, so a consumer that keeps only the
            # number can signal a stranger.  The record carries the pair the
            # consumer needs, read from /proc - the same pair `heavy` uses.
            result["identity_is_pid_plus_starttime"] = (
                workload_identity.get("pid") is not None
                and workload_identity.get("starttime") is not None
            )
            # The host-side NSpid chain names the host pid FIRST: a host
            # consumer reads the first element, and the local pid is the last.
            host_nspid = _nspid_of(child_pid).split()
            result["host_nspid_first_is_host_pid"] = bool(host_nspid) and host_nspid[0] == str(
                child_pid
            )
            result["host_nspid_last_is_local_pid"] = bool(host_nspid) and host_nspid[-1] == str(
                local
            )
            # PID REUSE: the local pid names a different process than the
            # workload, and the pair (pid, start time) tells them apart where
            # the bare number would not.  A consumer that kept only the pid
            # would signal the wrong process; one that keeps the pair does not.
            alias = result["a_host_kill_by_the_local_pid_would_reach"]
            if alias.get("exists"):
                result["the_bare_local_pid_alone_is_ambiguous"] = alias.get("pid") == local
                result["the_pair_is_not"] = (alias.get("pid"), alias.get("starttime")) != (
                    workload_identity.get("pid"),
                    workload_identity.get("starttime"),
                )
        # The stop path: the host kills the workload by its HOST pid, and the
        # runner (its parent) reaps it.
        if child_pid:
            workload_identity = result.get("workload_identity") or _proc_identity(child_pid)
            result["stop"] = _signal_host_identity(workload_identity, 9)
            result["stop_observed"] = _wait_gone(workload_identity, deadline_seconds=10)
        reaped = layers.reap_status(pid)
        result["runner_reaped"] = reaped["state"]
        result["runner_exit"] = reaped
        # Only a reaped (or already gone) runner is one this process no longer
        # owns: a reap that TIMED OUT leaves a live child, and the finally gets
        # one more bounded attempt instead of being skipped.
        if result["runner_reaped"] in ("REAPED", "GONE"):
            pid = 0
        return result
    finally:
        primary_error = sys.exc_info()[1] is not None
        cleanup_errors: list[str] = []
        # A failed scenario still owns the workload whose identity it already
        # recorded.  Stop that exact process before reaping its runner.
        if workload_identity and process_identity.matches(
            workload_identity, process_identity.snapshot(int(workload_identity["pid"]))
        ):
            outcome = _signal_host_identity(workload_identity, 9)
            gone = _wait_gone(workload_identity, deadline_seconds=10)
            if not gone["gone"]:
                cleanup_errors.append(
                    f"the PID workload {workload_identity.get('pid')} was not stopped: "
                    f"{outcome} {gone}"
                )
        if pid:
            with_scratch = layers.reap(pid)
            if with_scratch not in ("REAPED", "GONE"):
                cleanup_errors.append(f"the runner {pid} was not reaped: {with_scratch}")
        result_scratch = scratch.close()
        if result_scratch:
            cleanup_errors.append(result_scratch)
        if cleanup_errors:
            message = "; ".join(cleanup_errors)
            if primary_error:
                # Both reasons are kept: the original error travels as the
                # exception, and the cleanup failure is a NOTE of it.
                primary = sys.exc_info()[1]
                if primary is not None:
                    primary.add_note(message)
                print(message, file=sys.stderr)
            else:
                # A cleanup failure is not hidden by a successful scenario:
                # a workload of this experiment that was not stopped is a
                # failure of the contract, and the scenario fails with it.
                failure = AssertionError(message)
                # The measurement is kept with the failure: both are facts.
                failure.add_note(f"the measurement that was not cleaned up: {result}")
                raise failure


def _nspid_of(pid: int) -> str:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("NSpid:"):
                return line.split(":", 1)[1].strip()
    except OSError as exc:
        return f"<unreadable: {exc}>"
    return ""


def _what_pid_is(pid: int) -> dict:
    """What process a pid names on the host, read from /proc - never a signal.

    The identity is the comm, the start time and the NSpid chain: the comm
    alone can coincide (two `python3`), and the start time is what tells two
    processes apart.  Reading /proc of another process is safe; the point of
    this record is that the local pid names a DIFFERENT process, and it is
    proven WITHOUT sending that process anything.
    """

    truth = Path(f"/proc/{pid}/comm")
    try:
        comm = truth.read_text().strip()
    except OSError:
        return {"exists": False, "pid": pid}
    try:
        stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        starttime = stat[19]
    except (OSError, IndexError):
        starttime = None
    return {
        "exists": True,
        "pid": pid,
        "comm": comm,
        "starttime": starttime,
        "nspid": _nspid_of(pid),
    }


SCENARIOS = {
    "host": scenario_host,
    "user": scenario_user,
    "mount": scenario_mount,
    "pid": scenario_pid,
    "net": scenario_net,
    "ipc": scenario_ipc,
    "uts": scenario_uts,
    "seccomp": scenario_seccomp,
    "lsm": scenario_lsm,
    "bwrap": scenario_bwrap,
    "profiles": scenario_profiles,
    "pid-paths": scenario_pid_paths,
    "bwrap-parent-death": scenario_bwrap_parent_death,
    "parity": scenario_parity,
    "syscall-policy": scenario_syscall_policy,
    "syscall-surface": scenario_syscall_surface,
    "pid-inventory": scenario_pid_inventory,
    "integration": scenario_integration,
}


def _cleanup_failures(record: dict) -> list[str]:
    """The failures of the cleanup that a record carries.

    A cleanup failure is a FACT about the cleanup, and it is never hidden by
    a successful measurement: the scenario that could not clean up after
    itself did not do what it says it did.
    """

    failures: list[str] = []
    for key in ("scratch_cleanup_error", "host_control_cleanup_error"):
        value = record.get(key)
        if value:
            failures.append(f"{key}: {value}")
    cleanup = record.get("cleanup")
    if isinstance(cleanup, dict) and cleanup.get("complete") is False:
        failures.append(f"the cleanup of the scenario was not complete: {cleanup}")
    probe = record.get("probe_cleanup")
    if isinstance(probe, dict) and probe.get("failures"):
        failures.append(f"the cleanup of the integration probe failed: {probe['failures']}")
    return failures


def main(argv: list[str]) -> int:
    if len(argv) != 1 or argv[0] not in SCENARIOS:
        print(f"usage: scenarios.py {{{'|'.join(SCENARIOS)}}}", file=sys.stderr)
        return 2
    try:
        record = SCENARIOS[argv[0]]()
    except LayerUnavailable as exc:
        # A confirmed refusal is `unsupported` -- but only with the kernel's
        # errno as evidence. LayerUnavailable carries its reason; an
        # inconclusive probe (errno None, see host.Answer) must never reach
        # here as a refusal: scenarios raise it only from measured answers.
        record = results_module.unsupported(str(exc)).record()
        record["unsupported"] = str(exc)
        print(json.dumps(record), flush=True)
        return results_module.exit_code_for(record)
    except LayerNotTested as exc:
        record = results_module.not_tested(str(exc)).record()
        print(json.dumps(record), flush=True)
        return results_module.exit_code_for(record)
    except LayerBroken as exc:
        record = results_module.failed(str(exc)).record()
        record["broken"] = str(exc)
        print(json.dumps(record), flush=True)
        return results_module.exit_code_for(record)
    except Exception as exc:
        import traceback

        record = results_module.failed(
            f"the measurement crashed: {type(exc).__name__}: {exc}",
            traceback="\n".join(traceback.format_exc().splitlines()[-20:]),
        ).record()
        record["broken"] = repr(exc)
        print(json.dumps(record), flush=True)
        return results_module.exit_code_for(record)
    cleanup_failures = _cleanup_failures(record) if isinstance(record, dict) else []
    if cleanup_failures:
        # BOTH reasons are kept: the measurement (with everything it says)
        # and the failure of the cleanup.  A successful measurement never
        # hides a cleanup that did not happen.
        state = record.get("state")
        if state in (None, results_module.SUPPORTED):
            record = results_module.failed(
                "the cleanup of the scenario failed: " + "; ".join(cleanup_failures),
                measurement=record,
            ).record()
        else:
            record["cleanup_failures"] = cleanup_failures
    print(json.dumps(record), flush=True)
    # Records that carry a state (parity, integration) map through the one
    # classifier; plain measurement records are `supported` measurements.
    if isinstance(record, dict) and "state" in record:
        return results_module.exit_code_for(record)
    return results_module.EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
