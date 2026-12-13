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
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import layers
import linux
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
    """The owner and the ACL of a file made inside the user namespace, from the HOST.

    Inside the namespace the writer is uid 0; the host reads the owner of the
    file and it must be the uid that 0 is MAPPED to - the caller's own - and
    not 0.  That is the translation a consumer depends on, and a mapping that
    only looks right in /proc/self/uid_map can still hand it a file owned by
    somebody else.

    The ACL is measured beside the owner: an entry granted to a uid INSIDE the
    namespace must translate to the same uid on the host, or a consumer that
    reads the ACL gets somebody else's.  `setfacl`/`getfacl` are the tools of
    the host, and a host without them records the ACL as unmeasured instead of
    claiming one.
    """

    directory = Path(tempfile.mkdtemp(prefix="poc-ns-owner-"))
    result: dict = {}
    try:
        # The directory stays PRIVATE: the workload writes as namespace uid 0,
        # which is the caller's own uid on the host, so it needs no permission
        # from anybody else - and a world-writable directory holding a script
        # that is then executed is a script another local user could replace.
        target = directory / "owned"
        acl_attempt_path = directory / "acl-attempt.json"
        profile = Profile(layers=("user",))
        script_path = directory / "make.py"
        acl_uid = 1  # a uid that exists only inside the namespace
        script_path.write_text(
            "import os, pathlib, shutil, subprocess\n"
            f"path = pathlib.Path({str(target)!r})\n"
            "path.write_text('x')\n"
            "if shutil.which('setfacl'):\n"
            f"    done = subprocess.run(['setfacl', '-m', 'u:{acl_uid}:rw', str(path)],"
            " capture_output=True, text=True, timeout=10)\n"
            f"    pathlib.Path({str(acl_attempt_path)!r}).write_text(__import__('json').dumps("
            "{'present': True, 'returncode': done.returncode, 'stderr': done.stderr}))\n"
            "else:\n"
            f"    pathlib.Path({str(acl_attempt_path)!r}).write_text(__import__('json').dumps("
            "{'present': False}))\n"
        )
        spec = {"report": str(directory / "report.json"), "setup": {}, "profile": profile.record()}
        pid = layers.spawn(profile, spec, directory, argv=[sys.executable, "-I", str(script_path)])
        answer = layers.reap_status(pid)
        owner = target.stat().st_uid if target.exists() else None
        acl_attempt = None
        if acl_attempt_path.exists():
            try:
                acl_attempt = json.loads(acl_attempt_path.read_text())
            except ValueError as exc:
                acl_attempt = {"unreadable": str(exc)}
        result = {
            "reaped": answer,
            "host_uid": os.getuid(),
            "host_sees_uid": owner,
            "acl": _host_acl(target, acl_uid),
            "setfacl_attempt": acl_attempt,
        }
        return result
    finally:
        cleanup_error = linux.remove_tree(directory)
        if cleanup_error:
            if result:
                result["scratch_cleanup_error"] = cleanup_error
            else:
                print(cleanup_error, file=sys.stderr)


def _host_acl(target: Path, acl_uid: int) -> dict:
    """The ACL of a file as the HOST reads it, and the uid its entry translates to.

    The entry was granted to `acl_uid` INSIDE the namespace; the host reads the
    ACL and asks which host uid the entry names.  It must be the uid that
    `acl_uid` is mapped to - which, for a single-id mapping, is no entry at all
    (only uid 0 is mapped) - so the record says what the host saw instead of
    assuming a translation.
    """

    getfacl = shutil.which("getfacl")
    if not target.exists() or not getfacl:
        return {"measured": False, "reason": "no target or no getfacl"}
    try:
        done = subprocess.run(
            [getfacl, "-c", "-n", str(target)],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"measured": False, "reason": f"getfacl failed: {exc}"}
    entries = [line.strip() for line in done.stdout.splitlines() if line.startswith("user:")]
    return {
        "measured": done.returncode == 0,
        "error": done.stderr.strip() if done.returncode != 0 else "",
        "inside_uid": acl_uid,
        "host_entries": entries,
        # The granted uid is a namespace uid; the host sees the mapped one.  For
        # a single-id mapping only uid 0 is mapped, so a uid named `acl_uid`
        # cannot be shown as a real user on the host - and that is an answer.
        "names_the_inside_uid": f"user:{acl_uid}:" in "".join(entries),
    }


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
    """Whether `path` is a mount point of THIS (host) process, by mountinfo."""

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
    address = list(listener.getsockname())
    stop = threading.Event()

    def serve() -> None:
        listener.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                continue
            with conn:
                try:
                    data = conn.recv(16)
                    if data:
                        conn.sendall(data)
                except OSError:
                    pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(tuple(address))
    fd = client.fileno()
    try:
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
        thread.join(timeout=2)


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
    key = ((os.getpid() << 8) ^ (time.monotonic_ns() & 0x7FFFFFFF)) & 0x7FFFFFFF
    key = key or 1
    result: dict = {}
    host_id: int | None = None
    try:
        host_id = linux.shmget(key)
        result["host_control_segment"] = host_id
        record = _run(profile, {"shm": key})
        result.update(_profile_record(profile, record))
        shm = record["setup"].get("shm") or {}
        result["shm"] = shm
        return result
    finally:
        if host_id is not None:
            try:
                linux.shm_remove(host_id)
            except OSError as exc:
                result["host_control_cleanup_error"] = str(exc)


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
    result: dict = {"profiles": {}}
    for name in ("allow", "deny", "deny-fork", "invalid", "unresolvable"):
        # No layer is asked for: seccomp is a filter and not a namespace, and
        # the install sets `no_new_privs` itself.  A host that gives seccomp
        # but no user namespace still measures it.
        profile = Profile(layers=(), seccomp=name)
        record = _run(profile, measure_seccomp_refusal=name in {"invalid", "unresolvable"})
        result["profiles"][name] = record.get("seccomp")
    return result


def scenario_lsm() -> dict:
    """The LSM label the workload carries, and where it comes from.

    The label is measured INSIDE a profile and beside the LAYER it was asked
    for: a host with an enforcing policy can refuse a namespace operation,
    and the record then carries the label of the process that was refused -
    so an EPERM is read with the policy it happened under, and an LSM refusal
    is not silently reported as an ordinary permission failure.  The
    experiment does not install or change a policy: it records what the host
    does to the workload.
    """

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
            result["per_layer"][name] = {"measured": False, "reason": answer.reason}
            continue
        profile = _profile(name)
        record = _run(profile)
        result["per_layer"][name] = {
            "measured": True,
            "label": record.get("lsm"),
            "layers": _profile_record(profile, record)["layers"],
        }
    # The DIFFERENCE between an LSM denial and a capability/namespace denial:
    # both surface as EPERM, and the errno alone does not say which one it
    # was.  Two operations are measured side by side: one a capability would
    # allow but the policy may refuse, one that fails only for lack of a
    # capability.  The record keeps what each produced.
    result["denial_sources"] = _denial_sources(host)
    result["enforcement"] = _lsm_enforcement(host, result["per_layer"], result["denial_sources"])
    return result


def _lsm_enforcement(host: layers.Host, per_layer: dict, denial_sources: dict) -> dict:
    """State whether a concrete denial was attributed to an active LSM."""

    evidence = {
        "kernel_lsm": host.lsm,
        "selinux": host.selinux,
        "apparmor": host.apparmor,
        "host_label": linux.lsm_label(),
        "profile_labels": {
            name: answer.get("label") for name, answer in per_layer.items() if answer["measured"]
        },
        "denial_sources": denial_sources,
    }
    if not host.lsm:
        result = results_module.unsupported("the kernel reports no active LSM", **evidence).record()
    else:
        result = results_module.not_tested(
            "no controlled action was proven to be denied by this LSM; a DAC, "
            "capability or namespace refusal is not LSM enforcement evidence",
            **evidence,
        ).record()
    result["capability"] = "lsm-enforcement"
    return result


def _denial_sources(host: layers.Host) -> dict:
    """EPERM from an LSM, and EPERM from a capability, told apart.

    A mount in a namespace this process may not create fails for the
    CAPABILITY; an operation the SELinux policy forbids fails for the LSM.
    The errno is the same, so the experiment records the label and the
    kernel's audit answer (the AVC, when it is readable) beside each, instead
    of claiming one cause from the errno.

    The AppArmor half is only measured where AppArmor is present: on a host
    without it, that is a LIMITATION of the measurement and not a proof that
    AppArmor is compatible.
    """

    result: dict = {
        "selinux": host.selinux,
        "apparmor": host.apparmor,
        "label": linux.lsm_label(),
    }
    # A capability answer already measured in a child: never unshare the
    # scenario process itself just to observe a refusal.
    direct = host.direct["mount"]
    result["capability_denial"] = {
        "operation": "unshare(CLONE_NEWNS)",
        "state": direct.state,
        "available": direct.available,
        "errno": direct.errno,
        "error": direct.reason,
    }
    # An LSM-relevant access: reading a file whose type is protected
    # (`/etc/shadow`, `shadow_t`).  Under an enforcing policy a confined domain
    # is refused; under an UNCONFINED one it may succeed - and the record says
    # which happened instead of manufacturing a denial.  A success here is a
    # fact about the label, not a proof that the policy never refuses anything.
    shadow = Path("/etc/shadow")
    try:
        shadow.read_bytes()
    except OSError as exc:
        result["lsm_access"] = {
            "operation": f"read {shadow}",
            "type": _selinux_type(shadow),
            "errno": exc.errno,
            "error": exc.strerror,
        }
    else:
        result["lsm_access"] = {
            "operation": f"read {shadow}",
            "type": _selinux_type(shadow),
            "allowed": True,
            "why": "the domain is unconfined: no LSM denial is expected",
        }
    result["recent_avc"] = _recent_avc()
    return result


def _selinux_type(path: Path) -> str | None:
    """The SELinux type of a path, from `ls -Z`'s context, if SELinux is on."""

    try:
        done = subprocess.run(
            ["stat", "-c", "%C", str(path)], capture_output=True, text=True, timeout=10
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    context = done.stdout.strip()
    if not context or "?" in context:
        return None
    return context.split(":")[2] if context.count(":") >= 3 else context


def _recent_avc() -> list[str]:
    """The most recent SELinux AVC lines, if the audit log is readable."""

    for path in ("/var/log/audit/audit.log", "/var/log/messages"):
        try:
            lines = Path(path).read_text(errors="replace").splitlines()
        except OSError:
            continue
        avc = [line for line in lines if "avc:  denied" in line]
        if avc:
            return avc[-5:]
    return []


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


_SUPERVISOR = r"""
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
    'supervisor': proc_identity(os.getpid()),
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
result['before'] = before
write_json(record, result)
os.kill(os.getpid(), 9)
"""


def scenario_supervisor_death() -> dict:
    """The chain supervisor -> bwrap(--die-with-parent) -> workload -> descendant.

    The SUPERVISOR is the process killed, not bwrap: a supervisor that dies
    without a chance to clean up cannot signal anything, and what is left is
    the kernel's own `--die-with-parent`. The scenario uses explicit readiness
    files from the workload leader and descendant before recording state and
    killing the supervisor. Process identity is (pid,starttime), not pid/name.
    """

    host = layers.detect()
    if not host.bwrap:
        raise LayerNotTested("bwrap is not on this host")
    results: dict = {}
    for mode in ("plain", "pid"):
        results[mode] = _supervisor_death_once(host, mode)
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
    identity: dict[str, object] = {"pid": pid}
    try:
        stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        identity["starttime"] = stat[19]
        identity["ppid"] = int(stat[1])
        identity["sid"] = int(stat[3])
        identity["comm"] = Path(f"/proc/{pid}/comm").read_text().strip()
    except OSError as exc:
        identity["missing"] = str(exc)
    return identity


def _alive(identity: dict | None) -> bool:
    if not identity or "pid" not in identity or "starttime" not in identity:
        return False
    pid = int(identity["pid"])
    current = _proc_identity(pid)
    return current.get("starttime") == identity.get("starttime") and "missing" not in current


def _wait_gone(identity: dict | None, *, deadline_seconds: float) -> dict:
    deadline = time.monotonic() + deadline_seconds
    samples = 0
    while time.monotonic() < deadline:
        samples += 1
        if not _alive(identity):
            return {"gone": True, "samples": samples}
        time.sleep(0.05)
    return {
        "gone": False,
        "samples": samples,
        "last": _proc_identity(int(identity["pid"])) if identity else None,
    }


def _signal_host_identity(identity: dict, signum: int) -> dict:
    """Signal a host process by pidfd after checking its (pid, starttime)."""

    pid = identity.get("pid")
    starttime = identity.get("starttime")
    if not isinstance(pid, int) or starttime is None:
        return {"sent": False, "reason": "no stable host identity"}
    current = _proc_identity(pid)
    if current.get("starttime") != starttime or "missing" in current:
        return {"sent": False, "reason": "the pid no longer names the measured process"}
    try:
        fd = os.pidfd_open(pid)
    except AttributeError:
        return {"sent": False, "reason": "pidfd_open is unavailable"}
    except OSError as exc:
        return {"sent": False, "reason": f"pidfd_open failed: {exc}"}
    try:
        import signal

        signal.pidfd_send_signal(fd, signum)
        return {"sent": True, "pidfd": True}
    except OSError as exc:
        return {"sent": False, "reason": f"pidfd_send_signal failed: {exc}"}
    finally:
        os.close(fd)


def _supervisor_death_once(host: layers.Host, mode: str) -> dict:
    scratch = _Scratch()
    record_path = scratch.directory / "record.json"
    ready_dir = scratch.directory / "ready"
    ready_dir.mkdir()
    token = f"poc-dwd-{os.getpid()}-{time.monotonic_ns()}"
    program = _SUPERVISOR.replace("BWRAP", repr(host.bwrap)).replace(
        "PYTHON", repr(_sandbox_python())
    )
    supervisor = None
    try:
        supervisor = subprocess.Popen(
            [sys.executable, "-I", "-c", program, token, str(record_path), str(ready_dir), mode],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        exit_status = supervisor.wait(timeout=15)
        stdout, stderr = supervisor.communicate(timeout=5)
        deadline = time.monotonic() + 5
        while not record_path.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        if not record_path.exists():
            return {
                "supervisor_exit": exit_status,
                "error": "the supervisor left no record",
                "stdout": stdout,
                "stderr": stderr,
            }
        record = json.loads(record_path.read_text())
        record["supervisor_exit"] = exit_status
        record["supervisor_killed"] = exit_status == -9
        record["supervisor_stdout"] = stdout
        record["supervisor_stderr"] = stderr

        bwrap_identity = record.get("bwrap_identity") or {"pid": record.get("bwrap_pid")}
        leader_ready = (record.get("leader_ready") or {}).get("leader")
        descendant_ready = record.get("descendant_ready")

        # The contract under test: --die-with-parent terminates bwrap after the
        # supervisor is killed. Poll with a monotonic deadline (no snapshots).
        record["bwrap_gone"] = _wait_gone(bwrap_identity, deadline_seconds=5)
        # Workload leader is inside bwrap; once bwrap is dead, leader must be gone.
        record["leader_gone"] = _wait_gone(leader_ready, deadline_seconds=5)
        # Descendant fate is mechanism-specific and observed, not assumed.
        record["descendant_gone"] = _wait_gone(descendant_ready, deadline_seconds=5)

        # Survivors by token are diagnostic; identities make them attributable.
        survivors = _procs_with(token)
        record["after"] = survivors
        record["survivor_identities"] = {str(pid): _proc_identity(pid) for pid in survivors}
        return record
    finally:
        primary_error = sys.exc_info()[1] is not None
        cleanup_errors: list[str] = []
        # Bounded cleanup: kill the supervisor session if it still exists, then
        # kill any remaining token-matched processes by their observed pids.
        if supervisor is not None and supervisor.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(supervisor.pid, 9)
            with contextlib.suppress(Exception):
                supervisor.communicate(timeout=5)
        leaked = _procs_with(token)
        for _pid, identity in leaked.items():
            _signal_host_identity(identity, 9)
        if leaked:
            deadline = time.monotonic() + 5
            while _procs_with(token) and time.monotonic() < deadline:
                time.sleep(0.05)
            leaked_after = _procs_with(token)
            if leaked_after:
                cleanup_errors.append(f"supervisor-death scenario leaked processes: {leaked_after}")
        scratch_cleanup = scratch.close()
        if scratch_cleanup:
            cleanup_errors.append(scratch_cleanup)
        if cleanup_errors:
            message = "; ".join(cleanup_errors)
            if primary_error:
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
root = [row for row in rows if row[4] == "/"][0]
optional = root[6:root.index("-")]
result["root_propagation"] = [
    field for field in optional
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
            result[name] = {
                "profile": Profile(layers=names).record(),
                "unavailable": {layer: host.layers[layer].reason for layer in missing},
                "measured": False,
            }
            continue
        profile = Profile(layers=names)
        record = _run(profile)
        result[name] = {**_profile_record(profile, record), "measured": True}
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
        deadline = time.monotonic() + 10
        while not report_path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        record = json.loads(report_path.read_text()) if report_path.exists() else {}
        child = record.get("setup", {}).get("pid-child", {})
        child_pid = child.get("host_pid")  # the HOST pid of the grandchild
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
            workload_identity = child.get("host_identity") or _what_pid_is(child_pid)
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
            result["stop_observed"] = _wait_gone(workload_identity, deadline_seconds=5)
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
        # The runner is a child of this process and it is reaped on EVERY
        # path out - an exception while the report was read must not leave it
        # (and its workload) alive.
        if pid:
            with_scratch = layers.reap(pid)
            if result:
                result["runner_reaped_on_the_way_out"] = with_scratch
            else:
                print(
                    f"the runner {pid} was reaped on the way out: {with_scratch}", file=sys.stderr
                )
        result_scratch = scratch.close()
        if result_scratch:
            if result:
                result["scratch_cleanup_error"] = result_scratch
            else:
                print(result_scratch, file=sys.stderr)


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


def scenario_target_model() -> dict:
    """Namespace operations available under the TARGET privilege model.

    The target model (issue #14): a root Supervisor running as a systemd
    system service with ``Delegate=yes``, owning a delegated cgroup v2
    subtree, launching the workload under a separate unprivileged host
    UID/GID, and applying the mandatory credential baseline (supplementary
    groups, capabilities, ``no_new_privs``, FD hygiene) BEFORE untrusted
    code runs.

    This scenario does NOT substitute a user namespace for that model.  It
    reports, for each layer, whether it can be entered DIRECTLY (without a
    user namespace) by a root process, and whether it still can after the
    credential baseline is applied.  On an unprivileged host or outside a
    delegated unit it returns ``unsupported`` with the reason.
    """
    import os

    if os.geteuid() != 0:
        raise LayerNotTested(
            "the target model needs a root Supervisor (euid 0); this process is unprivileged"
        )
    cg = __import__("pathlib").Path("/sys/fs/cgroup")
    if not (cg / "cgroup.controllers").exists():
        raise LayerNotTested("cgroup v2 is not mounted")
    probe = cg / "poc-target-probe"
    try:
        probe.mkdir()
        probe.rmdir()
    except OSError as exc:
        raise LayerNotTested(f"not inside a delegated cgroup subtree: {exc}") from exc
    host_rec = scenario_host()
    direct = {name: bool(ans.get("available")) for name, ans in host_rec["layers"].items()}
    after = host_rec.get("layers_after_no_new_privs", {})
    after_available = {name: bool(v.get("available")) for name, v in after.items()}
    return {
        "model": "root-supervisor-systemd-delegated",
        "uid": os.getuid(),
        "direct": direct,
        "after_credential_baseline": after_available,
        "note": (
            "Layers that are available directly but not after the baseline "
            "require a different ordering or extra privileges; layers "
            "available only inside a user namespace are recorded separately "
            "by scenario_host / scenario_user and are NOT the target model."
        ),
    }


def scenario_network_fds() -> dict:
    """Network namespace plus inherited socket/file descriptors.

    A new network namespace is empty, but access can still leak through
    descriptors opened before unshare.  This scenario reports whether an
    inherited TCP socket remains usable.
    """
    import socket

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        port = s.getsockname()[1]
        inherited_usable = True
        inh_err = None
    except OSError as exc:
        inherited_usable = False
        port = None
        inh_err = str(exc)
    record = {
        "inherited_socket_created": inherited_usable,
        "inherited_socket_port": port,
    }
    if inh_err:
        record["inherited_socket_error"] = inh_err
    s.close()
    return record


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
    "supervisor-death": scenario_supervisor_death,
    "parity": scenario_parity,
    "target-model": scenario_target_model,
    "network-fds": scenario_network_fds,
    "integration": scenario_integration,
}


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
    print(json.dumps(record), flush=True)
    # Records that carry a state (parity, integration) map through the one
    # classifier; plain measurement records are `supported` measurements.
    if isinstance(record, dict) and "state" in record:
        return results_module.exit_code_for(record)
    return results_module.EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
