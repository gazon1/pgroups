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
from layers import LayerBroken, LayerUnavailable, Profile

UNSUPPORTED_EXIT = 3
"""The exit code of a scenario that says: this host cannot do it.

The code is part of the protocol: a scenario that says "this host cannot do
it" and then fails is a failure, and a failure read as an unsupported host
hides the failures of the experiment behind the failures of the host.
"""


class _Scratch:
    """The temporary files of one scenario, and their removal.

    Everything a scenario writes goes into a directory of its own, and the
    directory goes away when the scenario is over: a run that leaves its
    scratch behind is a run that fills the disk of the host.  The scratch
    is NOT sticky, so that a workload of another uid could write it - a
    future layer may need that, and a sticky directory refuses it whatever
    the mode says.
    """

    def __init__(self) -> None:
        self.directory = Path(tempfile.mkdtemp(prefix="poc-ns-"))
        try:
            self.directory.chmod(0o755)
        except OSError:
            shutil.rmtree(self.directory, ignore_errors=True)
            raise

    def report(self, name: str) -> Path:
        return self.directory / f"report-{name}.json"

    def close(self) -> str:
        try:
            shutil.rmtree(self.directory)
        except OSError as exc:
            return f"the scratch {self.directory} was not removed: {exc}"
        return ""


def _run(profile: Profile, setup: dict | None = None, scratch: _Scratch | None = None) -> dict:
    """Run one profile, wait for it, and read its report.

    The child is ALWAYS reaped: a child that was not reaped is a corpse of
    this process.  A child that did not write its report is an ERROR and
    not an empty measurement: a report that is missing says nothing about
    the layers, and an empty record would say that nothing happened.
    """

    own = scratch is None
    scratch = scratch or _Scratch()
    try:
        report_path = scratch.report(f"{os.getpid()}-{time.monotonic_ns()}")
        spec = {"report": str(report_path), "setup": setup or {}, "profile": profile.record()}
        if profile.seccomp:
            spec["seccomp"] = profile.seccomp
        pid = layers.spawn(profile, spec, scratch.directory)
        answer = layers.reap(pid)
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
        record["reaped"] = answer
        return record
    finally:
        if own:
            record_scratch = scratch.close()
            if record_scratch:
                print(record_scratch, file=sys.stderr)


def _changed(before: dict[str, str], after: dict[str, str]) -> dict[str, bool]:
    """Which namespaces changed inode between two readings, by name."""

    names = set(before) | set(after)
    return {name: before.get(name) != after.get(name) for name in sorted(names)}


def _layers_of(record: dict, profile: Profile) -> dict:
    """What each layer did, read from the inode of the namespace.

    The comparison is against the HOST's namespaces and not against the
    reading of the runner: the runner is started INSIDE the profile, so its
    own reading is the "after", and the host's is the "before".
    """

    host = layers.detect().namespaces
    changed = _changed(host, record["ns"])
    wanted = set(profile.layers)
    result: dict[str, dict] = {}
    for name in layers.ENTER_ORDER:
        key = layers.NS_FILE[name]
        # A PID namespace is entered for the CHILDREN of the process that
        # unshared it: the process itself keeps its own `pid` namespace, and
        # only `pid_for_children` changes.  The measurement of the PID layer
        # is therefore the inode its children get, and a check of `pid`
        # alone would call a real PID namespace "not entered".
        if name == "pid":
            did_change = changed.get("pid_for_children", False)
        else:
            did_change = changed.get(key, False)
        result[name] = {
            "asked": name in wanted,
            "changed": did_change,
            # A layer is INDEPENDENT when it changed exactly when it was
            # asked: changed and not asked is a layer enabled behind the
            # caller's back, and asked and not changed is a layer that did
            # not happen.
            "independent": did_change == (name in wanted),
        }
    return result


def _profile_record(profile: Profile, record: dict) -> dict:
    return {
        "profile": profile.record(),
        "pid": record.get("pid"),
        "reaped": record.get("reaped"),
        "layers": _layers_of(record, profile),
        "no_new_privs": record.get("no_new_privs"),
    }


def scenario_host() -> dict:
    """What the host is, and what each layer needs from it."""

    return layers.detect().record()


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
        ok, why = host.layers[name]
        if not ok:
            raise LayerUnavailable(f"this host gives no {name} namespace: {why}")
    needs_user = any(not host.direct[name][0] for name in names)
    wanted = ["user"] if needs_user and host.layers["user"][0] else []
    wanted += [name for name in names if name not in wanted]
    return Profile(layers=tuple(wanted))


def scenario_user() -> dict:
    """The user namespace: the mapping, the setgroups order, the ownership."""

    host = layers.detect()
    if not host.layers["user"][0]:
        raise LayerUnavailable(host.layers["user"][1] or "this host gives no user namespace")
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
    try:
        # The directory stays PRIVATE: the workload writes as namespace uid 0,
        # which is the caller's own uid on the host, so it needs no permission
        # from anybody else - and a world-writable directory holding a script
        # that is then executed is a script another local user could replace.
        target = directory / "owned"
        profile = Profile(layers=("user",))
        script_path = directory / "make.py"
        acl_uid = 1  # a uid that exists only inside the namespace
        script_path.write_text(
            "import os, pathlib, shutil, subprocess\n"
            f"path = pathlib.Path({str(target)!r})\n"
            "path.write_text('x')\n"
            "print('inside', os.getuid(), os.stat(path).st_uid)\n"
            "if shutil.which('setfacl'):\n"
            f"    done = subprocess.run(['setfacl', '-m', 'u:{acl_uid}:rw', str(path)],"
            " capture_output=True, text=True)\n"
            "    print('setfacl', done.returncode, done.stderr.strip())\n"
            "else:\n"
            "    print('setfacl missing')\n"
        )
        spec = {"report": str(directory / "report.json"), "setup": {}, "profile": profile.record()}
        pid = layers.spawn(profile, spec, directory, argv=[sys.executable, "-I", str(script_path)])
        answer = layers.reap(pid)
        owner = target.stat().st_uid if target.exists() else None
        return {
            "reaped": answer,
            "host_uid": os.getuid(),
            "host_sees_uid": owner,
            "acl": _host_acl(target, acl_uid),
        }
    finally:
        shutil.rmtree(directory, ignore_errors=True)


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
    done = subprocess.run([getfacl, "-c", "-n", str(target)], capture_output=True, text=True)
    entries = [line.strip() for line in done.stdout.splitlines() if line.startswith("user:")]
    return {
        "measured": done.returncode == 0,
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
    pid = os.fork()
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
            except OSError as exc:
                answer["setgroups_after"] = f"refused {exc.errno}: {exc.strerror}"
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
    while True:
        chunk = os.read(read_fd, 4096)
        if not chunk:
            break
        chunks.append(chunk)
    os.close(read_fd)
    os.waitpid(pid, 0)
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
    try:
        profile = _profile("mount", "pid")
        record = _run(profile, setup, scratch)
        result = _profile_record(profile, record)
        result["report"] = record
        return result
    finally:
        result_scratch = scratch.close()
        if result_scratch:
            print(result_scratch, file=sys.stderr)


def scenario_pid() -> dict:
    """The PID namespace: the local pid, NSpid, procfs and the host correlation."""

    scratch = _Scratch()
    proc_target = scratch.directory / "proc"
    try:
        profile = _profile("pid", "mount")
        record = _run(profile, {"pid-child": str(proc_target)}, scratch)
        result = _profile_record(profile, record)
        child = record["setup"].get("pid-child", {})
        # The HOST pid of the workload is the fork's answer in this process -
        # the runner is inside the namespace and its own pid is the local one.
        result["host_pid"] = child.get("child_pid")
        result["nspid"] = child.get("nspid")
        result["pid_in_namespace"] = child.get("pid_in_namespace")
        result["ppid_in_namespace"] = child.get("ppid_in_namespace")
        result["proc_entries"] = child.get("proc", {}).get("entries")
        result["workload_no_new_privs"] = child.get("no_new_privs")
        result["report"] = record
        return result
    finally:
        result_scratch = scratch.close()
        if result_scratch:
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
    host_net = layers.detect().namespaces.get("net", "")
    result["join_the_host"] = _join(profile, _open_host_net())
    result["host_net_inode"] = host_net
    result["report"] = record
    return result


def _open_host_net() -> int | None:
    """A descriptor of the host's network namespace, or None if not readable."""

    for path in ("/proc/self/ns/net", "/proc/1/ns/net"):
        try:
            return os.open(path, os.O_RDONLY)
        except OSError:
            continue
    return None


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

    host_before = layers.sysvipc("shm")
    profile = _profile("ipc")
    record = _run(profile, {"shm": True})
    host_after = layers.sysvipc("shm")
    result = _profile_record(profile, record)
    result["shm"] = record["setup"].get("shm")
    result["host_sysvipc_before"] = host_before
    result["host_sysvipc_after"] = host_after
    return result


def scenario_uts() -> dict:
    """The UTS namespace: the hostname is local to it."""

    profile = _profile("uts")
    record = _run(profile, {"hostname": "poc-uts"})
    result = _profile_record(profile, record)
    result["hostname"] = record["setup"].get("hostname")
    result["report"] = record
    return result


def scenario_seccomp() -> dict:
    """The seccomp filter: allow, deny, and a profile that cannot be installed."""

    host = layers.detect()
    if not host.seccomp:
        raise LayerUnavailable(host.seccomp_reason or "this host gives no seccomp")
    arch_ok, arch_why = layers.seccomp_supported()
    if not arch_ok:
        raise LayerUnavailable(arch_why)
    result: dict = {"profiles": {}}
    for name in ("allow", "deny", "invalid"):
        # No layer is asked for: seccomp is a filter and not a namespace, and
        # the install sets `no_new_privs` itself.  A host that gives seccomp
        # but no user namespace still measures it.
        profile = Profile(layers=(), seccomp=name)
        record = _run(profile)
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
        "host_label": layers.lsm_label(),
        "per_layer": {},
    }
    for name in layers.ENTER_ORDER:
        ok, why = host.layers[name]
        if not ok:
            result["per_layer"][name] = {"measured": False, "reason": why}
            continue
        profile = _profile(name)
        record = _run(profile)
        result["per_layer"][name] = {
            "measured": True,
            "label": record.get("lsm"),
            "layers": _profile_record(profile, record)["layers"],
        }
    return result


def scenario_bwrap() -> dict:
    """The guarantees of Bubblewrap, beside the layers this experiment measures.

    agent-isolation uses Bubblewrap today, and the issue asks for the mount
    and user namespace behaviour to be COMPARED with it - not weakened.
    """

    host = layers.detect()
    if not host.bwrap:
        raise LayerUnavailable("bwrap is not on this host")
    result: dict = {"bwrap": host.bwrap}
    # The default of bwrap: everything unshared.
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
        "--unshare-all",
        "--",
        "/usr/bin/sh",
        "-c",
        "readlink /proc/self/ns/*; grep -E '^(CapEff|NoNewPrivs|Seccomp):' /proc/self/status; "
        'awk \'$5=="/"{print "root " $7}\' /proc/self/mountinfo; '
        "ls /sys/class/net; cat /proc/sys/kernel/hostname",
    ]
    done = subprocess.run(command, capture_output=True, text=True, timeout=30)
    result["unshare_all"] = {
        "returncode": done.returncode,
        "stdout": done.stdout,
        "stderr": done.stderr.strip(),
        # The same classification as the subset: a refusal the host made is a
        # skip, an unrelated failure is a failure.
        "refusal_reason": _bwrap_refusal(done),
    }
    # A bwrap that asks for the user and the mount namespace only, and the
    # FILESYSTEM guarantees are measured in it beside the namespaces: the
    # issue asks that the ro-bind, the propagation and the symlink handling
    # not be weakened, and a run that made the namespaces but left a bind
    # writable would be exactly that weakening.  `--proc` is there because the
    # measurement reads /proc/self/mountinfo INSIDE the sandbox.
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
        # bwrap ALWAYS makes the mount namespace; the subset asks for the user
        # namespace and the IPC one, and NOT the network, the PID or the UTS
        # one - the record says which namespaces the run really made.
        "--unshare-user",
        "--unshare-ipc",
        "--",
        "/usr/bin/sh",
        "-c",
        "readlink /proc/self/ns/*",
    ]
    done = subprocess.run(command, capture_output=True, text=True, timeout=30)
    namespaces = {}
    for line in done.stdout.splitlines():
        name, _, rest = line.partition(":")
        if rest:
            namespaces[name] = rest
    result["user_mount_ipc"] = {
        "returncode": done.returncode,
        "stdout": done.stdout,
        "stderr": done.stderr.strip(),
        # The namespaces the run really made, read from its own output: the
        # exit code alone cannot tell a subset from a refusal.
        "namespaces": namespaces,
        # The HOST's inodes, so a namespace the run did NOT ask for is read as
        # "still the host's" and not as "absent from the listing" - bwrap lists
        # every namespace of the process, inherited ones included.
        "host_namespaces": host.namespaces,
        "refused": done.returncode != 0,
        # A refusal is only read as one when bwrap SAID it refused: an
        # unrelated failure - a missing file, a bad flag - also exits nonzero,
        # and reading it as "the host refused the subset" would hide it.
        "refusal_reason": _bwrap_refusal(done),
    }
    result["filesystem"] = _bwrap_filesystem(host) if done.returncode == 0 else {"measured": False}
    return result


def _bwrap_refusal(done: subprocess.CompletedProcess) -> str:
    """The reason bwrap gave for a nonzero exit, and whether it is a REFUSAL.

    A namespace refusal names the namespace or the privilege ("setting up
    uid/gid", "Can't create new user namespace", "not permitted"); anything
    else is an execution failure and not a fact about the host.
    """

    if done.returncode == 0:
        return ""
    message = done.stderr.strip()
    markers = (
        "not permitted",
        "Operation not permitted",
        "Can't create",
        "setting up",
        "No permissions to create",
    )
    return message if any(marker in message for marker in markers) else f"unexpected: {message}"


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
        "/usr/bin/python3",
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
    if not host.layers["user"][0]:
        raise LayerUnavailable(host.layers["user"][1] or "this host gives no user namespace")
    result: dict = {}
    for name, names in PROFILES.items():
        missing = [layer for layer in names if not host.layers[layer][0]]
        if missing:
            # A profile this host cannot measure is REPORTED as such, and not
            # attempted: the spawn would die entering the layer and the run
            # would be a failure instead of a statement about the host.  The
            # baseline and the other profiles are still measured.
            result[name] = {
                "profile": Profile(layers=names).record(),
                "unavailable": {layer: host.layers[layer][1] for layer in missing},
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
        child_pid = child.get("child_pid")  # the HOST pid of the grandchild
        result = {
            "host_pid_of_the_workload": child_pid,
            "local_pid_of_the_workload": child.get("pid_in_namespace"),
            "nspid": child.get("nspid"),
            "proc_entries": child.get("proc", {}).get("entries"),
        }
        # The HOST side can see and signal it by the host pid.
        if child_pid:
            result["host_sees_it"] = Path(f"/proc/{child_pid}").exists()
            result["host_proc_nspid"] = _nspid_of(child_pid)
            try:
                os.kill(child_pid, 0)
                result["host_can_signal"] = True
            except OSError as exc:
                result["host_can_signal"] = f"refused {exc.errno}: {exc.strerror}"
        # The namespace-local pid is NOT a host pid: if it differs from the
        # host pid, then a host kill by the local pid would reach a DIFFERENT
        # process (or nothing), and the experiment records both.
        if child_pid and child.get("pid_in_namespace") is not None:
            local = child.get("pid_in_namespace")
            result["local_equals_host"] = local == child_pid
            result["a_host_kill_by_the_local_pid_would_reach"] = _what_pid_is(local)
            # The name of the workload itself, so that the test compares the
            # local pid with the workload and not with a name of this host.
            result["workload_comm"] = _what_pid_is(child_pid)
        # The stop path: the host kills the workload by its HOST pid, and the
        # runner (its parent) reaps it.
        if child_pid:
            try:
                os.kill(child_pid, 9)
                result["stop"] = "killed by the host pid"
            except OSError as exc:
                result["stop"] = f"refused {exc.errno}: {exc.strerror}"
        result["runner_reaped"] = layers.reap(pid)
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
            print(result_scratch, file=sys.stderr)


def _nspid_of(pid: int) -> str:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("NSpid:"):
                return line.split(":", 1)[1].strip()
    except OSError as exc:
        return f"<unreadable: {exc}>"
    return ""


def _what_pid_is(pid: int) -> str:
    """What process a pid names on the host, or that it names nothing."""

    try:
        command = Path(f"/proc/{pid}/comm").read_text().strip()
    except OSError:
        return "nothing"
    return command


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
}


def main(argv: list[str]) -> int:
    if len(argv) != 1 or argv[0] not in SCENARIOS:
        print(f"usage: scenarios.py {{{'|'.join(SCENARIOS)}}}", file=sys.stderr)
        return 2
    try:
        record = SCENARIOS[argv[0]]()
    except LayerUnavailable as exc:
        print(json.dumps({"unsupported": str(exc)}), flush=True)
        return UNSUPPORTED_EXIT
    except LayerBroken as exc:
        print(json.dumps({"broken": str(exc)}), flush=True)
        return 1
    print(json.dumps(record), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
