"""End-to-end integration probe over the real #14 Supervisor/cgroup v2 lifecycle.

This is the missing half of the experiment: it runs the selected namespace
backend (Bubblewrap) as the workload launched by the real root Supervisor from
experiments/host_root. It does not copy Supervisor, cgroup lifecycle, credential
drop, or FD hygiene code.

The probe answers a narrower question than the research scenarios:
can the chosen backend run on top of the mandatory #14 baseline, and do the
observed identities/FDs/namespaces/cgroup state match the contract?

It is honest about measurement state:
- supported: measured and the contract held
- unsupported: host lacks a required capability
- failed: measured and the contract did not hold / probe broke
- not-tested: prerequisite missing in a non-required local run
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import layers
import linux
from results import (
    exit_code_for,
    missing_prerequisite,
)

HERE = Path(__file__).resolve().parent
HOST_ROOT = HERE.parent / "host_root"
if str(HOST_ROOT) not in sys.path:
    sys.path.insert(0, str(HOST_ROOT))

import host as hr_host  # type: ignore  # noqa: E402
import supervisor as hr_supervisor  # type: ignore  # noqa: E402

REQUIRED_ENV = "NAMESPACE_EXPERIMENT_REQUIRED"


def _required() -> bool:
    return os.environ.get(REQUIRED_ENV, "").lower() in {"1", "true", "yes", "required"}


def _missing_prereq(reason: str, **evidence: Any) -> dict[str, Any]:
    # The one classifier (results.missing_prerequisite): required mode
    # turns a missing prerequisite into `failed`, local mode into
    # `not-tested`. Never `unsupported` -- that is for kernel refusals.
    record = missing_prerequisite(reason, **evidence).record()
    record["capability"] = "bwrap-supervisor-integration"
    record["measured"] = False
    return record


def _bwrap() -> str | None:

    return shutil.which("bwrap")


# The inventory of the descriptors of the workload.  It is kept as SOURCE and
# not as a function of this module, because the code that runs inside the
# sandbox is this text and not this module - and the rules it follows are the
# rules the tests check:
#
# - a descriptor that disappeared between the listing and the read is a RACE
#   of the inventory, and it is skipped: it is not a broken contract;
# - any other error is a MEASUREMENT error, and it is kept as one;
# - a descriptor that was listed but not classified is a missing proof, and
#   an incomplete inventory can never be a `supported` result.
_FD_INVENTORY = r'''
def fds():
    """Every descriptor this process holds, and what each one is."""
    descriptors = {}
    vanished = []
    errors = {}
    skipped = 0
    names = sorted(os.listdir("/proc/self/fd"))
    for name in names:
        try:
            target = os.readlink(f"/proc/self/fd/{name}")
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                # The descriptor was closed between the listing and the
                # read: a race of the INVENTORY, not a broken contract.
                vanished.append(name)
                continue
            errors[name] = {"error": str(exc), "errno": exc.errno}
            descriptors[name] = {"error": str(exc), "errno": exc.errno}
            continue
        if target.startswith("/proc/") and target.endswith("/fd"):
            # The descriptor of the listing itself: it is not a descriptor
            # of the workload, and it IS classified as such.
            skipped += 1
            continue
        descriptors[name] = target
    return {
        "descriptors": descriptors,
        "vanished": vanished,
        "errors": errors,
        "skipped": skipped,
        "listed": len(names),
    }

def fd_inventory(raw):
    """The inventory of the descriptors, and whether it was read completely."""
    # Every listed descriptor is counted EXACTLY once: a descriptor whose
    # read failed is in `descriptors` (it exists) and in `errors` (its
    # target is unknown), so it is not counted twice here.
    classified = (len(raw["descriptors"]) + len(raw["vanished"])
                  + raw["skipped"])
    return {
        "listed": raw["listed"],
        "classified": classified,
        "complete": not raw["errors"],
        "errors": raw["errors"],
        "vanished": raw["vanished"],
    }
'''


def _baseline_bwrap_argv(scratch: Path) -> list[str]:
    # Minimal sandbox shape. We intentionally do not guess agent-isolation's
    # full argv here; parity.py measures that separately against the real
    # consumer. This probe measures Bubblewrap under the host_root model.
    return [
        "--die-with-parent",
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--dir",
        "/run",
        "--bind",
        str(scratch),
        "/run/poc",
    ]


def _python_in_sandbox() -> str:
    candidates = ["/usr/bin/python3", "/usr/bin/python", "/bin/python3", "/bin/python"]
    for name in ("python3", "python"):
        found = shutil.which(name)
        if found:
            candidates.append(found)
    for candidate in candidates:
        path = Path(candidate)
        if (
            path.is_file()
            and os.access(path, os.X_OK)
            and (path.is_relative_to("/usr") or path.is_relative_to("/bin"))
        ):
            return str(path)
    raise RuntimeError("no Python interpreter is visible through the sandbox runtime binds")


def _probe_script(report_path: str) -> str:
    return r"""
import errno, json, os, time
from pathlib import Path

def ns():
    out = {}
    for name in ("user","mnt","pid","net","ipc","uts","cgroup"):
        try:
            out[name] = os.readlink(f"/proc/self/ns/{name}")
        except OSError as exc:
            out[name] = {"error": str(exc), "errno": exc.errno}
    return out

__FD_INVENTORY__

def ids():
    status = {}
    for line in Path("/proc/self/status").read_text().splitlines():
        k, _, v = line.partition(":")
        if k in {
            "Uid", "Gid", "Groups", "NSpid", "CapInh", "CapPrm", "CapEff",
            "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp",
        }:
            status[k] = v.strip()
    return {
        "uid": os.getuid(), "euid": os.geteuid(), "gid": os.getgid(), "egid": os.getegid(),
        "groups": os.getgroups(), "pid": os.getpid(), "ppid": os.getppid(),
        "status": status,
    }

raw = fds()
inventory = fd_inventory(raw)
report = {
    "ids": ids(),
    "ns": ns(),
    "fds": raw["descriptors"],
    "fd_inventory": inventory,
    "cwd": os.getcwd(),
    "cgroup": Path("/proc/self/cgroup").read_text(),
}
target = Path(REPORT)
temporary = target.with_suffix(target.suffix + ".tmp")
temporary.write_text(json.dumps(report))
os.replace(temporary, target)
print(json.dumps({"ok": True}))
while True:
    time.sleep(3600)
""".replace("REPORT", repr(report_path)).replace("__FD_INVENTORY__", _FD_INVENTORY)


def _inherited_socket_server(listener: socket.socket, stop: threading.Event) -> None:
    """Accept one host connection and read it, with a BOUNDED wait.

    A recv without a deadline is a thread that never ends, and the
    experiment would leave a thread behind on every run.  The accepted
    connection is closed whatever happens, and the thread ends when the
    stop event says so, when the connection ends, or when the listener
    refuses the accept.
    """

    while not stop.is_set():
        try:
            conn, _ = listener.accept()
        except TimeoutError:
            continue
        except OSError:
            return
        try:
            conn.settimeout(0.2)
            while not stop.is_set():
                try:
                    data = conn.recv(16)
                except TimeoutError:
                    continue
                except OSError:
                    return
                if not data:
                    return
                # The data arrived: the connection is a real host connection,
                # and the thread is done with it.
                return
        finally:
            with contextlib.suppress(OSError):
                conn.close()


def _cleanup_probe(
    client: socket.socket,
    listener: socket.socket,
    stop: threading.Event,
    thread: threading.Thread,
    scratch: Path,
    join_timeout: float = 5.0,
) -> list[str]:
    """The cleanup of the probe, and the failures it could not hide.

    Every failure is RETURNED and never raised: a cleanup failure is a fact
    about the cleanup, and it must not mask the reason of the scenario.
    """

    failures: list[str] = []
    scratch_error = linux.remove_tree(scratch)
    if scratch_error:
        failures.append(scratch_error)
    for name, closer in (("client", client.close), ("listener", listener.close)):
        try:
            closer()
        except OSError as exc:
            failures.append(f"the {name} socket was not closed: {exc}")
    stop.set()
    thread.join(timeout=join_timeout)
    if thread.is_alive():
        failures.append(f"the inherited-socket server thread did not stop within {join_timeout}s")
    return failures


def _start_inherited_socket() -> tuple[
    socket.socket, socket.socket, int, str, threading.Thread, threading.Event
]:
    """A host-connected TCP socket that stays open in the parent across launch."""

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(0.2)
    except OSError:
        listener.close()
        raise
    port = listener.getsockname()[1]
    stop = threading.Event()
    ready = threading.Event()

    def accept_one() -> None:
        ready.set()
        _inherited_socket_server(listener, stop)

    t = threading.Thread(target=accept_one, daemon=True)
    t.start()
    if not ready.wait(10):
        stop.set()
        listener.close()
        t.join(timeout=10)
        raise OSError("the inherited-socket server did not become ready")
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        client.settimeout(10)
        client.connect(("127.0.0.1", port))
        inode = os.readlink(f"/proc/self/fd/{client.fileno()}")
    except OSError:
        client.close()
        stop.set()
        listener.close()
        t.join(timeout=1)
        raise
    # Clear CLOEXEC so the test measures explicit FD hygiene, not CLOEXEC.
    os.set_inheritable(client.fileno(), True)
    return listener, client, port, inode, t, stop


def _identity_matches(report_ids: dict[str, Any], identity: hr_host.WorkloadIdentity) -> list[str]:
    problems: list[str] = []
    if report_ids.get("uid") != identity.uid or report_ids.get("euid") != identity.uid:
        problems.append(
            f"workload uid/euid is not {identity.uid}: "
            f"{report_ids.get('uid')}/{report_ids.get('euid')}"
        )
    if report_ids.get("gid") != identity.gid or report_ids.get("egid") != identity.gid:
        problems.append(
            f"workload gid/egid is not {identity.gid}: "
            f"{report_ids.get('gid')}/{report_ids.get('egid')}"
        )
    groups = report_ids.get("groups") or []
    if groups:
        problems.append(f"workload retains supplementary groups: {groups}")
    status = report_ids.get("status") or {}
    nnp = status.get("NoNewPrivs")
    if nnp != "1":
        problems.append(f"NoNewPrivs is not 1: {nnp!r}")
    for cap in ("CapInh", "CapPrm", "CapEff", "CapAmb", "CapBnd"):
        value = status.get(cap)
        if value is None:
            problems.append(f"missing capability field {cap}")
            continue
        try:
            if int(value, 16) != 0 and cap != "CapBnd":
                problems.append(f"{cap} is not empty: {value}")
        except ValueError:
            problems.append(f"{cap} is not hex: {value!r}")
    # CapBnd may be non-zero in some kernels? For dropped workload it should be 0.
    capbnd = status.get("CapBnd")
    if capbnd is not None:
        try:
            if int(capbnd, 16) != 0:
                problems.append(f"CapBnd is not empty: {capbnd}")
        except ValueError:
            pass
    return problems


def _fd_problems(
    fds: dict[str, Any], allowed_numbers: set[str], inherited_socket_inode: str
) -> list[str]:
    """What is wrong with the descriptors the workload holds.

    A descriptor whose target could not be read is NOT a missing descriptor:
    it is a descriptor whose measurement failed, and the difference matters -
    a missing descriptor is a contract that was broken, and a failed
    measurement is a measurement that was not taken.
    """

    problems: list[str] = []
    missing = allowed_numbers - set(fds)
    if missing:
        problems.append(f"workload is missing contract descriptors: {sorted(missing)}")
    for name, target in fds.items():
        if not isinstance(target, str):
            # The descriptor IS there: it is not missing, and its target is
            # not known.  Both facts are reported, and neither of them is
            # turned into the other one.
            problems.append(f"descriptor {name} could not be identified: {target!r}")
            if name not in allowed_numbers:
                problems.append(f"unexpected inherited descriptor in workload: {name}")
            continue
        if name not in allowed_numbers:
            problems.append(f"unexpected inherited descriptor in workload: {name} -> {target!r}")
        if target == inherited_socket_inode:
            problems.append(
                f"inherited host-connected socket leaked into workload: {name} -> {target}"
            )
        if target.startswith("socket:"):
            problems.append(f"unexpected socket fd in workload: {name} -> {target}")
        if "cgroup" in target and "/sys/fs/cgroup" in target:
            problems.append(f"cgroup fd leaked into workload: {name} -> {target}")
    return problems


def _fd_inventory_problems(inventory: dict[str, Any]) -> list[str]:
    """Whether the inventory of the descriptors was read completely.

    An incomplete inventory cannot prove anything about the descriptors it
    did not read, so it is never a `supported` result.
    """

    problems: list[str] = []
    if not isinstance(inventory, dict):
        return ["the descriptor inventory was not measured"]
    errors = inventory.get("errors") or {}
    if errors:
        problems.append(f"the descriptor inventory was not read completely: {errors}")
    listed = inventory.get("listed")
    classified = inventory.get("classified")
    if isinstance(listed, int) and isinstance(classified, int) and listed != classified:
        problems.append(
            f"not every listed descriptor was classified: {listed} listed, {classified} classified"
        )
    return problems


def _cgroup_path(text: str) -> str | None:
    for line in text.splitlines():
        if line.startswith("0::"):
            return line[3:]
    return None


def _effective_caps(
    host_ns: dict[str, Any], workload_ns: dict[str, Any], requested: list[str]
) -> dict[str, Any]:
    return layers.compare_namespaces(
        host_ns,
        workload_ns,
        requested=set(requested),
        implicit={"mount"},
    )


def run_bwrap_under_supervisor() -> dict[str, Any]:
    """Run Bubblewrap as the workload under the real host_root Supervisor."""

    if os.geteuid() != 0:
        return _missing_prereq("integration probe requires root (real Supervisor lifecycle)")

    bwrap = _bwrap()
    if not bwrap:
        return _missing_prereq("bwrap is not installed")

    # The real host_root Supervisor requires a delegated cgroup boundary and an
    # unprivileged workload identity. We reuse host_root's detection logic.
    unit = os.environ.get("POC_UNIT", "poc-supervisor.service")
    uid = int(os.environ.get("POC_WORKLOAD_UID", "65534"))
    gid = int(os.environ.get("POC_WORKLOAD_GID", "65534"))
    identity = hr_host.WorkloadIdentity(uid=uid, gid=gid)
    boundary = hr_host.self_cgroup()
    prereq = hr_host.detect(unit, identity, boundary)
    if not prereq.ok:
        return _missing_prereq(
            "host_root prerequisites are not satisfied for privileged integration",
            problems=prereq.problems,
            absent=prereq.absent,
            broken=prereq.broken,
            facts=prereq.facts,
        )

    # A unique scratch dir owned by the workload identity. It is bound into
    # the sandbox at a fixed path, while the host reads the same file through
    # the host path recorded below.
    scratch_base = Path(os.environ.get("POC_SCRATCH_BASE", "/run"))
    scratch_base.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix="poc-bwrap-integration-", dir=scratch_base))
    os.chown(scratch, identity.uid, identity.gid)
    os.chmod(scratch, 0o700)
    report_path = scratch / "bwrap-report.json"
    sandbox_scratch = Path("/run/poc")
    sandbox_report_path = sandbox_scratch / report_path.name

    # Inherited host-connected socket: must NOT be visible in workload.
    try:
        listener, client, port, inherited_socket_inode, accept_thread, stop = (
            _start_inherited_socket()
        )
    except OSError as exc:
        cleanup_error = linux.remove_tree(scratch)
        record = {
            "state": "failed",
            "measured": False,
            "reason": f"could not create the inherited-socket control: {exc}",
        }
        if cleanup_error:
            record["scratch_cleanup_error"] = cleanup_error
        return record
    inherited_fd = client.fileno()
    host_ns = {}
    for name in ("user", "mnt", "pid", "net", "ipc", "uts", "cgroup"):
        try:
            host_ns[name] = os.readlink(f"/proc/self/ns/{name}")
        except OSError as exc:
            host_ns[name] = {"error": str(exc), "errno": exc.errno}

    sup = hr_supervisor.Supervisor(identity, unit)
    result: dict[str, Any] = {
        "capability": "bwrap-supervisor-integration",
        "state": "failed",
        "model": "host_root_supervisor_plus_bwrap",
        "required": _required(),
        "requested_backend": "bubblewrap",
        "requested_namespaces": ["pid", "ipc", "uts", "mount", "user"],
        "measured": False,
        "inherited_socket_fd": inherited_fd,
        "inherited_socket_inode": inherited_socket_inode,
        "inherited_socket_port": port,
        "host_namespaces": host_ns,
        "scratch": str(scratch),
    }
    try:
        sup.create_workload_cgroup()
        probe = _probe_script(str(sandbox_report_path))
        argv = [bwrap, *_baseline_bwrap_argv(scratch), _python_in_sandbox(), "-I", "-c", probe]
        launch = sup.launch_workload(argv, timeout=60.0)
        result["launch"] = {
            "pid": launch.pid,
            "host_evidence": launch.host_evidence,
            "membership": launch.membership,
            "bootstrap_descriptors": launch.bootstrap_descriptors,
        }

        # Wait for report.
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline and not report_path.exists():
            time.sleep(0.05)

        if not report_path.exists():
            result["state"] = "failed"
            result["reason"] = "workload did not produce report"
            result["stop"] = sup.stop_workload()
            result["reap"] = sup.reap(launch.pid)
            result["cleanup"] = sup.cleanup()
            result["left"] = sup.remove_cgroups()
            return result

        try:
            report = json.loads(report_path.read_text())
        except (OSError, ValueError) as exc:
            result["reason"] = f"workload report is not readable JSON: {exc}"
            result["stop"] = sup.stop_workload()
            result["reap"] = sup.reap(launch.pid)
            result["cleanup"] = sup.cleanup()
            result["left"] = sup.remove_cgroups()
            return result
        result["workload_report"] = report

        expected_cgroup = (launch.membership or {}).get("expected")
        members = hr_supervisor.cgroup_procs(sup.workload_cgroup)
        member_cgroups = {str(member): hr_supervisor.process_cgroup(member) for member in members}
        result["membership_after_report"] = {
            "expected": expected_cgroup,
            "members": members,
            "member_cgroups": member_cgroups,
        }

        # Stop workload and prove cgroup cleanup.
        stop_result = sup.stop_workload()
        reap_result = sup.reap(launch.pid)
        cleanup = sup.cleanup()
        left = sup.remove_cgroups()
        result["stop"] = stop_result
        result["reap"] = reap_result
        result["cleanup"] = cleanup
        result["left"] = left

        problems: list[str] = []

        ids = report.get("ids") or {}
        problems.extend(_identity_matches(ids, identity))

        # Host-side evidence from Supervisor must also show dropped identity.
        host_ev = launch.host_evidence or {}
        uid_cols = str(host_ev.get("uid", "")).split()
        if uid_cols != [str(identity.uid)] * 4:
            problems.append(
                f"host-side uid evidence is not dropped identity: {host_ev.get('uid')!r}"
            )
        if str(host_ev.get("no_new_privs")) != "1":
            problems.append(f"host-side NoNewPrivs is not 1: {host_ev.get('no_new_privs')!r}")
        caps = {
            k: host_ev.get(k)
            for k in (
                "cap_inheritable",
                "cap_permitted",
                "cap_effective",
                "cap_bounding",
                "cap_ambient",
            )
        }
        for name, value in caps.items():
            if value not in (None, "0000000000000000"):
                problems.append(f"host-side {name} is not empty: {value!r}")

        # Cgroup membership was verified by Supervisor before exec, and the
        # payload itself must report the same cgroup.
        if not launch.membership:
            problems.append("Supervisor did not record cgroup membership evidence")
        else:
            expected = launch.membership.get("expected")
            actual = launch.membership.get("actual")
            if expected != actual:
                problems.append(f"workload cgroup membership mismatch: {actual!r} != {expected!r}")
            workload_cgroup = _cgroup_path(str(report.get("cgroup", "")))
            if workload_cgroup != expected:
                problems.append(
                    f"workload /proc/self/cgroup is {workload_cgroup!r}, not {expected!r}"
                )
        if not members:
            problems.append("no live workload process was visible in the expected cgroup")
        for member, actual in member_cgroups.items():
            if actual != expected_cgroup:
                problems.append(
                    f"workload process {member} is in {actual!r}, not {expected_cgroup!r}"
                )

        # Namespace requested/effective.
        ns = report.get("ns") or {}
        caps_result = _effective_caps(host_ns, ns, result["requested_namespaces"])
        result["capabilities"] = caps_result
        if caps_result["unknown"]:
            problems.append(f"namespace comparison was not measurable: {caps_result['unknown']}")
        if caps_result["missing_requested"]:
            problems.append(
                f"requested namespaces missing from effective set: "
                f"{caps_result['missing_requested']}"
            )
        if caps_result["undeclared_effective"]:
            problems.append(
                f"backend created undeclared namespaces: {caps_result['undeclared_effective']}"
            )

        # FD boundary.
        problems.extend(_fd_inventory_problems(report.get("fd_inventory")))
        problems.extend(
            _fd_problems(report.get("fds") or {}, {"0", "1", "2"}, inherited_socket_inode)
        )

        # Cleanup proof.
        if not cleanup.get("proven"):
            problems.append(f"cgroup cleanup was not proven: {cleanup.get('reason')}")
        cleanup_facts = cleanup.get("facts") or {}
        if cleanup_facts.get("workload_empty") is not True:
            problems.append(f"workload cgroup was not proven empty: {cleanup_facts}")
        if cleanup_facts.get("cgroup_removed") is not True:
            problems.append(f"workload cgroup was not removed: {cleanup_facts}")
        if cleanup.get("members"):
            problems.append(f"processes remained in the workload cgroup: {cleanup.get('members')}")
        if left:
            problems.append(f"cgroups left behind: {left}")
        if not reap_result.get("reaped"):
            problems.append(f"direct child was not reaped: {reap_result}")

        result["problems"] = problems
        result["state"] = "supported" if not problems else "failed"
        result["measured"] = not problems
        if not problems:
            result["reason"] = (
                "bwrap workload ran under host_root Supervisor with dropped identity, "
                "bounded FDs, and proven cgroup cleanup"
            )
        else:
            result["reason"] = "integration contract violated"
        return result
    except Exception as exc:
        result["state"] = "failed"
        result["reason"] = f"integration probe error: {exc}"
        result["error"] = repr(exc)
        try:
            result["cleanup"] = sup.cleanup()
            result["left"] = sup.remove_cgroups()
        except Exception as cleanup_exc:
            result["cleanup_error"] = repr(cleanup_exc)
        return result
    finally:
        # The cleanup of the probe: every failure of it is RECORDED and never
        # raised, so it cannot mask the reason of the scenario itself.  Both
        # reasons are kept: the one of the scenario and the one of the
        # cleanup.
        cleanup_failures = _cleanup_probe(client, listener, stop, accept_thread, scratch)
        thread_stopped = not accept_thread.is_alive()
        result["probe_cleanup"] = {
            "thread_stopped": thread_stopped,
            "failures": cleanup_failures,
        }
        if cleanup_failures:
            if result.get("state") == "supported":
                result["state"] = "failed"
                result["measured"] = False
                result["reason"] = "the cleanup of the integration probe failed: " + "; ".join(
                    cleanup_failures
                )
            else:
                result["cleanup_errors"] = cleanup_failures


def main(argv: list[str]) -> int:
    if len(argv) != 1 or argv[0] not in {"bwrap-supervisor"}:
        print("usage: integration.py bwrap-supervisor", file=sys.stderr)
        return 2
    record = run_bwrap_under_supervisor()
    print(json.dumps(record, sort_keys=True, default=str), flush=True)
    return exit_code_for(record)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
