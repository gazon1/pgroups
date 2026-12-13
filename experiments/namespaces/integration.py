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

import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from results import Result, failed, not_tested, supported, unsupported

HERE = Path(__file__).resolve().parent
HOST_ROOT = HERE.parent / "host_root"
if str(HOST_ROOT) not in sys.path:
    sys.path.insert(0, str(HOST_ROOT))

import host as hr_host  # type: ignore  # noqa: E402
import supervisor as hr_supervisor  # type: ignore  # noqa: E402


REQUIRED_ENV = "NAMESPACE_EXPERIMENT_REQUIRED"


def _required() -> bool:
    return os.environ.get(REQUIRED_ENV, "").lower() in {"1", "true", "yes", "required"}


def _result(state: str, reason: str = "", **evidence: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"state": state}
    if reason:
        out["reason"] = reason
    out.update(evidence)
    return out


def _missing_prereq(reason: str, **evidence: Any) -> dict[str, Any]:
    # In required CI mode a missing prerequisite is a failure, not a skip.
    state = "failed" if _required() else "not-tested"
    return _result(state, reason, **evidence)


def _bwrap() -> str | None:
    import shutil

    return shutil.which("bwrap")


def _baseline_bwrap_argv() -> list[str]:
    # Minimal sandbox shape. We intentionally do not guess agent-isolation's
    # full argv here; parity.py measures that separately against the real
    # consumer. This probe measures the target execution model.
    return [
        "--die-with-parent",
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
    ]


def _python_in_sandbox() -> str:
    for candidate in ("/usr/bin/python3", "/usr/bin/python"):
        if Path(candidate).exists():
            return candidate
    return sys.executable


def _probe_script(report_path: str) -> str:
    return r"""
import json, os, socket
from pathlib import Path

def ns():
    out = {}
    for name in ("user","mnt","pid","net","ipc","uts","cgroup"):
        try:
            out[name] = os.readlink(f"/proc/self/ns/{name}")
        except OSError as exc:
            out[name] = {"error": str(exc), "errno": exc.errno}
    return out

def fds():
    out = {}
    for name in os.listdir("/proc/self/fd"):
        try:
            target = os.readlink(f"/proc/self/fd/{name}")
        except OSError as exc:
            out[name] = {"error": str(exc), "errno": exc.errno}
            continue
        if target.startswith("/proc/") and target.endswith("/fd"):
            continue
        out[name] = target
    return out

def ids():
    status = {}
    for line in Path("/proc/self/status").read_text().splitlines():
        k, _, v = line.partition(":")
        if k in {"Uid","Gid","Groups","NSpid","CapInh","CapPrm","CapEff","CapBnd","CapAmb","NoNewPrivs","Seccomp"}:
            status[k] = v.strip()
    return {
        "uid": os.getuid(), "euid": os.geteuid(), "gid": os.getgid(), "egid": os.getegid(),
        "groups": os.getgroups(), "pid": os.getpid(), "ppid": os.getppid(),
        "status": status,
    }

report = {
    "ids": ids(),
    "ns": ns(),
    "fds": fds(),
    "cwd": os.getcwd(),
    "cgroup": Path("/proc/self/cgroup").read_text(),
}
Path(REPORT).write_text(json.dumps(report))
print(json.dumps({"ok": True}))
""".replace("REPORT", repr(report_path))


def _start_inherited_socket() -> tuple[socket.socket, socket.socket, int, threading.Thread, threading.Event]:
    """A host-connected TCP socket that stays open in the parent across launch."""

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    stop = threading.Event()

    def accept_one() -> None:
        listener.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                continue
            with conn:
                try:
                    conn.recv(16)
                except OSError:
                    pass

    t = threading.Thread(target=accept_one, daemon=True)
    t.start()
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client.connect(("127.0.0.1", port))
    # Clear CLOEXEC so the test measures explicit FD hygiene, not CLOEXEC.
    os.set_inheritable(client.fileno(), True)
    return listener, client, port, t, stop


def _identity_matches(report_ids: dict[str, Any], identity: hr_host.WorkloadIdentity) -> list[str]:
    problems: list[str] = []
    if report_ids.get("uid") != identity.uid or report_ids.get("euid") != identity.uid:
        problems.append(f"workload uid/euid is not {identity.uid}: {report_ids.get('uid')}/{report_ids.get('euid')}")
    if report_ids.get("gid") != identity.gid or report_ids.get("egid") != identity.gid:
        problems.append(f"workload gid/egid is not {identity.gid}: {report_ids.get('gid')}/{report_ids.get('egid')}")
    groups = report_ids.get("groups") or []
    if groups not in ([], [identity.gid]):
        # Some systems may retain primary gid in groups view; empty is also ok.
        # Anything else means supplementary groups leaked.
        if any(g != identity.gid for g in groups):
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


def _fd_problems(fds: dict[str, Any], allowed_inodes: set[str], inherited_socket_fd: int) -> list[str]:
    problems: list[str] = []
    for name, target in fds.items():
        if str(name) == str(inherited_socket_fd):
            problems.append(f"inherited host-connected socket fd leaked into workload: {name} -> {target}")
        if isinstance(target, str) and target.startswith("socket:"):
            # Sockets are not expected in this probe; inherited host socket would show up here.
            inode = target.removeprefix("socket:[").removesuffix("]")
            if inode not in allowed_inodes:
                problems.append(f"unexpected socket fd in workload: {name} -> {target}")
        if isinstance(target, str) and "cgroup" in target and "/sys/fs/cgroup" in target:
            problems.append(f"cgroup fd leaked into workload: {name} -> {target}")
    return problems


def _effective_caps(host_ns: dict[str, str], workload_ns: dict[str, Any], requested: list[str]) -> dict[str, Any]:
    # Compare namespace identity by inode number, not string prefix.
    def inode(value: Any) -> str | None:
        if not isinstance(value, str):
            return None
        if ":" in value:
            return value.split(":", 1)[1]
        return value

    changed: dict[str, bool] = {}
    for key, host_key in (("user", "user"), ("mnt", "mnt"), ("pid", "pid"), ("net", "net"), ("ipc", "ipc"), ("uts", "uts"), ("cgroup", "cgroup")):
        changed[key] = inode(host_ns.get(host_key)) != inode(workload_ns.get(key))

    requested_set = set(requested)
    effective = [k for k, v in changed.items() if v]
    undeclared = [k for k in effective if k not in requested_set]
    missing_requested = [k for k in requested if not changed.get(k)]
    return {
        "requested": requested,
        "effective": effective,
        "changed": changed,
        "undeclared_effective": undeclared,
        "missing_requested": missing_requested,
    }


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
            "host_root prerequisites are not satisfied for target-model integration",
            problems=prereq.problems,
            absent=prereq.absent,
            broken=prereq.broken,
            facts=prereq.facts,
        )

    # Scratch dir owned by workload identity for report.
    scratch = Path(os.environ.get("POC_SCRATCH", "/run/poc-host-root/workload"))
    if scratch.exists():
        subprocess.run(["rm", "-rf", "--", str(scratch)], check=False)
    scratch.mkdir(parents=True, exist_ok=True)
    os.chown(scratch, identity.uid, identity.gid)
    os.chmod(scratch, 0o700)
    report_path = scratch / "bwrap-report.json"

    # Inherited host-connected socket: must NOT be visible in workload.
    listener, client, port, accept_thread, stop = _start_inherited_socket()
    inherited_fd = client.fileno()
    host_ns = {}
    for name in ("user", "mnt", "pid", "net", "ipc", "uts", "cgroup"):
        try:
            host_ns[name] = os.readlink(f"/proc/self/ns/{name}")
        except OSError as exc:
            host_ns[name] = f"error:{exc}"

    sup = hr_supervisor.Supervisor(identity, unit)
    result: dict[str, Any] = {
        "state": "failed",
        "model": "host_root_supervisor_plus_bwrap",
        "required": _required(),
        "requested_backend": "bubblewrap",
        "requested_namespaces": ["pid", "ipc", "uts", "mnt", "user"],
        "inherited_socket_fd": inherited_fd,
        "inherited_socket_port": port,
        "host_namespaces": host_ns,
    }
    try:
        sup.create_workload_cgroup()
        probe = _probe_script(str(report_path))
        argv = [bwrap, *_baseline_bwrap_argv(), _python_in_sandbox(), "-I", "-c", probe]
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

        report = json.loads(report_path.read_text())
        result["workload_report"] = report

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
            problems.append(f"host-side uid evidence is not dropped identity: {host_ev.get('uid')!r}")
        if str(host_ev.get("no_new_privs")) != "1":
            problems.append(f"host-side NoNewPrivs is not 1: {host_ev.get('no_new_privs')!r}")
        caps = {k: host_ev.get(k) for k in ("cap_inheritable", "cap_permitted", "cap_effective", "cap_bounding", "cap_ambient")}
        for name, value in caps.items():
            if value not in (None, "0000000000000000"):
                problems.append(f"host-side {name} is not empty: {value!r}")

        # Cgroup membership was verified by Supervisor before exec.
        if not launch.membership:
            problems.append("Supervisor did not record cgroup membership evidence")
        else:
            expected = launch.membership.get("expected")
            actual = launch.membership.get("actual")
            if expected != actual:
                problems.append(f"workload cgroup membership mismatch: {actual!r} != {expected!r}")

        # Namespace requested/effective.
        ns = report.get("ns") or {}
        caps_result = _effective_caps(host_ns, ns, result["requested_namespaces"])
        result["capabilities"] = caps_result
        if caps_result["missing_requested"]:
            problems.append(f"requested namespaces missing from effective set: {caps_result['missing_requested']}")
        # bwrap may create user/mnt implicitly; that's allowed, but must be reported.
        result["undeclared_effective_namespaces"] = caps_result["undeclared_effective"]

        # FD boundary.
        allowed = set()
        for target in (launch.bootstrap_descriptors or {}).get("targets", {}).values():
            if isinstance(target, str) and target.startswith("pipe:["):
                allowed.add(target.removeprefix("pipe:[").removesuffix("]"))
        problems.extend(_fd_problems(report.get("fds") or {}, allowed, inherited_fd))

        # Cleanup proof.
        if not cleanup.get("proven"):
            problems.append(f"cgroup cleanup was not proven: {cleanup.get('reason')}")
        if left:
            problems.append(f"cgroups left behind: {left}")
        if not reap_result.get("reaped"):
            problems.append(f"direct child was not reaped: {reap_result}")

        result["problems"] = problems
        result["state"] = "supported" if not problems else "failed"
        if not problems:
            result["reason"] = "bwrap workload ran under host_root Supervisor with dropped identity, bounded FDs, and proven cgroup cleanup"
        else:
            result["reason"] = "integration contract violated"
        return result
    except (hr_supervisor.Refused, OSError, RuntimeError) as exc:
        result["state"] = "failed"
        result["reason"] = f"integration probe error: {exc}"
        result["error"] = repr(exc)
        try:
            result["cleanup"] = sup.cleanup()
            result["left"] = sup.remove_cgroups()
        except Exception as cleanup_exc:  # noqa: BLE001
            result["cleanup_error"] = repr(cleanup_exc)
        return result
    finally:
        try:
            client.close()
        except Exception:
            pass
        stop.set()
        try:
            listener.close()
        except Exception:
            pass
        accept_thread.join(timeout=1)


def main(argv: list[str]) -> int:
    if len(argv) != 1 or argv[0] not in {"bwrap-supervisor"}:
        print("usage: integration.py bwrap-supervisor", file=sys.stderr)
        return 2
    record = run_bwrap_under_supervisor()
    print(json.dumps(record, sort_keys=True, default=str), flush=True)
    state = record.get("state")
    if state == "supported":
        return 0
    if state == "unsupported":
        return 3
    if state == "not-tested":
        return 3
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
