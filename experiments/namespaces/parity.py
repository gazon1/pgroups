"""Parity with the Bubblewrap sandbox agent-isolation really builds.

This measures the consumer's real argv and observed sandbox behaviour. It
does not hardcode a user path and it does not turn missing measurements
into success.

Environment:
  AGENT_ISOLATION_REPO  Path to an agent-isolation checkout. Required in
                        required CI mode. In local mode, absence yields
                        a not-tested result.
  NAMESPACE_EXPERIMENT_REQUIRED=1  Missing consumer / import / timeout are
                        failures instead of not-tested.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from results import Result, failed, not_tested, supported, unsupported


def _consumer_repo() -> tuple[Path | None, Result | None]:
    raw = os.environ.get("AGENT_ISOLATION_REPO")
    required = os.environ.get("NAMESPACE_EXPERIMENT_REQUIRED", "").lower() in {
        "1",
        "true",
        "yes",
        "required",
    }
    if raw:
        repo = Path(raw)
        if not (repo / "src" / "agent_isolation").is_dir():
            result = failed(
                f"AGENT_ISOLATION_REPO does not contain src/agent_isolation: {repo}",
                repo=str(repo),
            )
            return None, result
        return repo, None
    if required:
        return None, failed(
            "AGENT_ISOLATION_REPO is required in required CI mode but is not set"
        )
    return None, not_tested(
        "agent-isolation consumer was not provided; set AGENT_ISOLATION_REPO to measure parity"
    )


def _real_argv(repo: Path) -> tuple[list[str] | None, Result | None]:
    script = (
        "import json\n"
        "from agent_isolation import namespace\n"
        "print(json.dumps(namespace.runtime_baseline()))\n"
    )
    try:
        done = subprocess.run(
            ["uv", "run", "python", "-c", script],
            cwd=repo,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except FileNotFoundError as exc:
        return None, failed(f"uv is not available for consumer parity: {exc}", repo=str(repo))
    except subprocess.TimeoutExpired as exc:
        return None, failed(
            f"reading agent-isolation runtime_baseline timed out after {exc.timeout}s",
            repo=str(repo),
            stdout=(exc.stdout or "")[-4000:],
            stderr=(exc.stderr or "")[-4000:],
        )
    except OSError as exc:
        return None, failed(f"could not run agent-isolation parity probe: {exc}", repo=str(repo))

    if done.returncode != 0:
        return None, failed(
            "agent-isolation runtime_baseline could not be read",
            repo=str(repo),
            returncode=done.returncode,
            stdout=done.stdout[-4000:],
            stderr=done.stderr[-4000:],
        )
    try:
        argv = json.loads(done.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError) as exc:
        return None, failed(
            f"agent-isolation runtime_baseline output is not JSON: {exc}",
            repo=str(repo),
            stdout=done.stdout[-4000:],
            stderr=done.stderr[-4000:],
        )
    if not isinstance(argv, list) or not all(isinstance(x, str) for x in argv):
        return None, failed(
            "agent-isolation runtime_baseline did not return a list[str]",
            repo=str(repo),
            value=argv,
        )
    return argv, None


_PROBE = r"""
import errno, json, os

result = {}
# 1. Visibility: a baseline path is there, and /root (never named) is not.
result["usr_present"] = os.path.isdir("/usr")
result["root_visible"] = os.path.exists("/root")
# 2. Read-only: a write to the ro-bound /usr fails with EROFS.
try:
    open("/usr/.poc-parity-write", "w").write("x")
except OSError as exc:
    result["usr_write_errno"] = exc.errno
    result["usr_write_name"] = errno.errorcode.get(exc.errno, "?")
else:
    result["usr_write_errno"] = None
    os.unlink("/usr/.poc-parity-write")
# 3. The tmpfs-then-bind ordering: `home` was hidden behind a tmpfs, and a
#    file under it was bound LATER from its original path - so the bind's
#    SOURCE was resolved in the original root.
result["home_is_tmpfs"] = os.path.ismount(HOME)
try:
    result["bound_file"] = open(SECRET).read()
except OSError as exc:
    result["bound_file"] = f"refused {exc.errno}: {exc.strerror}"
# 4. Symlink resolution inside the sandbox.
os.symlink("usr", "/poc-link") if not os.path.lexists("/poc-link") else None
result["link_reads_as"] = os.readlink("/poc-link")
result["link_resolves"] = os.path.realpath("/poc-link")
# 5. Propagation of the sandbox's root.
rows = [line.split() for line in open("/proc/self/mountinfo")]
root = [row for row in rows if row[4] == "/"][0]
optional = root[6:root.index("-")]
result["root_propagation"] = [f for f in optional
                              if f.split(":")[0] in ("shared", "master", "propagate_from")]
# 6. Namespaces agent-isolation does not unshare keep the host's inode.
result["ns"] = {}
for name in ("pid", "net", "ipc", "uts"):
    try:
        result["ns"][name] = os.readlink(f"/proc/self/ns/{name}")
    except OSError as exc:
        result["ns"][name] = {"error": str(exc), "errno": exc.errno}
print(json.dumps(result))
"""


def _record(state: str, reason: str = "", **evidence: Any) -> dict[str, Any]:
    record = {"state": state, "measured": state == "supported"}
    if reason:
        record["reason"] = reason
    record.update(evidence)
    return record


def measure() -> dict[str, Any]:
    """Run agent-isolation's sandbox shape and report what it guarantees."""

    repo, repo_result = _consumer_repo()
    if repo_result is not None:
        return _record(repo_result.state, repo_result.reason, **repo_result.evidence)

    assert repo is not None
    baseline, baseline_result = _real_argv(repo)
    if baseline_result is not None:
        return _record(baseline_result.state, baseline_result.reason, **baseline_result.evidence)
    assert baseline is not None

    bwrap = shutil_which("bwrap")
    if not bwrap:
        return _record("unsupported", "bwrap is not on this host", repo=str(repo))

    scratch = Path(os.environ.get("TMPDIR", "/tmp")) / f"poc-parity-{os.getpid()}"
    scratch.mkdir(parents=True, exist_ok=True)
    home = scratch / "home"
    home.mkdir(exist_ok=True)
    secret = home / "secret"
    secret.write_text("the real file")
    argv = [
        bwrap,
        "--unshare-user",
        "--die-with-parent",
        *baseline,
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        str(home),
        "--bind",
        str(secret),
        str(secret),
        "--",
        "/usr/bin/python3",
        "-I",
        "-c",
        _PROBE.replace("HOME", repr(str(home))).replace("SECRET", repr(str(secret))),
    ]
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    except FileNotFoundError as exc:
        return _record("failed", f"bwrap could not be executed: {exc}", repo=str(repo), argv=argv)
    except subprocess.TimeoutExpired as exc:
        return _record(
            "failed",
            f"parity probe timed out after {exc.timeout}s",
            repo=str(repo),
            argv=argv,
            stdout=(exc.stdout or "")[-4000:],
            stderr=(exc.stderr or "")[-4000:],
        )
    except OSError as exc:
        return _record("failed", f"parity probe could not be run: {exc}", repo=str(repo), argv=argv)

    if done.returncode != 0:
        return _record(
            "failed",
            "bwrap parity probe exited non-zero",
            repo=str(repo),
            returncode=done.returncode,
            stdout=done.stdout[-4000:],
            stderr=done.stderr[-4000:],
            argv=argv,
            baseline_argv=baseline,
        )
    try:
        observed = json.loads(done.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError) as exc:
        return _record(
            "failed",
            f"parity probe output is not JSON: {exc}",
            repo=str(repo),
            stdout=done.stdout[-4000:],
            stderr=done.stderr[-4000:],
            argv=argv,
            baseline_argv=baseline,
        )
    if not isinstance(observed, dict):
        return _record(
            "failed",
            "parity probe output is not a JSON object",
            repo=str(repo),
            value=observed,
            baseline_argv=baseline,
        )

    # Host namespace inodes are the comparison baseline for "no unexpected
    # extra namespaces" claims.
    host_namespaces = {}
    for name in ("pid", "net", "ipc", "uts", "mnt", "user", "cgroup"):
        try:
            host_namespaces[name] = os.readlink(f"/proc/self/ns/{name}")
        except OSError as exc:
            host_namespaces[name] = {"error": str(exc), "errno": exc.errno}

    observed.update(
        {
            "state": "supported",
            "measured": True,
            "repo": str(repo),
            "baseline_argv": baseline,
            "argv": argv,
            "host_namespaces": host_namespaces,
        }
    )
    return observed


def shutil_which(name: str) -> str | None:
    import shutil

    return shutil.which(name)
