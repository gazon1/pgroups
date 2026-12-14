"""Parity with the Bubblewrap sandbox agent-isolation really builds.

This measures the consumer's real argv and observed sandbox behaviour. It
does not hardcode a user path and it does not turn missing measurements
into success.

Environment:
  AGENT_ISOLATION_REPO  Path to an agent-isolation checkout. Required in
                        required CI mode. In local mode, absence yields
                        a not-tested result.
  NAMESPACE_PARITY_REQUIRED=1  Missing consumer, wrong ref, missing
                        Bubblewrap or failed measurement is a failure.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

from results import Result, failed, is_parity_required, missing_prerequisite, unsupported

# The consumer ref this experiment pins. It is the same ref the repository's
# compatibility matrix measures against (docs/compatibility-matrix.md), so
# parity is never measured against whatever checkout happens to be nearby
# when a different ref was asked for. Set AGENT_ISOLATION_REF to override
# deliberately -- and say so in the record.
PINNED_REF = "61773d3fa53cb4159c1016f9064cc9757e1dd7f4"


def _consumer_repo() -> tuple[Path | None, Result | None]:
    raw = os.environ.get("AGENT_ISOLATION_REPO")
    if raw:
        repo = Path(raw)
        if not (repo / "src" / "agent_isolation").is_dir():
            result = failed(
                f"AGENT_ISOLATION_REPO does not contain src/agent_isolation: {repo}",
                repo=str(repo),
            )
            return None, result
        expected = os.environ.get("AGENT_ISOLATION_REF", PINNED_REF)
        head = _git_head(repo)
        if head is None:
            return None, failed(
                f"AGENT_ISOLATION_REPO is not a git checkout whose ref can be verified: {repo}",
                repo=str(repo),
                pinned_ref=expected,
            )
        if expected and not head.startswith(expected) and not expected.startswith(head):
            return None, failed(
                f"AGENT_ISOLATION_REPO is at {head}, not the pinned ref {expected}",
                repo=str(repo),
                head=head,
                pinned_ref=expected,
            )
        return repo, None
    return None, missing_prerequisite(
        "agent-isolation consumer was not provided; set AGENT_ISOLATION_REPO to measure parity",
        required=is_parity_required(),
    )


def _git_head(repo: Path) -> str | None:
    try:
        done = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None
    if done.returncode != 0:
        return None
    return done.stdout.strip() or None


def _real_argv(
    repo: Path, dev_home: Path, tree: Path, agent_home: Path, read_only: Path
) -> tuple[dict[str, Any] | None, Result | None]:
    script = (
        "import json\n"
        "from pathlib import Path\n"
        "from agent_isolation.config import Config\n"
        "from agent_isolation.policy import ExecutionPlan\n"
        "from agent_isolation.namespace import (\n"
        "    BWRAP, MECHANISM, namespace_argv, unavailable_reason,\n"
        ")\n"
        f"dev_home = Path({str(dev_home)!r})\n"
        f"tree = Path({str(tree)!r})\n"
        f"agent_home = Path({str(agent_home)!r})\n"
        f"read_only = Path({str(read_only)!r})\n"
        "cfg = Config(dev_name='poc-dev', dev_home=dev_home)\n"
        "plan = ExecutionPlan(read_write_paths=(tree,), read_only_paths=(read_only,))\n"
        "argv = namespace_argv(cfg, plan, agent_home, {}, cwd=tree)\n"
        "print(json.dumps({'mechanism': MECHANISM, 'bwrap': BWRAP, "
        "'reason': unavailable_reason(), 'argv': argv}))\n"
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
            f"reading agent-isolation namespace contract timed out after {exc.timeout}s",
            repo=str(repo),
            stdout=(exc.stdout or "")[-4000:],
            stderr=(exc.stderr or "")[-4000:],
        )
    except OSError as exc:
        return None, failed(f"could not run agent-isolation parity probe: {exc}", repo=str(repo))

    if done.returncode != 0:
        return None, failed(
            "agent-isolation namespace contract could not be read",
            repo=str(repo),
            returncode=done.returncode,
            stdout=done.stdout[-4000:],
            stderr=done.stderr[-4000:],
        )
    try:
        contract = json.loads(done.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError) as exc:
        return None, failed(
            f"agent-isolation namespace contract output is not JSON: {exc}",
            repo=str(repo),
            stdout=done.stdout[-4000:],
            stderr=done.stderr[-4000:],
        )
    if not isinstance(contract, dict):
        return None, failed(
            "agent-isolation namespace contract is not a JSON object",
            repo=str(repo),
            value=contract,
        )
    bwrap = contract.get("bwrap")
    if not isinstance(bwrap, str) or not os.access(bwrap, os.X_OK):
        return None, missing_prerequisite(
            f"agent-isolation Bubblewrap binary is not executable: {bwrap!r}",
            required=is_parity_required(),
            repo=str(repo),
            bwrap=bwrap,
        )
    reason = contract.get("reason")
    if reason:
        return None, unsupported(str(reason), repo=str(repo))
    argv = contract.get("argv")
    if not isinstance(argv, list) or not all(isinstance(item, str) for item in argv):
        return None, failed(
            "agent-isolation namespace_argv did not return a list[str]",
            repo=str(repo),
            value=argv,
        )
    contract["argv"] = argv
    return contract, None


_PROBE = r"""
import errno, json, os

result = {}
result["fds"] = {}
result["fd_vanished"] = []
result["fd_errors"] = {}
result["fd_skipped"] = 0
names = sorted(os.listdir("/proc/self/fd"))
for name in names:
    try:
        target = os.readlink(f"/proc/self/fd/{name}")
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            # The descriptor was closed between the listing and the read: a
            # race of the INVENTORY, not a broken contract.
            result["fd_vanished"].append(name)
            continue
        result["fd_errors"][name] = {"error": str(exc), "errno": exc.errno}
        result["fds"][name] = {"error": str(exc), "errno": exc.errno}
        continue
    if target.startswith("/proc/") and target.endswith("/fd"):
        result["fd_skipped"] += 1
        continue
    result["fds"][name] = target
result["fd_inventory"] = {
    "listed": len(names),
    # Every listed descriptor is counted EXACTLY once: a descriptor whose
    # read failed is in `fds` (it exists) and in `fd_errors` (its target is
    # unknown), so it is not counted twice here.
    "classified": (len(result["fds"]) + len(result["fd_vanished"])
                   + result["fd_skipped"]),
    "complete": not result["fd_errors"],
    "errors": result["fd_errors"],
    "vanished": result["fd_vanished"],
}
result["unexpected_fds"] = {
    name: target for name, target in result["fds"].items() if name not in {"0", "1", "2"}
}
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
# 3. The developer's home is a tmpfs, while the declared project tree is
#    bound later from its original path by the real consumer argv.
result["home_is_tmpfs"] = os.path.ismount(__DEV_HOME__)
try:
    open(__DEV_SECRET__, encoding="utf-8").read()
except OSError as exc:
    result["dev_home_secret_errno"] = exc.errno
else:
    result["dev_home_secret_errno"] = None
try:
    result["project_file"] = open(__PROJECT_SECRET__, encoding="utf-8").read()
except OSError as exc:
    result["project_file"] = f"refused {exc.errno}: {exc.strerror}"
try:
    with open(os.path.join(__PROJECT_TREE__, "parity-write"), "w") as handle:
        handle.write("writable")
except OSError as exc:
    result["project_write_errno"] = exc.errno
else:
    result["project_write_errno"] = None
    os.unlink(os.path.join(__PROJECT_TREE__, "parity-write"))
try:
    result["readonly_file"] = open(__READONLY_SECRET__, encoding="utf-8").read()
except OSError as exc:
    result["readonly_read_errno"] = exc.errno
else:
    result["readonly_read_errno"] = None
try:
    with open(os.path.join(__READONLY_TREE__, "parity-write"), "w") as handle:
        handle.write("must-fail")
except OSError as exc:
    result["readonly_write_errno"] = exc.errno
else:
    result["readonly_write_errno"] = None
    os.unlink(os.path.join(__READONLY_TREE__, "parity-write"))
# 4. Symlink resolution inside the sandbox.
os.symlink("usr", "/poc-link") if not os.path.lexists("/poc-link") else None
result["link_reads_as"] = os.readlink("/poc-link")
result["link_resolves"] = os.path.realpath("/poc-link")
# 5. Propagation of the sandbox's root.
rows = [line.split() for line in open("/proc/self/mountinfo")]
roots = [row for row in rows if row[4] == "/"]
result["root_propagation"] = [
    field
    for root in roots
    for field in root[6:root.index("-")]
    if field.split(":")[0] in ("shared", "master", "propagate_from")
]
# 6. Namespaces agent-isolation does not unshare keep the host's inode.
result["ns"] = {}
for name in ("user", "mnt", "pid", "net", "ipc", "uts", "cgroup"):
    try:
        result["ns"][name] = os.readlink(f"/proc/self/ns/{name}")
    except OSError as exc:
        result["ns"][name] = {"error": str(exc), "errno": exc.errno}
print(json.dumps(result))
"""


def _record(state: str, reason: str = "", **evidence: Any) -> dict[str, Any]:
    record = {
        "capability": "consumer-parity",
        "state": state,
        "measured": state == "supported",
    }
    if reason:
        record["reason"] = reason
    record.update(evidence)
    return record


def _record_from_result(result: Result, **evidence: Any) -> dict[str, Any]:
    record = result.record()
    record["capability"] = "consumer-parity"
    record["measured"] = result.state == "supported"
    record.update(evidence)
    return record


def measure() -> dict[str, Any]:
    """Run agent-isolation's sandbox shape and report what it guarantees."""

    repo, repo_result = _consumer_repo()
    if repo_result is not None:
        return _record_from_result(repo_result)

    assert repo is not None
    import tempfile

    import linux

    # An isolated, uniquely-named scratch that is removed whatever happens:
    # a fixed name under /tmp would collide with a parallel run and leak
    # on every failure path.
    scratch = Path(tempfile.mkdtemp(prefix="poc-parity-"))
    try:
        result = _measure_scratch(repo, scratch)
    except Exception as exc:
        result = _record("failed", f"parity measurement crashed: {exc!r}", repo=str(repo))
    finally:
        cleanup_error = linux.remove_tree(scratch)
    if cleanup_error:
        if result.get("state") == "supported":
            result["state"] = "failed"
            result["measured"] = False
            result["reason"] = cleanup_error
        else:
            result["cleanup_error"] = cleanup_error
    return result


def _measure_scratch(repo: Path, scratch: Path) -> dict[str, Any]:
    dev_home = scratch / "dev-home"
    tree = scratch / "project"
    agent_home = scratch / "agent-home"
    read_only = scratch / "readonly"
    tree.mkdir()
    agent_home.mkdir()
    dev_home.mkdir()
    read_only.mkdir()
    (dev_home / "secret").write_text("hidden developer home")
    (read_only / "secret").write_text("read-only resource")
    try:
        done = subprocess.run(
            ["git", "-C", str(tree), "init", "-q"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _record("failed", f"could not create parity worktree: {exc}", repo=str(repo))
    if done.returncode != 0:
        return _record(
            "failed",
            "could not create parity worktree",
            repo=str(repo),
            stderr=done.stderr.strip(),
        )
    secret = tree / "secret"
    secret.write_text("the real file")

    contract, contract_result = _real_argv(repo, dev_home, tree, agent_home, read_only)
    if contract_result is not None:
        return _record_from_result(contract_result, repo=str(repo))
    assert contract is not None
    bwrap = contract["bwrap"]
    assert isinstance(bwrap, str)
    python = _sandbox_python()
    if python is None:
        return _record_from_result(
            missing_prerequisite(
                "no Python interpreter is visible in the consumer runtime baseline",
                required=is_parity_required(),
                repo=str(repo),
            )
        )
    baseline = contract["argv"]
    argv = [
        bwrap,
        *baseline,
        "--",
        python,
        "-I",
        "-c",
        _PROBE.replace("__DEV_HOME__", repr(str(dev_home)))
        .replace("__DEV_SECRET__", repr(str(dev_home / "secret")))
        .replace("__PROJECT_TREE__", repr(str(tree)))
        .replace("__PROJECT_SECRET__", repr(str(secret)))
        .replace("__READONLY_TREE__", repr(str(read_only)))
        .replace("__READONLY_SECRET__", repr(str(read_only / "secret"))),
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
            consumer_argv=baseline,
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
            consumer_argv=baseline,
        )
    if not isinstance(observed, dict):
        return _record(
            "failed",
            "parity probe output is not a JSON object",
            repo=str(repo),
            value=observed,
            consumer_argv=baseline,
        )

    # An incomplete descriptor inventory cannot prove anything about the
    # descriptors it did not read: it is a failed measurement and not a
    # supported one.
    inventory = observed.get("fd_inventory")
    if not isinstance(inventory, dict) or not inventory.get("complete"):
        return _record(
            "failed",
            "the descriptor inventory of the sandbox was not read completely",
            repo=str(repo),
            consumer_argv=baseline,
            fd_inventory=inventory,
        )
    listed = inventory.get("listed")
    classified = inventory.get("classified")
    if not isinstance(listed, int) or not isinstance(classified, int) or listed != classified:
        # Not every listed descriptor was classified: the inventory is
        # incomplete, and an incomplete inventory is not a `supported` one.
        return _record(
            "failed",
            f"not every listed descriptor was classified: {listed} listed, {classified} classified",
            repo=str(repo),
            consumer_argv=baseline,
            fd_inventory=inventory,
        )

    host_namespaces = {}
    for name in ("pid", "net", "ipc", "uts", "mnt", "user", "cgroup"):
        try:
            host_namespaces[name] = os.readlink(f"/proc/self/ns/{name}")
        except OSError as exc:
            host_namespaces[name] = {"error": str(exc), "errno": exc.errno}

    observed.update(
        {
            "capability": "consumer-parity",
            "state": "supported",
            "measured": True,
            "repo": str(repo),
            "repo_head": _git_head(repo),
            "pinned_ref": os.environ.get("AGENT_ISOLATION_REF", PINNED_REF),
            "consumer_mechanism": contract.get("mechanism"),
            "consumer_bwrap": bwrap,
            "consumer_argv": baseline,
            "argv": argv,
            "host_namespaces": host_namespaces,
        }
    )
    return observed


def _sandbox_python() -> str | None:
    """A Python interpreter visible through the consumer's /usr bind."""

    import shutil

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
    return None
