"""Parity with the Bubblewrap sandbox `agent-isolation` really builds (#8, 1.3).

The experiment measures *a* bwrap run; this module measures the run the
consumer makes.  It does not transcribe the flags by hand - it asks
`agent_isolation.namespace` for them - so a change of the consumer's argv is a
change of what is measured, and the parity is real and not a copy that drifts.

What is checked, as OBSERVED BEHAVIOUR inside the sandbox and not as a set of
CLI arguments:

* filesystem visibility - the runtime baseline is there, and a path the
  operator never named is NOT;
* read-only mounts - a write to a `--ro-bind` fails with EROFS, and any other
  errno is not accepted as proof of read-only;
* bind mounts - a writable bind is writable, and the mount ORDER is the
  design: a `--tmpfs` over a directory does not erase a LATER `--bind` whose
  source is in the original root;
* symlink resolution - a symlink made in the sandbox resolves against the
  sandbox's tree;
* mount propagation - the sandbox's root does not propagate to the host;
* no unexpected extra namespaces - the PID and the network namespace keep the
  host's inode, because agent-isolation does not unshare them.

If `agent_isolation` is not importable, the parity is NOT measured and the
record says so - it is a limitation of the measurement, never a success.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import layers


def _real_argv() -> list[str] | None:
    """The runtime baseline from the consumer itself, or None if unavailable.

    The consumer is imported in ITS OWN environment (`uv run` in its repo),
    because it is not a dependency of this experiment and must not become
    one: this is a comparison with another project, not a coupling to it.
    """

    repo_env = os.environ.get("AGENT_ISOLATION_REPO")
    candidates = [Path(repo_env)] if repo_env else []
    candidates.append(Path("/home/max/agent-isolation"))
    repo = None
    for c in candidates:
        if c and (c / "src").is_dir():
            repo = c
            break
    if repo is None:
        return None
    script = (
        "import json;"
        "from agent_isolation import namespace;"
        "print(json.dumps(namespace.runtime_baseline()))"
    )
    try:
        done = subprocess.run(
            ["uv", "run", "python", "-c", script],
            cwd=repo,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode != 0:
        return None
    try:
        return json.loads(done.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return None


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
#    SOURCE was resolved in the original root, and the file is the REAL one.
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
# 6. The namespaces agent-isolation does NOT unshare keep the host's inode.
result["ns"] = {}
for name in ("pid", "net", "ipc", "uts"):
    try:
        result["ns"][name] = os.readlink(f"/proc/self/ns/{name}")
    except OSError:
        result["ns"][name] = None
print(json.dumps(result))
"""


def measure() -> dict:
    """Run agent-isolation's sandbox shape and report what it guarantees."""

    host = layers.detect()
    if not host.bwrap:
        return {"measured": False, "reason": "bwrap is not on this host"}
    baseline = _real_argv()
    if baseline is None:
        return {
            "measured": False,
            "reason": "agent_isolation is not importable in its repo: the real argv was not read",
        }
    # A scratch home that the sandbox hides behind a tmpfs, and a file under it
    # that is bound back LATER - the ordering rule of the consumer.
    scratch = Path(os.environ.get("TMPDIR", "/tmp")) / f"poc-parity-{os.getpid()}"
    scratch.mkdir(parents=True, exist_ok=True)
    home = scratch / "home"
    home.mkdir(exist_ok=True)
    secret = home / "secret"
    secret.write_text("the real file")
    argv = [
        host.bwrap,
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
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    if done.returncode != 0:
        return {
            "measured": False,
            "returncode": done.returncode,
            "stderr": done.stderr.strip(),
            "argv": argv,
        }
    try:
        observed = json.loads(done.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"measured": False, "stdout": done.stdout, "stderr": done.stderr.strip()}
    observed["measured"] = True
    observed["host_namespaces"] = host.namespaces
    observed["baseline_argv"] = baseline
    return observed
