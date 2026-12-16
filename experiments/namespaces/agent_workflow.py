"""The real agent workflow of the pinned consumer, as this host can run it.

WHAT THIS IS: the sandbox the pinned `agent-isolation` REALLY builds - its
own `namespace_argv`, read out of the pinned checkout - with a command
running inside it.  The command is the shape of an agent's work: it writes a
file, reads it back, spawns a child, waits for it and reports.

WHAT THIS IS NOT: the whole launch.  The transition to the agent's account,
the sudo rule, the agent's own systemd manager and the scope belong to a
host that is provisioned with root and an `agent` account; this experiment
runs the part that is the CONSUMER'S OWN SANDBOX, and says so instead of
pretending the rest was measured.

The sandbox needs a git worktree: the consumer mounts a tree only when the
ACL layer would authorize it, and a plain directory is not one.  The scratch
is therefore a worktree, exactly as the parity measurement builds it.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import parity
import syscall_surface

#: The command that runs inside the consumer's sandbox.  It is the shape of an
#: agent's work, and it is deliberately small: the syscall policy is about
#: WHAT a workflow needs, and a workflow that does everything measures
#: everything.
WORKLOAD = r"""
import json, os, sys

marker = sys.argv[1]
work = os.path.join(os.path.dirname(marker), "work.txt")
with open(marker, "w") as handle:
    handle.write(str(os.getpid()))
with open(work, "w") as handle:
    handle.write("the work")
with open(work) as handle:
    text = handle.read()
pid = os.fork()
if pid == 0:
    os.execv("/usr/bin/true", ["/usr/bin/true"])
_, status = os.waitpid(pid, 0)
answer = {"pid": os.getpid(), "text": text, "status": status, "uid": os.getuid()}
# The answers are CHECKED, and that is the point: a denied syscall does not
# always STOP the work, it sometimes makes it WRONG - a pid of -1, a uid of
# -1, a file that came back empty.  A workflow that does not check its
# answers cannot tell a broken syscall from a working one, and a policy
# would look least-privilege while the agent is being lied to.
problems = []
if not isinstance(answer["pid"], int) or answer["pid"] <= 0:
    problems.append("the pid is not a pid")
if not isinstance(answer["uid"], int) or answer["uid"] < 0:
    problems.append("the uid is not a uid")
if answer["text"] != "the work":
    problems.append("the file did not come back")
if answer["status"] != 0:
    problems.append("the child did not succeed")
print(json.dumps({"answer": answer, "problems": problems}))
raise SystemExit(1 if problems else 0)
"""

#: The probe that asks the kernel about the syscalls the policy forbids.  It
#: reports the errno of every call, so a refusal can be compared with the
#: answer the SAME call gives without the policy: a call the kernel already
#: refused proves nothing about the policy.
PROBE = r"""
import ctypes, errno, json, os, sys

marker = sys.argv[1]
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.restype = ctypes.c_long
libc.socket.restype = ctypes.c_int
libc.uname.restype = ctypes.c_int
libc.gethostname.restype = ctypes.c_int
libc.sysinfo.restype = ctypes.c_int
libc.personality.restype = ctypes.c_long
libc.getrlimit.restype = ctypes.c_int
libc.chroot.restype = ctypes.c_int
libc.mount.restype = ctypes.c_int
libc.unshare.restype = ctypes.c_int
libc.setuid.restype = ctypes.c_int

buffer = ctypes.create_string_buffer(4096)
limit = ctypes.create_string_buffer(64)


def call(name, function):
    ctypes.set_errno(0)
    try:
        rc = function()
    except OSError as exc:
        rc = -1
        ctypes.set_errno(exc.errno)
    error = ctypes.get_errno()
    return {
        "rc": rc,
        "errno": error,
        "errno_name": errno.errorcode.get(error, "?"),
    }


result = {
    "uname": call("uname", lambda: libc.uname(buffer)),
    "gethostname": call("gethostname", lambda: libc.gethostname(buffer, 256)),
    "sysinfo": call("sysinfo", lambda: libc.sysinfo(buffer)),
    "ptrace": call("ptrace", lambda: libc.ptrace(0, 0, 0, 0)),
    "socket": call("socket", lambda: libc.socket(2, 1, 0)),
    "personality": call("personality", lambda: libc.personality(0xFFFFFFFF)),
    "getrlimit": call("getrlimit", lambda: libc.getrlimit(7, limit)),
    "chroot": call("chroot", lambda: libc.chroot(b"/")),
    "mount": call("mount", lambda: libc.mount(b"none", b"/tmp", b"tmpfs", 0, None)),
    "unshare": call("unshare", lambda: libc.unshare(0x00020000)),
    "setuid": call("setuid", lambda: libc.setuid(0)),
}
with open(marker, "w") as handle:
    handle.write(str(os.getpid()))
print(json.dumps(result))
"""

#: The calls the probe makes, and what each one is FOR.  A call that would
#: SUCCEED without the policy proves the policy's refusal: the errno changed
#: from something else to `EPERM`.  A call the kernel already refused proves
#: nothing about the policy, and the record says so.
PROBE_CALLS: dict[str, str] = {
    "uname": "the host's identity: an agent has no business asking for it",
    "gethostname": "the host's name: an agent has no business asking for it",
    "sysinfo": "the host's memory and uptime",
    "ptrace": "reading another process's memory",
    "socket": "a network socket: the network policy is not this filter's job",
    "personality": "the execution domain of the process",
    "getrlimit": "the limits of the process",
    "chroot": "a new root for the process",
    "mount": "a new mount: the sandbox's own business, not the agent's",
    "unshare": "a new namespace: the sandbox's own business, not the agent's",
    "setuid": "a new identity",
}


class Scratch:
    """The worktree the consumer's sandbox mounts, and its removal."""

    def __init__(self) -> None:
        self.directory = Path(tempfile.mkdtemp(prefix="poc-workflow-"))
        self.dev_home = self.directory / "dev-home"
        self.tree = self.directory / "project"
        self.agent_home = self.directory / "agent-home"
        self.read_only = self.directory / "readonly"
        for path in (self.dev_home, self.tree, self.agent_home, self.read_only):
            path.mkdir()
        (self.read_only / "secret").write_text("read-only resource")
        (self.tree / "secret").write_text("the real file")
        done = subprocess.run(
            ["git", "-C", str(self.tree), "init", "-q"], capture_output=True, text=True, timeout=30
        )
        if done.returncode != 0:
            raise RuntimeError(f"the workflow worktree could not be created: {done.stderr}")

    @property
    def marker(self) -> Path:
        return self.tree / "marker"

    def close(self) -> str:
        import linux

        return linux.remove_tree(self.directory)


#: The consumer's contract, read ONCE per checkout.  Reading it costs a
#: `uv run` in the consumer's own environment, and the measurement runs the
#: sandbox many times - one per denied syscall - so the argv is cached.
_CONTRACTS: dict[str, dict[str, Any]] = {}


def sandbox_argv(
    repo: Path, scratch: Scratch, command: list[str]
) -> tuple[list[str], dict[str, Any]]:
    """The consumer's real sandbox argv, with `command` inside it."""

    key = str(repo) + "|" + str(scratch.directory)
    contract = _CONTRACTS.get(key)
    if contract is None:
        read, failure = parity._real_argv(
            repo, scratch.dev_home, scratch.tree, scratch.agent_home, scratch.read_only
        )
        if failure is not None:
            raise RuntimeError(
                f"the consumer's sandbox could not be read: {failure.record().get('reason')}"
            )
        assert read is not None
        contract = read
        _CONTRACTS[key] = contract
    argv = [contract["bwrap"], *contract["argv"], "--", *command]
    return argv, contract


def run(
    argv: list[str], *, timeout: float = 60.0, pass_fds: tuple[int, ...] = ()
) -> dict[str, Any]:
    """Run the sandbox and report what came out of it."""

    try:
        done = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            pass_fds=pass_fds,
        )
    except subprocess.TimeoutExpired as exc:
        return {
            "returncode": None,
            "timed_out": True,
            "stdout": (exc.stdout or "")[-4000:],
            "stderr": (exc.stderr or "")[-4000:],
        }
    return {
        "returncode": done.returncode,
        "timed_out": False,
        "stdout": done.stdout,
        "stderr": done.stderr[-4000:],
    }


def workload_command(scratch: Scratch) -> list[str]:
    return ["/usr/bin/python3", "-I", "-c", WORKLOAD, str(scratch.marker)]


def probe_command(scratch: Scratch) -> list[str]:
    return ["/usr/bin/python3", "-I", "-c", PROBE, str(scratch.marker)]


def workload_result(done: dict[str, Any]) -> dict[str, Any] | None:
    """What the workload reported, or None when it reported nothing."""

    text = (done.get("stdout") or "").strip()
    if not text:
        return None
    try:
        value = json.loads(text.splitlines()[-1])
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def measure_surface(argv: list[str], scratch: Scratch, *, timeout: float = 60.0) -> dict[str, Any]:
    """The syscalls the WORKLOAD made, measured with ptrace.

    The sandbox builds itself with syscalls of its own (`mount`, `unshare`,
    `pivot_root`), and those happen BEFORE the policy is installed: the
    policy applies to the command, and the surface of the policy is the
    surface of the command.  So the surface is what the workload's process
    did AFTER its last `execve` - the exec the sandbox made to run the
    command - and the same for every process the command spawned.

    A SURFACE IS MEASURED OR IT IS NOT.  A trace that timed out, a tracer
    that failed, a tracee that was not reaped, a workload that left no
    marker, a process tree that was not walked completely - none of them is
    a surface, and none of them may become the basis of an allow list: the
    record says what did not happen, and the caller refuses to classify it.
    """

    trace = syscall_surface.trace(argv, timeout=timeout)
    if not trace.get("available"):
        return {
            "measured": False,
            "kind": "unavailable",
            "reason": (
                f"the syscall surface could not be measured on this host: {trace.get('error')}"
            ),
            "trace": _small(trace),
        }
    if trace.get("timed_out"):
        return {
            "measured": False,
            "kind": "incomplete",
            "reason": "the syscall trace did not finish in time",
            "trace": _small(trace),
        }
    if not trace.get("measured"):
        return {
            "measured": False,
            "kind": "incomplete",
            "reason": trace.get("error") or "the syscall trace did not complete",
            "trace": _small(trace),
        }
    cleanup = trace.get("cleanup") or {}
    if cleanup.get("leftover") or cleanup.get("error"):
        return {
            "measured": False,
            "kind": "incomplete",
            "reason": "the tracer did not clean up after itself: "
            + (cleanup.get("error") or f"the tracees {cleanup.get('leftover')} were left"),
            "trace": _small(trace),
        }
    marker = scratch.marker
    if not marker.exists():
        return {
            "measured": False,
            "kind": "incomplete",
            "reason": "the workload wrote no marker",
            "trace": _small(trace),
        }
    try:
        root = int(marker.read_text().strip())
    except ValueError:
        return {
            "measured": False,
            "kind": "incomplete",
            "reason": "the marker is not a pid",
            "trace": _small(trace),
        }
    seen = set(trace.get("seen") or [])
    if root not in seen:
        return {
            "measured": False,
            "kind": "incomplete",
            "reason": "the workload was not among the traced processes",
            "trace": _small(trace),
        }
    subtree = _subtree(trace, root)
    missing = sorted(subtree - seen)
    if missing:
        return {
            "measured": False,
            "kind": "incomplete",
            "reason": f"the process tree of the workload was not walked completely: {missing}",
            "trace": _small(trace),
        }
    names: dict[str, int] = {}
    for pid, sequence in trace["sequences"].items():
        if pid == root:
            # The sandbox built itself with syscalls of its own, and the
            # policy is installed AFTER that build and BEFORE the exec of
            # the command: so the surface of the policy starts at the exec
            # the sandbox made to run the command.
            selected = _from_the_first_exec(sequence)
        elif _descends_from(trace, pid, root):
            # A process the command spawned: everything it did is the
            # command's work, the exec it made included.
            selected = sequence
        else:
            continue
        for name in selected:
            names[name] = names.get(name, 0) + 1
    return {
        "measured": True,
        "kind": "",
        "root": root,
        "names": names,
        "timed_out": trace["timed_out"],
        "trace": _small(trace),
    }


def _from_the_first_exec(sequence: list[str]) -> list[str]:
    for index, name in enumerate(sequence):
        if name == "execve":
            return sequence[index:]
    return sequence


def _descends_from(trace: dict[str, Any], pid: int, root: int) -> bool:
    return pid in _subtree(trace, root)


def _subtree(trace: dict[str, Any], root: int) -> set[int]:
    """The workload and every process it spawned."""

    children = trace["children"]
    seen = {root}
    changed = True
    while changed:
        changed = False
        for parent, kids in children.items():
            if int(parent) in seen and not seen.intersection(kids):
                seen.update(kids)
                changed = True
    return seen


def _small(trace: dict[str, Any]) -> dict[str, Any]:
    return {
        "timed_out": trace["timed_out"],
        "measured": trace.get("measured"),
        "error": trace.get("error", ""),
        "pids": sorted(trace["syscalls"]),
        "seen": sorted(trace.get("seen") or []),
        "children": trace["children"],
        "cleanup": trace.get("cleanup", {}),
    }
