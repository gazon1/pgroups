"""Real PID callsite audit for the host-root lifecycle and namespace experiment.

This is not a declarative inventory. It scans source files for PID-bearing
operations and records the callsite, the operation, and the PID identity
class expected by that code path.

Identity classes:
- host: a kernel host PID (fork return on host side, cgroup.procs entry,
  /proc/<pid>, waitpid target, signal target, systemd/cgroup API argument).
- local: a namespace-local PID visible inside a PID namespace. It may be
  recorded as diagnostic text only.
- unknown: needs manual review.

The invariant: host-side APIs receive only host PIDs. A namespace-local PID
must never be passed to kill/signal/wait/waitid, /proc lookups used for
host control, systemd, or cgroup control APIs.
"""

from __future__ import annotations

import ast
import re
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

HOST_OPS = {
    "kill": "signal",
    "killpg": "signal",
    "waitpid": "wait",
    "waitid": "wait",
    "wait4": "wait",
    "pidfd_open": "pidfd",
    "pidfd_send_signal": "signal",
}


@dataclass(frozen=True)
class Callsite:
    path: str
    line: int
    operation: str
    snippet: str
    pid_identity: str
    note: str

    def record(self) -> dict[str, object]:
        return {
            "path": self.path,
            "line": self.line,
            "operation": self.operation,
            "snippet": self.snippet,
            "pid_identity": self.pid_identity,
            "note": self.note,
        }


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _classify(snippet: str, path: str) -> tuple[str, str]:
    lower = snippet.lower()
    if "nspid" in lower or "local_pid" in lower or "namespace-local" in lower:
        return "local", "namespace-local PID is visible here; it must remain diagnostic only"
    if "/proc/" in lower:
        return "host", "procfs path keyed by kernel PID"
    if "cgroup.procs" in lower or "cgroup" in path.lower():
        return "host", "cgroup membership uses host PIDs"
    if "systemctl" in lower or "systemd" in lower:
        return "host", "systemd interaction uses host PIDs"
    if "fork()" in lower or "os.fork" in lower:
        return "host", "fork return is the host PID as seen by the parent"
    return "host", "host-side control path; local PID would be ambiguous/unsafe"


def _iter_python_files(paths: Iterable[Path]) -> Iterable[Path]:
    for path in paths:
        if path.is_file() and path.suffix == ".py":
            yield path
        elif path.is_dir():
            for candidate in sorted(path.rglob("*.py")):
                if "__pycache__" in candidate.parts:
                    continue
                yield candidate


def audit_paths(paths: Iterable[Path], repo_root: Path | None = None) -> list[Callsite]:
    root = repo_root or Path.cwd()
    findings: list[Callsite] = []
    seen: set[tuple[str, int, str]] = set()

    for path in _iter_python_files(paths):
        text = _read(path)
        rel = str(path.relative_to(root)) if path.is_relative_to(root) else str(path)
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue

        lines = text.splitlines()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = None
            if isinstance(node.func, ast.Attribute):
                name = node.func.attr
            elif isinstance(node.func, ast.Name):
                name = node.func.id
            if name is None:
                continue

            op = None
            note_extra = ""
            if name in HOST_OPS:
                op = HOST_OPS[name]
            elif name == "run" and isinstance(node.func, ast.Attribute):
                # subprocess.run / _run(["kill" ...]) style not handled here; handled by regex pass.
                op = None
            if op is None:
                continue

            line = getattr(node, "lineno", 1)
            snippet = lines[line - 1].strip() if 0 < line <= len(lines) else name
            identity, note = _classify(snippet, rel)
            key = (rel, line, name)
            if key in seen:
                continue
            seen.add(key)
            findings.append(Callsite(rel, line, op, snippet, identity, note + note_extra))

        # Regex pass for /proc/<pid> formatting and systemctl/kill command strings.
        for i, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                # still scan comments? no
                pass
            for pattern, op, note in (
                (r"/proc/\{[^}]*pid", "procfs", "procfs path keyed by PID variable"),
                (r"/proc/\$\{?PID", "procfs", "procfs path keyed by PID variable"),
                (r"cgroup\.procs", "cgroup", "cgroup.procs contains host PIDs"),
                (
                    r"systemctl\s+(kill|stop|show|status)",
                    "systemd",
                    "systemd control path uses host PID/unit identity",
                ),
            ):
                if re.search(pattern, stripped):
                    # Avoid duplicating obvious AST call lines where possible.
                    key = (rel, i, op + ":" + pattern[:10])
                    if key in seen:
                        continue
                    # Pure string literals in tests are kept: the audit is evidence,
                    # not a verdict.
                    seen.add(key)
                    identity, base = _classify(stripped, rel)
                    findings.append(
                        Callsite(rel, i, op, stripped, identity, base + f"; matched {note}")
                    )

    return sorted(findings, key=lambda c: (c.path, c.line, c.operation, c.snippet))


def audit_repo(repo_root: Path) -> list[Callsite]:
    # Audit the real lifecycle and the namespace experiment; src/process_kit has
    # no PID namespace semantics but is scanned for host-side PID operations.
    targets = [
        repo_root / "experiments" / "host_root",
        repo_root / "experiments" / "namespaces",
        repo_root / "src" / "process_kit",
    ]
    existing = [t for t in targets if t.exists()]
    return audit_paths(existing, repo_root=repo_root)


def local_pid_violations(findings: Iterable[Callsite]) -> list[Callsite]:
    """Callsites where a local PID is used for a host-side control operation."""

    violations = []
    for item in findings:
        if item.pid_identity == "local" and item.operation in {
            "signal",
            "wait",
            "pidfd",
            "procfs",
            "systemd",
            "cgroup",
        }:
            violations.append(item)
    return violations


def render_markdown(findings: Iterable[Callsite]) -> str:
    rows = ["| file | line | op | pid identity | snippet |", "|---|---:|---|---|---|"]
    for item in findings:
        snippet = item.snippet.replace("|", "\\|")
        rows.append(
            f"| {item.path} | {item.line} | {item.operation} | {item.pid_identity} | `{snippet}` |"
        )
    return "\n".join(rows) + "\n"


if __name__ == "__main__":
    repo = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
    print(render_markdown(audit_repo(repo)), end="")
