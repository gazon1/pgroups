"""Bubblewrap backend adapter.

This module is the experiment's adapter for the selected namespace/mount
backend: Bubblewrap (`bwrap`). It does not implement namespaces itself.
It only builds argv, runs bwrap probes, and reports requested vs effective
capabilities from observed namespace inodes.

Production direction (per experiment conclusion): use Bubblewrap for
namespace/mount sandboxing, systemd+cgroup v2 from #14 for lifecycle, and
libseccomp for seccomp policy. This adapter exists so the experiment can
measure Bubblewrap's real behavior without claiming impossible guarantees.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from typing import Any

from results import failed, not_tested, supported

NAMESPACE_FLAGS = {
    "user": "--unshare-user",
    "mnt": "--unshare-mnt",  # not used directly by bwrap; mount is implicit
    "pid": "--unshare-pid",
    "net": "--unshare-net",
    "ipc": "--unshare-ipc",
    "uts": "--unshare-uts",
    "cgroup": "--unshare-cgroup",
}


@dataclass(frozen=True)
class NamespaceProfile:
    """Requested namespace capabilities.

    `requested` names namespaces the caller wants isolated. `effective` is
    always measured after launch; Bubblewrap may add namespaces (notably mount
    and sometimes user) that were not requested.
    """

    requested: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    def record(self) -> dict[str, Any]:
        return {"requested": list(self.requested), "notes": list(self.notes)}


def bwrap_path() -> str | None:
    return shutil.which("bwrap")


def build_argv(
    *,
    bwrap: str,
    profile: NamespaceProfile,
    command: list[str],
    bind_ro: list[tuple[str, str]] | None = None,
    bind_rw: list[tuple[str, str]] | None = None,
    tmpfs: list[str] | None = None,
    proc_path: str = "/proc",
    dev_path: str = "/dev",
    die_with_parent: bool = True,
) -> list[str]:
    """Build a bwrap argv. This does not promise mount namespace absence.

    Bubblewrap creates a mount namespace for filesystem construction even when
    mount isolation is not requested; the caller must record effective
    capabilities from observation.
    """
    argv: list[str] = [bwrap]
    if die_with_parent:
        argv.append("--die-with-parent")

    # Map requested namespace names to bwrap flags. Mount is intentionally not
    # exposed as a "toggle off" promise; bwrap owns mount setup.
    for ns in profile.requested:
        if ns == "mnt":
            # no explicit flag; mount namespace is created by bwrap anyway
            continue
        flag = NAMESPACE_FLAGS.get(ns)
        if flag:
            argv.append(flag)

    for src, dst in bind_ro or []:
        argv.extend(["--ro-bind", src, dst])
    for src, dst in bind_rw or []:
        argv.extend(["--bind", src, dst])
    for path in tmpfs or []:
        argv.extend(["--tmpfs", path])

    if proc_path:
        argv.extend(["--proc", proc_path])
    if dev_path:
        argv.extend(["--dev", dev_path])

    argv.append("--")
    argv.extend(command)
    return argv


def _read_ns(prefix: str = "/proc/self/ns") -> dict[str, str | dict[str, Any]]:
    out: dict[str, str | dict[str, Any]] = {}
    try:
        names = sorted(os.listdir(prefix))
    except OSError as exc:
        return {"_error": f"{exc.__class__.__name__}: {exc}"}
    for name in names:
        try:
            out[name] = os.readlink(f"{prefix}/{name}")
        except OSError as exc:
            out[name] = {"error": str(exc), "errno": exc.errno}
    return out


def observe_effective_capabilities(
    host_ns: dict[str, Any], sandbox_ns: dict[str, Any]
) -> dict[str, Any]:
    """Compare namespace inodes. Never treats unreadable values as unchanged."""

    def inode(value: Any) -> str | None:
        if not isinstance(value, str):
            return None
        return value.split(":", 1)[1] if ":" in value else value

    changed: dict[str, bool | None] = {}
    errors: dict[str, Any] = {}
    for name in ("user", "mnt", "pid", "net", "ipc", "uts", "cgroup"):
        h = host_ns.get(name)
        s = sandbox_ns.get(name)
        if not isinstance(h, str):
            changed[name] = None
            errors[f"host.{name}"] = h
            continue
        if not isinstance(s, str):
            changed[name] = None
            errors[f"sandbox.{name}"] = s
            continue
        changed[name] = inode(h) != inode(s)

    effective = [name for name, value in changed.items() if value is True]
    unknown = [name for name, value in changed.items() if value is None]
    return {"changed": changed, "effective": effective, "unknown": unknown, "errors": errors}


def run_probe(
    *,
    profile: NamespaceProfile,
    command: list[str],
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Run a command under bwrap and report requested/effective namespaces."""

    bwrap = bwrap_path()
    if not bwrap:
        return not_tested("bwrap is not installed").record()

    host_ns = _read_ns()
    if "_error" in host_ns:
        return failed("cannot read host namespaces", host_namespaces=host_ns).record()

    argv = build_argv(bwrap=bwrap, profile=profile, command=command)
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        return failed(
            f"bwrap probe timed out after {timeout}s",
            argv=argv,
            stdout=(exc.stdout or "")[-4000:],
            stderr=(exc.stderr or "")[-4000:],
        ).record()
    except OSError as exc:
        return failed(f"bwrap probe could not be started: {exc}", argv=argv).record()

    record: dict[str, Any] = {
        "requested": profile.record(),
        "argv": argv,
        "returncode": done.returncode,
        "stdout": done.stdout[-4000:],
        "stderr": done.stderr[-4000:],
        "host_namespaces": host_ns,
    }
    if done.returncode != 0:
        record.update(failed("bwrap probe exited non-zero").record())
        return record

    try:
        payload = json.loads(done.stdout.strip().splitlines()[-1])
    except Exception as exc:
        record.update(failed(f"bwrap probe output was not JSON: {exc}").record())
        return record

    sandbox_ns = payload.get("namespaces") if isinstance(payload, dict) else None
    if not isinstance(sandbox_ns, dict):
        record.update(failed("bwrap probe did not report namespaces").record())
        record["payload"] = payload
        return record

    caps = observe_effective_capabilities(host_ns, sandbox_ns)
    requested = set(profile.requested)
    # Mount namespace is an inherent bwrap implementation detail.
    allowed_implicit = {"mnt", "user"}
    undeclared = [n for n in caps["effective"] if n not in requested and n not in allowed_implicit]
    missing_requested = [n for n in requested if caps["changed"].get(n) is False]

    record["payload"] = payload
    record["capabilities"] = {
        **caps,
        "requested": list(profile.requested),
        "allowed_implicit": sorted(allowed_implicit),
        "undeclared_effective": undeclared,
        "missing_requested": missing_requested,
    }

    if caps["unknown"]:
        record.update(
            failed("namespace comparison had unreadable values", unknown=caps["unknown"]).record()
        )
        return record
    if missing_requested:
        record.update(
            failed(
                "requested namespaces were not effective", missing_requested=missing_requested
            ).record()
        )
        return record
    if undeclared:
        record.update(
            failed(
                "backend created undeclared namespaces", undeclared_effective=undeclared
            ).record()
        )
        return record

    record.update(
        supported("bwrap probe completed; requested/effective capabilities observed").record()
    )
    return record
