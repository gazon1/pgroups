"""Host-process identity and pidfd signalling shared by the experiment.

The expected identity is accepted only when it already carries a host PID and
start time.  The pidfd is opened BEFORE the final `/proc` verification, so the
process signalled through that descriptor is the process verified after the
open.  There is deliberately no fallback to `kill(pid)`.
"""

from __future__ import annotations

import os
import signal
import time
from pathlib import Path
from typing import Any


def snapshot(pid: int) -> dict[str, Any]:
    """Read the stable host identity and state of a process."""

    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except FileNotFoundError:
        return {"pid": pid, "present": False, "state": "gone"}
    except OSError as exc:
        return {"pid": pid, "present": None, "state": "unknown", "error": str(exc)}
    try:
        fields = stat.rsplit(")", 1)[1].split()
        return {
            "pid": pid,
            "present": True,
            "state": fields[0],
            "ppid": int(fields[1]),
            "sid": int(fields[3]),
            "starttime": fields[19],
        }
    except (IndexError, ValueError) as exc:
        return {"pid": pid, "present": None, "state": "unknown", "error": str(exc)}


def matches(expected: dict[str, Any], current: dict[str, Any]) -> bool:
    """Whether `/proc` still describes the expected process."""

    return (
        expected.get("pid") == current.get("pid")
        and expected.get("starttime") is not None
        and str(expected.get("starttime")) == str(current.get("starttime"))
        and current.get("present") is True
    )


def signal_verified(identity: dict[str, Any], signum: int) -> dict[str, Any]:
    """Signal only the process whose identity is verified after pidfd_open."""

    pid = identity.get("pid")
    starttime = identity.get("starttime")
    if not isinstance(pid, int) or pid <= 0 or starttime is None:
        return {"sent": False, "reason": "no stable host identity"}
    opener = getattr(os, "pidfd_open", None)
    if opener is None:
        return {"sent": False, "reason": "pidfd_open is unavailable"}
    try:
        fd = opener(pid)
    except OSError as exc:
        return {
            "sent": False,
            "errno": exc.errno,
            "reason": f"pidfd_open failed: {exc}",
        }
    try:
        current = snapshot(pid)
        if not matches(identity, current):
            return {
                "sent": False,
                "reason": "the pidfd was opened but the identity changed before signalling",
                "current": current,
            }
        sender = getattr(signal, "pidfd_send_signal", None)
        if sender is None:
            return {"sent": False, "pidfd": True, "reason": "pidfd_send_signal is unavailable"}
        sender(fd, signum)
        return {"sent": True, "pidfd": True, "signal": signum}
    except OSError as exc:
        return {
            "sent": False,
            "pidfd": True,
            "errno": exc.errno,
            "reason": f"pidfd_send_signal failed: {exc}",
        }
    finally:
        os.close(fd)


def wait_gone(identity: dict[str, Any], timeout: float) -> dict[str, Any]:
    """Wait, bounded, until the expected identity no longer names a process."""

    pid = identity.get("pid")
    if not isinstance(pid, int) or pid <= 0 or identity.get("starttime") is None:
        return {"gone": True, "samples": 0, "reason": "no stable host identity"}
    deadline = time.monotonic() + timeout
    samples = 0
    current: dict[str, Any] = {}
    while time.monotonic() < deadline:
        samples += 1
        current = snapshot(pid)
        if not matches(identity, current):
            return {"gone": True, "samples": samples, "last": current}
        time.sleep(0.05)
    return {"gone": False, "samples": samples, "last": current}
