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


# The states a watched process can be observed in.  Every one of them is a
# FACT about the observation, and only two of them prove that the process we
# were watching is gone.
GONE = "gone"
REUSED = "reused"
ALIVE = "alive"
ZOMBIE = "zombie"
UNKNOWN = "unknown"


def classify(expected: dict[str, Any], current: dict[str, Any]) -> str:
    """What one observation says about the process we are watching.

    `gone` is claimed ONLY when the observation proves it: the pid names no
    process at all, or the pid now names a process with a different start
    time (the original process is gone and its number was reused).  An
    unreadable `/proc` is `unknown` - it is not evidence of anything - and a
    zombie is `zombie`: the process terminated, but it was not reaped, so
    the corpse is still there.
    """

    if expected.get("starttime") is None:
        return UNKNOWN
    present = current.get("present")
    if present is None:
        return UNKNOWN
    if present is False:
        return GONE
    if not matches(expected, current):
        # The pid is there, but it is not the process we were watching: the
        # number was REUSED, so the original process is gone.
        return REUSED
    if str(current.get("state") or "") == "Z":
        return ZOMBIE
    return ALIVE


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
    """Wait, bounded, until the expected identity no longer names a process.

    The answer is a PROOF, and the proof is only what the observation
    supports:

    - the pid is not there: the process is gone;
    - the pid is there but with another start time: the number was reused and
      the original process is gone;
    - the pid is there with the same start time: the process is alive;
    - `/proc` could not be read: the state is UNKNOWN, and the wait goes on;
    - the identity carries no stable start time: nothing is proven at all.

    An unknown state is never reported as `gone`, and a timeout is never
    reported as success.  A zombie is a process that terminated but was not
    reaped: it is not `gone`, because the contract of a cleanup is a reaped
    child and not a corpse.
    """

    pid = identity.get("pid")
    starttime = identity.get("starttime")
    if not isinstance(pid, int) or pid <= 0 or starttime is None:
        return {
            "gone": False,
            "state": UNKNOWN,
            "samples": 0,
            "reason": "no stable host identity: the disappearance of the process is not proven",
        }
    deadline = time.monotonic() + timeout
    samples = 0
    current: dict[str, Any] = {}
    state = UNKNOWN
    while True:
        samples += 1
        current = snapshot(pid)
        state = classify(identity, current)
        if state == GONE:
            return {
                "gone": True,
                "state": GONE,
                "samples": samples,
                "last": current,
                "reason": "the pid names no process",
            }
        if state == REUSED:
            return {
                "gone": True,
                "state": REUSED,
                "samples": samples,
                "last": current,
                "reason": "the pid was reused: the original process is gone",
            }
        if time.monotonic() >= deadline:
            break
        time.sleep(0.05)
    reason = {
        ALIVE: "the process was still running when the deadline passed",
        ZOMBIE: "the process terminated but was not reaped",
        UNKNOWN: "the state of the process could not be read",
    }.get(state, "the process was not proven gone")
    return {
        "gone": False,
        "state": state,
        "samples": samples,
        "last": current,
        "reason": reason,
    }
