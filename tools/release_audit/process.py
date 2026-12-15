"""A bounded command run: the process, and no process left behind.

THE LIMIT IS A LIMIT: a command that runs past its time is stopped, and
the whole process group that belongs to it is stopped with it. A direct
child that is killed and a grandchild that keeps running is not a
timeout - it is a leak.

THE DIRECT CHILD IS REAPED: the result is read only after the process is
gone, and a timeout never leaves a zombie behind. The output is bounded:
the audit needs the end of a failure, and not the whole of a chatty run.

THE COMMAND IS RUN AS IT IS: the environment and the working directory
are the caller's to decide, and this module adds no shell and no
interpretation of its own.
"""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
from pathlib import Path

# The time given to a stopped process group to leave after SIGTERM before
# it is stopped by force. A process that ignores SIGTERM is still stopped.
GRACE = 2.0


class RunError(Exception):
    """The command could not be started."""


class RunTimeout(Exception):
    """The command ran past its limit and was stopped."""


def _signal_group(pid: int, sig: signal.Signals) -> None:
    """Signal the whole process group of that process, when it is there."""
    try:
        os.killpg(pid, sig)
    except ProcessLookupError:
        return
    except PermissionError:
        # The group is there but cannot be signalled; the direct process may
        # still be reaped below and the caller gets a controlled result.
        try:
            os.kill(pid, sig)
        except OSError:
            return
    except OSError:
        return


def _reap(process: subprocess.Popen[str], timeout: float) -> bool:
    """Reap the direct child within the limit. True when it is gone."""
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        return False
    return True


def _close_pipes(process: subprocess.Popen[str]) -> None:
    for pipe in (process.stdout, process.stderr):
        if pipe is None:
            continue
        with contextlib.suppress(OSError):
            pipe.close()


def run(
    command: list[str] | tuple[str, ...],
    *,
    cwd: Path,
    timeout: float,
    env: dict[str, str] | None = None,
    limit: int,
) -> tuple[int, str]:
    """Run a command to completion or stop its whole process group.

    Returns (exit_code, output_tail). Raises RunTimeout when the limit is
    reached, after the process group has been stopped and the direct child
    reaped. Raises RunError when the command cannot be started.
    """
    try:
        process = subprocess.Popen(
            list(command),
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
    except FileNotFoundError as error:
        raise RunError(f"{command[0]} is not there") from error
    except OSError as error:
        raise RunError(f"{command[0]} could not be started: {error}") from error

    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        # Stop the whole group, not only the direct child. The direct child
        # is reaped after the group is signalled. Output is not drained after
        # timeout: the caller reports a fixed timeout message, and draining
        # could wait on a descendant that keeps a pipe open.
        pgid = process.pid
        _signal_group(pgid, signal.SIGTERM)
        gone = _reap(process, GRACE)
        # Escalate even when the direct child is already gone: a descendant
        # may have ignored SIGTERM and would otherwise leak.
        _signal_group(pgid, signal.SIGKILL)
        if not gone:
            _reap(process, GRACE)
        _close_pipes(process)
        if process.poll() is None:
            # Last bounded attempt; the direct child must be reaped.
            _reap(process, GRACE)
            _close_pipes(process)
        raise RunTimeout(str(command[0])) from None

    output = ((stdout or "") + (stderr or ""))[-limit:]
    return process.returncode if process.returncode is not None else 1, output
