"""A bounded command run: the process, and no process left behind.

THE LIMIT IS A LIMIT: a command that runs past its time is stopped, and
the whole process group that belongs to it is stopped with it. A direct
child that is killed and a grandchild that keeps running is not a
timeout - it is a leak.

THE DIRECT CHILD IS REAPED: the result is read only after the process is
gone, and a timeout never leaves a zombie behind. The output is bounded:
the audit needs the end of a failure, and not the whole of a chatty run.
The streams are drained while the command runs, but only a tail of each
is kept: a command that prints a lot is not a command that eats the
memory of the audit.

THE COMMAND IS RUN AS IT IS: the environment and the working directory
are the caller's to decide, and this module adds no shell and no
interpretation of its own.
"""

from __future__ import annotations

import codecs
import contextlib
import os
import selectors
import signal
import subprocess
import time
from pathlib import Path
from typing import IO, cast

# The time given to a stopped process group to leave after SIGTERM before
# it is stopped by force. A process that ignores SIGTERM is still stopped.
GRACE = 2.0

# How much is read from a pipe at once. The tail is trimmed after every
# read, so this is only a momentary over-read, not retained memory.
CHUNK = 65536


class RunError(Exception):
    """The command could not be started."""


class RunTimeout(Exception):
    """The command ran past its limit and was stopped."""


def _signal_group(pgid: int, sig: signal.Signals) -> None:
    """Signal the whole process group, when it is there."""
    try:
        os.killpg(pgid, sig)
    except ProcessLookupError:
        return
    except PermissionError:
        # The group is there but cannot be signalled; the direct process may
        # still be reaped below and the caller gets a controlled result.
        try:
            os.kill(pgid, sig)
        except OSError:
            return
    except OSError:
        return


def _child_exited(pid: int) -> bool:
    """Whether the direct child has exited, without reaping it.

    The child stays a zombie until it is reaped, so its pid (and the
    process group id that equals it) is not reused while this returns True.
    """
    if not hasattr(os, "waitid"):
        return False
    try:
        result = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        # Already reaped.
        return True
    except OSError:
        return False
    return result is not None


def _reap(process: subprocess.Popen[bytes], timeout: float) -> bool:
    """Reap the direct child within the limit. True when it is gone."""
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        return False
    return True


def _close_pipes(process: subprocess.Popen[bytes]) -> None:
    for pipe in (process.stdout, process.stderr):
        if pipe is None:
            continue
        with contextlib.suppress(OSError):
            pipe.close()


def _append_tail(tail: bytearray, chunk: bytes, limit: int) -> None:
    """Append *chunk* to *tail* and keep only the last *limit* bytes."""
    if not chunk:
        return
    if limit <= 0:
        tail.extend(chunk)
        return
    if len(chunk) >= limit:
        tail[:] = chunk[-limit:]
        return
    need = len(tail) + len(chunk) - limit
    if need > 0:
        del tail[:need]
    tail.extend(chunk)


def _drain(
    process: subprocess.Popen[bytes],
    *,
    deadline: float,
    limit: int,
) -> tuple[bool, bytearray, bytearray]:
    """Read both streams until EOF or the deadline.

    Returns (finished, out_tail, err_tail). Both streams are drained to
    EOF when the deadline is not reached, but only the last *limit* bytes
    of each are kept. Reading never stops because a buffer is full.
    """
    selector = selectors.DefaultSelector()
    tails: dict[IO[bytes], bytearray] = {}
    decoders: dict[IO[bytes], codecs.IncrementalDecoder] = {}
    pipes: set[IO[bytes]] = set()

    def register(pipe: IO[bytes] | None) -> None:
        if pipe is None:
            return
        with contextlib.suppress(OSError):
            os.set_blocking(pipe.fileno(), False)
        tails[pipe] = bytearray()
        decoders[pipe] = codecs.getincrementaldecoder("utf-8")("replace")
        selector.register(pipe, selectors.EVENT_READ)
        pipes.add(pipe)

    register(process.stdout)
    register(process.stderr)

    timed_out = False
    try:
        while pipes:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                # Deadline passed: do one last non-blocking drain so data that
                # is already buffered (or EOF) is not mistaken for a timeout.
                events = selector.select(timeout=0)
                if not events:
                    timed_out = True
                    break
            else:
                wait = min(remaining, 0.2)
                events = selector.select(timeout=wait)
                if not events:
                    continue
            for key, _ in events:
                pipe = key.fileobj
                if isinstance(pipe, int) or pipe not in pipes:
                    continue
                stream = cast(IO[bytes], pipe)
                try:
                    chunk = os.read(stream.fileno(), CHUNK)
                except BlockingIOError:
                    continue
                except InterruptedError:
                    continue
                except OSError:
                    chunk = b""
                if chunk:
                    # Decode incrementally so a multi-byte character split
                    # across reads does not break the kept tail.
                    text = decoders[stream].decode(chunk)
                    if text:
                        _append_tail(
                            tails[stream],
                            text.encode("utf-8", "replace"),
                            limit,
                        )
                    continue
                # EOF: flush any pending decoder bytes and stop watching it.
                tail = decoders[stream].decode(b"", final=True)
                if tail:
                    _append_tail(tails[stream], tail.encode("utf-8", "replace"), limit)
                with contextlib.suppress(Exception):
                    selector.unregister(stream)
                pipes.discard(stream)
    finally:
        with contextlib.suppress(Exception):
            selector.close()

    out_tail = tails.get(process.stdout, bytearray())
    err_tail = tails.get(process.stderr, bytearray())
    # pipes_stuck is reported as timeout so the caller stops the group.
    return (not timed_out), out_tail, err_tail


def _combine(out: bytes | bytearray, err: bytes | bytearray, limit: int) -> str:
    """The diagnostic tail of both streams, within *limit* bytes.

    Both stream tails are preserved when there is room: the end of stdout
    and the end of stderr carry the useful failure detail. The combined
    result never exceeds *limit*.
    """
    out_tail = bytes(out)
    err_tail = bytes(err)
    if limit <= 0:
        return (out_tail + err_tail).decode("utf-8", "replace")
    if len(out_tail) + len(err_tail) <= limit:
        combined = out_tail + err_tail
    else:
        # Keep both tails visible. Give stderr the larger share (it usually
        # carries the failure detail) but always keep some of stdout too when
        # both are present.
        if not out_tail:
            combined = err_tail[-limit:]
        elif not err_tail:
            combined = out_tail[-limit:]
        else:
            err_budget = max(1, min(len(err_tail), limit // 2))
            out_budget = limit - err_budget
            if out_budget <= 0:
                out_budget = 1
                err_budget = limit - 1
            out_part = out_tail[-out_budget:]
            err_part = err_tail[-(limit - len(out_part)) :]
            combined = out_part + err_part
    return combined[-limit:].decode("utf-8", "replace")


def _wait_exit(pid: int, pidfd: int | None, deadline: float) -> bool:
    """Wait for the direct child to exit (without reaping) until deadline.

    Returns True when the child has exited. The child remains a zombie
    until reaped, so the pid / process-group id is not reused while this
    reports True.
    """
    if _child_exited(pid):
        return True
    if pidfd is None:
        while time.monotonic() < deadline:
            if _child_exited(pid):
                return True
            time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
        return _child_exited(pid)
    while time.monotonic() < deadline:
        if _child_exited(pid):
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            import select

            select.select([pidfd], [], [], min(remaining, 0.2))
        except Exception:
            time.sleep(min(0.05, max(0.0, remaining)))
        if _child_exited(pid):
            return True
    return _child_exited(pid)


def _timeout(
    process: subprocess.Popen[bytes],
    pgid: int,
    pidfd: int | None,
) -> None:
    """Stop the whole process group and reap the direct child.

    The direct child is reaped only after the final escalation signal, so
    its pid (and the process group id that equals it) cannot be reused
    while we may still signal the group.
    """
    _signal_group(pgid, signal.SIGTERM)
    # Wait for the direct child to exit without reaping it, so the pgid is
    # still owned by this process group during escalation.
    _wait_exit(process.pid, pidfd, time.monotonic() + GRACE)

    # Escalate even when the direct child is already gone: a descendant may
    # have ignored SIGTERM and would otherwise leak.
    _signal_group(pgid, signal.SIGKILL)

    if not _reap(process, GRACE):
        # Last bounded attempt; the direct child must be reaped.
        _reap(process, GRACE)
    _close_pipes(process)
    if process.poll() is None:
        _reap(process, GRACE)
        _close_pipes(process)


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
            start_new_session=True,
        )
    except FileNotFoundError as error:
        raise RunError(f"{command[0]} is not there") from error
    except OSError as error:
        raise RunError(f"{command[0]} could not be started: {error}") from error

    pidfd: int | None = None
    if hasattr(os, "pidfd_open"):
        try:
            pidfd = os.pidfd_open(process.pid)
        except OSError:
            pidfd = None

    deadline = time.monotonic() + timeout
    try:
        finished, out_tail, err_tail = _drain(process, deadline=deadline, limit=limit)
    except Exception:
        # A read failure must not leak the process.
        pgid = process.pid
        _signal_group(pgid, signal.SIGKILL)
        _reap(process, GRACE)
        _close_pipes(process)
        if pidfd is not None:
            with contextlib.suppress(OSError):
                os.close(pidfd)
        raise

    if not finished:
        pgid = process.pid
        try:
            _timeout(process, pgid, pidfd)
        finally:
            if pidfd is not None:
                with contextlib.suppress(OSError):
                    os.close(pidfd)
        raise RunTimeout(str(command[0]))

    # The streams are drained (EOF). The process may have exited already or
    # may still be running after closing its pipes; the deadline still applies.
    remaining = deadline - time.monotonic()
    reaped = _reap(process, remaining) if remaining > 0 else _reap(process, 0)
    if not reaped:
        pgid = process.pid
        try:
            _timeout(process, pgid, pidfd)
        finally:
            if pidfd is not None:
                with contextlib.suppress(OSError):
                    os.close(pidfd)
        raise RunTimeout(str(command[0]))

    _close_pipes(process)
    if pidfd is not None:
        with contextlib.suppress(OSError):
            os.close(pidfd)

    output = _combine(out_tail, err_tail, limit)
    return process.returncode if process.returncode is not None else 1, output
