"""What a supervised run produced: one typed vocabulary, before any decoding.

Every consumer of a child process has to tell the ends apart, and none of them
is derivable from another: "the child chose to stop", "the deadline stopped
it", "the caller's flag stopped it", "the byte cap stopped it", "the pipe
failed under the runner", "the child finished but a descendant held the
pipe" and "it never started" are seven different facts. This module is the
ONE place that says them, so a caller does not have to read an exit status
and guess.

Three rules, and they are the rules the consumers' own contracts are built
on:

- **The captured output is BYTES.** The library never decodes: the bytes on
  the wire are what the child wrote, and a consumer that wants text decodes
  it with ITS OWN error policy (chatgpt-use replaces undecodable bytes,
  agent-isolation keeps them with surrogateescape). A library that decoded
  would pick one consumer's policy for the other.
- **A RETURN CODE ONLY WHEN THE CHILD SUPPLIED ONE.** A child that was
  killed by the deadline did not choose an exit status, and the `-9` the
  operating system reports for a killed process is not the child's answer.
  So the return code is `None` for a run we stopped and for a run that never
  started, and an `int` when the child finished on its own - whatever it was,
  zero or not.
- **A CHILD THAT REFUSED THE SIGNAL IS HANDED BACK, NOT LOST.** A child
  that changed its uid cannot be stopped by the user that started it, and
  the runner may not wait for it either. So the result carries it:
  `left_running` is the child itself - the process the runner started, not
  a number that names it - and the ownership of its group, and the caller
  owns the child until it stops it. A `TimedOut` that hid a live child
  would be a promise the runner cannot keep.
- **COMPLETE, PARTIAL, TRUNCATED AND STOPPED HAVE ONE DEFINITION.** They
  are properties of the result, not of a consumer's own vocabulary:
  *complete* means the captured bytes are the whole output, *partial* means
  they are a prefix, *truncated* means the byte cap is why, and *stopped*
  means WE stopped the child. A spawn failure has no output at all, so it is
  neither complete nor partial.
"""

from __future__ import annotations

import enum
import subprocess
import threading
from dataclasses import dataclass, field
from typing import Any, Self, cast

__all__ = [
    "Cancelled",
    "Capped",
    "CaptureFailed",
    "Exited",
    "IncompleteCapture",
    "LeftRunning",
    "Outcome",
    "RawResult",
    "SpawnFailed",
    "SpawnFailureKind",
    "TimedOut",
]


class SpawnFailureKind(enum.Enum):
    """Why the child never started.

    The three kinds are the three answers a caller may act on differently:

    - `MISSING_EXECUTABLE` - there is no such command (ENOENT).
    - `PERMISSION_DENIED` - it is there and cannot be run: not executable,
      or a `noexec` mount, or a uid that may not execute it (EACCES, EPERM).
    - `OTHER` - any other operating-system refusal.

    A missing executable and a permission failure are DIFFERENT facts, and a
    caller that has to report one of them to a human needs to tell them
    apart: the first is a typo, the second is a policy.
    """

    MISSING_EXECUTABLE = "missing_executable"
    PERMISSION_DENIED = "permission_denied"
    OTHER = "other"


def _exit_status(value: int | None, message: str) -> None:
    """Check that a value is the child's OWN exit status."""

    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(message)


@dataclass(frozen=True, slots=True, kw_only=True)
class RawResult:
    """The common data of every run result.

    A run is one of the seven concrete subclasses below, so `match`/`case`
    branches on the result directly:

        match result:
            case Exited(returncode=0):
                ...
            case TimedOut(left_running=None):
                ...
            case SpawnFailed(kind=SpawnFailureKind.MISSING_EXECUTABLE):
                ...

    `outcome` remains available for consumers that already branch on it; for
    a concrete result it is the result itself.
    """

    stdout: bytes = b""
    stderr: bytes = b""
    left_running: LeftRunning | None = None

    def __new__(cls, *args: object, **kwargs: object) -> Self:
        if cls is RawResult:
            raise TypeError("construct one of the concrete result outcomes")
        return object.__new__(cls)

    def __post_init__(self) -> None:
        """Validate the data every outcome carries."""

        if not isinstance(self.stdout, bytes) or not isinstance(self.stderr, bytes):
            raise ValueError("the captured output is bytes")
        if self.left_running is not None and not isinstance(self.left_running, LeftRunning):
            raise ValueError("the child that is still running is a LeftRunning or nothing")

    @property
    def outcome(self) -> Outcome:
        """The result itself, so existing outcome-based branches still work."""

        return cast(Outcome, self)

    @property
    def returncode(self) -> int | None:
        """The child's own exit status; outcomes without one return `None`."""

        return None

    @property
    def complete(self) -> bool:
        """The captured bytes are the WHOLE output."""

        return isinstance(self, Exited)

    @property
    def partial(self) -> bool:
        """The captured bytes are a PREFIX of the output, for any reason."""

        return isinstance(self, Capped | CaptureFailed | IncompleteCapture | TimedOut | Cancelled)

    @property
    def truncated(self) -> bool:
        """The BYTE CAP is why the output is a prefix."""

        return isinstance(self, Capped)

    @property
    def stopped(self) -> bool:
        """WE stopped the child (the deadline, the cancel flag or the cap)."""

        if isinstance(self, TimedOut | Cancelled):
            return self.left_running is None
        if isinstance(self, Capped | CaptureFailed):
            return self.returncode is None and self.left_running is None
        return False

    @property
    def stdout_bytes(self) -> int:
        """How many bytes of stdout were kept."""

        return len(self.stdout)

    @property
    def stderr_bytes(self) -> int:
        """How many bytes of stderr were kept."""

        return len(self.stderr)


class HandleState(enum.Enum):
    """What the handle holds RIGHT NOW, in one closed set of states.

    The handle is asked more than once - a caller may stop it, see that the
    stop did not take, and stop it again - and every one of those calls has
    to know what is left. So the states are named, and there are no flags
    that may contradict each other:

    - `CHILD` - the direct child is still running. It is the only thing the
      handle holds, and there is no group behind it.
    - `LEADER` - the leader of the OWNED group is still running. The group
      is behind it, and the group is ours.
    - `GROUP` - the leader has ENDED, and the group is what is left: the
      members that stayed in it may still be running. The leader is not
      reaped while the handle holds it, because its number is what the
      group is identified by.
    - `UNPROVEN` - the QUESTION FAILED: the library cannot say whether the
      leader runs, and cannot say that it is gone either. The ownership of
      the number is unproven rather than lost, so nothing is signalled on a
      guess - and the handle may be asked again, and the question may be
      answered then.
    - `REAPED` - the library reaped the leader and confirmed that nothing
      of the invocation runs any more. Asking again is an idempotent
      success.
    - `LOST_CHILD` - the ownership of the number was LOST and there is no
      group behind it: somebody else reaped the child, so the number may be
      somebody else's by now. The child does not run any more, and nothing
      may be signalled any more.
    - `LOST_GROUP` - the ownership of the number was LOST and the group may
      still hold members: somebody else reaped the child, so the number may
      be somebody else's by now. Nothing may be signalled any more, and
      nothing may be reported as stopped - the group may be another group's
      by now, and the library cannot prove a thing about it.
    """

    CHILD = "child"
    LEADER = "leader"
    GROUP = "group"
    UNPROVEN = "unproven"
    REAPED = "reaped"
    LOST_CHILD = "lost_child"
    LOST_GROUP = "lost_group"


@dataclass(slots=True)
class LeftRunning:
    """What the run could not stop, and it is the caller's now.

    The runner stopped the child the way the strategy promised, and the
    child was still running when the answer came: the signal did not take -
    a child that changed its uid, a `sudo` that became root, refuses the
    signal of the user that started it - or the strategy may not wait, and
    the answer came before the child was gone. The runner cannot wait for it
    either, because the deadline ended the waiting, and it must not pretend
    the child is gone: a `TimedOut` that hides a live child is a promise
    the runner cannot keep.

    So the child is HANDED BACK: the process the runner started, and the
    state of what is left of the invocation. `stop_left_running` stops it
    and reaps it, and the caller owns the child until it does.

    THE HANDLE MAY STAND FOR THE GROUP, AND NOT ONLY FOR THE CHILD. A
    leader that ended is not a group that ended: the descendants of an
    owned group stay in it after the leader left it, and a group that could
    not be stopped - a member that changed its credentials refuses the
    signal - outlives the run. Then the handle is the GROUP, and the leader
    it leads is already gone: the number of that leader is what the group
    is identified by, so the leader is NOT reaped while the handle holds
    it, and the caller can still stop the group.

    Which of the two it is, the handle says: `stands_for_group` is True
    when what is left of the invocation is the group, and False when it is
    a child that is still running. The two are different facts about what
    the caller owns, and a caller that has to say it in a log line asks
    this one.

    THE HANDLE IS CLOSED. It carries the process and the state of what is
    left, and it does NOT hand them out: the process is not a public
    attribute, and neither is the state. A consumer that gets the
    process can signal it, wait for it, poll it and reap it - four ways to
    take the ownership away from the library and to disagree with it about
    what the invocation owns. The ONE operation the handle has is
    `stop_left_running`; what it says is the child's own number and which
    of the two it stands for.

    THE HANDLE IS THE PROCESS, NOT A NUMBER THAT NAMES IT. A pid is not an
    identity: the operating system hands the number to somebody else as
    soon as the process is gone, and a handle that carried only a number
    could stop a stranger's process - or a stranger's whole group. So the
    handle keeps the process itself, and the process is NOT REAPED while the
    handle holds it: the pid stays reserved, so there is nothing to reuse
    and nothing to hit by accident.

    THE HANDLE IS STOPPED BY ONE THREAD AT A TIME. The handle carries a
    lock of its own, and the whole stop - the question about the leader,
    the signal, the wait and the reaping - happens under it. Two threads
    that stop the same handle cannot INTERLEAVE: the second one finds the
    state the first one left, and a group that was stopped and reaped by
    the first is never signalled by the second - a number that was freed
    may be somebody else's by now. The lock is the library's own; a reaper
    OUTSIDE it is a different thing, and it is a precondition of the
    caller (see the README): the caller's own `waitpid` would take the
    status the proof rests on.
    """

    _process: subprocess.Popen[Any]
    _state: HandleState = HandleState.CHILD
    _lock: threading.Lock = field(
        default_factory=threading.Lock,
        repr=False,
        compare=False,
    )

    def __post_init__(self) -> None:
        """Refuse a handle that does not hold the process it names.

        The handle has to hold the very process the runner started - a name
        or a number is not a process - and it has to be in one of the
        states the handle may be in: a state that is not one of them is a
        state nobody may act on.
        """
        if not isinstance(self._process, subprocess.Popen):
            raise ValueError("the handle holds the process the runner started")
        if not isinstance(self._state, HandleState):
            raise ValueError("the handle is in a state it may not be in")

    @property
    def pid(self) -> int:
        """The child's pid, for a caller that has to talk about it.

        It is the child's OWN number, read from the process itself, and
        not a copy that could outlive it and be handed to somebody else.
        """
        return self._process.pid

    @property
    def stands_for_group(self) -> bool:
        """Is the handle the GROUP that outlived the leader, and not the child?

        True when the leader has ended and what is left of the invocation is
        the group: the members that stayed in it are still running, and they
        are the caller's to stop. False when the handle stands for a child
        that is still running - with or without a group of its own.

        The two are different facts, and a caller that has to decide what it
        owns asks this one: a leader that ended is not a group that ended.
        """
        return self._state in (
            HandleState.GROUP,
            HandleState.UNPROVEN,
            HandleState.LOST_GROUP,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class Exited(RawResult):
    """The child ran to its own end, and all of its output was captured."""

    returncode: int

    def __post_init__(self) -> None:
        RawResult.__post_init__(self)
        _exit_status(self.returncode, "an exited run carries the child's own exit status")
        if self.left_running is not None and not self.left_running.stands_for_group:
            raise ValueError("a finished run leaves no child running")


@dataclass(frozen=True, slots=True, kw_only=True)
class TimedOut(RawResult):
    """The deadline arrived and the child was stopped by it."""


@dataclass(frozen=True, slots=True, kw_only=True)
class Cancelled(RawResult):
    """The caller's cancel flag was set and the child was stopped by it."""


@dataclass(frozen=True, slots=True, kw_only=True)
class Capped(RawResult):
    """The byte cap was reached: the captured bytes are a prefix."""

    returncode: int | None = None

    def __post_init__(self) -> None:
        RawResult.__post_init__(self)
        if self.returncode is not None:
            _exit_status(self.returncode, "a capped run carries an exit status or none")
        if (
            self.returncode is not None
            and self.left_running is not None
            and not self.left_running.stands_for_group
        ):
            raise ValueError("a child that chose its exit status is not running")


@dataclass(frozen=True, slots=True, kw_only=True)
class CaptureFailed(RawResult):
    """The capture FAILED: the pipe could not be read."""

    returncode: int | None = None

    def __post_init__(self) -> None:
        RawResult.__post_init__(self)
        if self.returncode is not None:
            _exit_status(
                self.returncode,
                "a failed capture carries the child's own exit status or none",
            )
        if (
            self.returncode is not None
            and self.left_running is not None
            and not self.left_running.stands_for_group
        ):
            raise ValueError("a child that chose its exit status is not running")


@dataclass(frozen=True, slots=True, kw_only=True)
class IncompleteCapture(RawResult):
    """The child finished, but the capture did not."""

    returncode: int

    def __post_init__(self) -> None:
        RawResult.__post_init__(self)
        _exit_status(
            self.returncode, "an incomplete capture still ended with the child's own exit status"
        )
        if self.left_running is not None and not self.left_running.stands_for_group:
            raise ValueError("a finished run leaves no child running")


@dataclass(frozen=True, slots=True, kw_only=True)
class SpawnFailed(RawResult):
    """The child never started at all."""

    kind: SpawnFailureKind
    errno: int | None = None
    message: str = ""

    def __post_init__(self) -> None:
        RawResult.__post_init__(self)
        if not isinstance(self.kind, SpawnFailureKind):
            raise ValueError("the spawn failure kind must be a SpawnFailureKind")
        if self.errno is not None and (
            not isinstance(self.errno, int) or isinstance(self.errno, bool)
        ):
            raise ValueError("the errno must be a number, or None")
        if not isinstance(self.message, str):
            raise ValueError("the message must be a string")
        if self.stdout or self.stderr or self.left_running is not None:
            raise ValueError("a spawn failure has no output and leaves nothing running")


#: The closed set of ways a supervised run can end.
Outcome = Exited | TimedOut | Cancelled | Capped | CaptureFailed | IncompleteCapture | SpawnFailed
