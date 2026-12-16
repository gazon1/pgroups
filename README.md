# process-kit

The synchronous process primitives that `chatgpt-use` and `agent-isolation`
have in common: what to run, how to supervise it, and how to say how it
ended.

The package is deliberately small and deliberately neutral. It knows how to
start a child process, how to keep it inside a deadline, how to bound its
output, how to stop it, and how to report the result. It knows nothing about
shells, permission modes, sandboxes, browsers or the applications that use it.

- **Runtime dependencies:** none. The standard library and nothing else.
- **Supported range:** Python 3.12–3.15 on Linux - the intersection of what
  both consumers actually need and what this package's own CI tests.
- **Version:** `0.4.0`. The version is immutable: a consumer pins a released
  version, and a release never depends on a moving branch.

## Where this package lives

This package is a project of its own: its own `pyproject.toml`, its own
wheel and sdist, its own contract suite and its own CI, and it imports
nothing of the repository that hosts it. It is not a RUNTIME dependency of
`chatgpt-use` - the application does not use it yet, and the wiring of its
call sites is chatgpt-use#85. `chatgpt-use` pins the release as a DEV
dependency, while `agent-isolation` pins it as a runtime dependency. The
parity between the library and the code that is here now is checked on real
child processes before the old mechanics go.

Its HOME is this repository, `gazon1/pgroups`, and it came here by the MOVE
that repository's issue #4 asked for - "Move the existing process-kit
package into pgroups and publish immutable releases". The move is a move
and not a rewrite: the modules, their tests and their contracts came as
they were, and there is no second implementation anywhere - the package
lived in one place before this and it lives in one place now.

The reasoning is in ONE place and not in two: ADR 0010 of the
`chatgpt-use` repository, "The synchronous supervisor and no cgroup", which
says why the contract is what it is.

## The release

A release is a TAG and the artifacts built from it: the wheel and the
sdist, attached to a GitHub Release. This repository has immutable releases
enabled, so a published tag and its assets cannot be changed or deleted
afterwards - a consumer that pins the asset pins the BYTES.

A consumer pins the exact version, never a branch and never a checkout:

```toml
dependencies = [
    "process-kit @ https://github.com/gazon1/pgroups/releases/download/v0.4.0/process_kit-0.4.0-py3-none-any.whl",
]
```

The package is not on PyPI: the name `process-kit` there belongs to another
project. The release is published here, and the URL above is what a
consumer pins.

The release is built and proved by `.github/workflows/release.yml`: it
builds from the tag, publishes the assets, and then installs the PUBLISHED
wheel into a clean environment and runs a real child from it. The same
check runs anywhere with `bash scripts/smoke-release.sh v0.4.0`.

## Quickstart

```python
from process_kit import OwnedProcessGroup, run_command

result = run_command(
    ["git", "diff", "--stat"],
    cwd=repo,
    strategy=OwnedProcessGroup(drain_grace=2.0),
    timeout=30.0,
    output_limit=1_000_000,
)

if result.complete:
    print(result.stdout.decode("utf-8", errors="replace"))
```

`run_command(...)` is a thin adapter: it builds a `CommandSpec` and a
`ProcessPolicy`, then delegates to `run()`. There is exactly one
spawn/supervision/finalization implementation.

The strategy is mandatory. `OwnedProcessGroup(...)` stops the child and the
descendants that stay in its process group; `DirectChildOnly()` signals only
the direct child and never the group. A process group is not a containment
mechanism: a descendant that leaves the group on its own (for example with
`setsid()`) is not stopped by the group kill.

## Advanced API

```python
from process_kit import CommandSpec, ProcessPolicy, OwnedProcessGroup, StreamMode, run

spec = CommandSpec("git", ("diff", "--stat"), cwd=repo)
policy = ProcessPolicy(
    strategy=OwnedProcessGroup(drain_grace=2.0),
    timeout=30.0,
    streams=StreamMode.CAPTURED,
    stdout_cap=1_000_000,
)

result = run(spec, policy)
if result.complete:
    print(result.stdout.decode("utf-8", errors="replace"))
```

The same `CommandSpec` can be reused with different policies:

```python
from process_kit import (
    CommandSpec,
    DirectChildOnly,
    OwnedProcessGroup,
    ProcessPolicy,
    StreamMode,
    run,
)

spec = CommandSpec("git", ("status", "--short"), cwd=repo)

fast = run(
    spec,
    ProcessPolicy(strategy=DirectChildOnly(), timeout=5.0, streams=StreamMode.CAPTURED),
)
bounded = run(
    spec,
    ProcessPolicy(
        strategy=OwnedProcessGroup(drain_grace=2.0),
        timeout=30.0,
        streams=StreamMode.CAPTURED,
        stdout_cap=1_000_000,
    ),
)
```

## API design: `run_command`

Signature (final):

```python
def run_command(
    argv: Iterable[str],
    *,
    strategy: TerminationStrategy,  # required, explicit
    timeout: float | None,  # required, explicit
    streams: StreamMode = StreamMode.CAPTURED,
    stdout_cap: int | None = None,
    stderr_cap: int | None = None,
    output_limit: int | None = None,  # shorthand for both caps
    cwd: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    stdin: bytes | None = None,
    inherit_stdin: bool = False,
    pass_fds: Iterable[int] = (),
    cancelled: Cancellation | None = None,
) -> RawResult: ...
```

Rationale/defaults:

- `argv` is an ordered iterable of strings (no shell string, no `shell=True`).
- `strategy` and `timeout` are required so callers do not silently get a
  process-group/direct-child choice or an unbounded/ambiguous deadline.
- `streams` defaults to `CAPTURED` because separate stdout/stderr is the
  common case; `INHERITED` and `MERGED` remain explicit options.
- `output_limit` sets both stream caps; per-stream `stdout_cap`/`stderr_cap`
  remain available and cannot be mixed with `output_limit`.
- stdin/env preserve the existing three-state contracts (`None`/empty/explicit
  for env; payload/inherited/DEVNULL for stdin).
- drain grace stays on the strategy (`OwnedProcessGroup(drain_grace=...)`), not
  on `run_command()`, so drain grace is not conflated with timeout or
  termination/reap budgets.
- The function constructs `CommandSpec` + `ProcessPolicy` and calls `run()`;
  no second process loop, no builder, no command DSL.

These things, and nothing else:

| Value | What it is |
|---|---|
| `CommandSpec` | the identity of a command: argv, cwd, environment, passed descriptors |
| `ProcessPolicy` | how to supervise it: deadline, streams, byte caps, termination strategy |
| `run_command` | the convenience entry point: argv + keyword options, then `run()` |
| `run` | the core entry point that starts the child and owns its lifecycle |
| `RawResult` | what the run produced: bytes, a return code, one typed outcome |
| `stop_left_running` | how a caller ends a child that refused the signal and was handed back |
| `left_running_of` | how a caller gets the child a failed run could not stop |
| `capabilities` | what the platform backend does on this host, and what it cannot do |
| `UnsupportedHost` | the host is in a mode the library cannot support, and a run is refused in it |

`LeftRunning` is the handle the result carries when the child refused the
signal. It is a CLOSED handle: it holds the child itself - the process the
runner started, not a number that names it - and the ownership of its group,
and it does not hand either of them out. The one operation it has is
`stop_left_running`. What it says is the child's own number, for a caller
that has to talk about it in a log line, and `stands_for_group` - whether
what is left of the invocation is the GROUP that outlived the leader, or a
child that is still running.

## The rules

These rules are the CONTRACT, and they are written down once: the reasoning
behind them is in ADR 0010, and the docstring of a function says the contract
of that function. A change of a rule changes this file and the ADR - and not
half a dozen copies of the same paragraph.

### The library owns the child

`run` creates the process and owns its whole lifecycle: the streams, the
deadline, the cancellation, the byte caps and the cleanup. There is no second
entry point that waits on a child somebody else started, because two owners of
one child is the failure mode this package exists to prevent: the one that
starts it and the one that cleans it up can disagree about the deadline, the
caps or the strategy, and the disagreement shows up as a hang. The one
exception is a child the runner could not stop: the ownership moves to the
caller EXPLICITLY, in the result, and the caller ends it.

### One thread owns every descriptor

The runner multiplexes the child's pipes with `selectors.DefaultSelector`: one
loop reads stdout and stderr, writes stdin, watches the deadline and the
cancel flag, and takes the child down when the policy says so. There is no
reader thread and no writer thread, so there is no thread to leak and no
descriptor to outlive the call: when `run` returns, every pipe is closed
and no thread of the package is still alive.

A thread per pipe is the obvious way to write this, and it is why a
thread-based runner needs a watchdog for its own watchdog: a writer blocked
on a pipe nobody reads cannot be stopped, only waited for, and a reader
blocked on a pipe a descendant holds open cannot be joined either.

### The child is owned from the moment it starts

Every way out of the runner ends with the child stopped the way the
strategy promised and the descriptors closed: the deadline, the cancel
flag, the byte cap, a pipe that failed under the reader, and an exception.
An exception is PASSED ON to the caller, never swallowed into a result - a
child left running behind an exception is a process nobody owns any more.

### A child that refused the signal is handed back, not lost

The runner stops the child the way the strategy promised, and sometimes the
signal does not take: a child that changed its uid - a `sudo` that became
root - refuses the signal of the user that started it. The deadline ended
the waiting, so the runner may not wait for it either.

A live child nobody holds is a process nobody can stop. So the result
carries it: `RawResult.left_running` is a `LeftRunning` - the child itself,
and the ownership of the group it leads - and the caller owns the child until
it stops it with `stop_left_running`, which signals the child (or ITS group,
and never anybody else's) and reaps it.

The handle is CLOSED, and that is the point. The process is not a public
attribute and neither is the ownership of the group: a consumer that got the
process could signal it, wait for it, poll it and reap it - four ways to take
the ownership away from the library and to disagree with it about what the
invocation owns. The ownership of the group is the LIBRARY's knowledge, and
the library is the one that stops the group it created.

The handle holds the PROCESS, not a number that names it. A pid is not an
identity: the operating system hands it to somebody else as soon as the
process is gone, and a handle that carried only a number could stop a
stranger's process - or a stranger's whole group. The child is not reaped
while the handle holds it, so its number stays reserved and there is nothing
to hit by accident. A child that died on its own is not signalled again,
and `stop_left_running` says whether the child is really gone: `True` when
it is, `False` when the signal was refused and the child is still running.

THE HANDLE IS STOPPED BY ONE THREAD AT A TIME. The handle carries a lock of
its own, and the whole stop - the question about the leader, the signal, the
wait and the reaping - runs under it. Two threads that stop the same handle
cannot interleave: the second one finds the state the first one left. That
matters because the reaping FREES the number the group is identified by, and
a second thread that signalled the group after the first one reaped the
leader could signal a group that is somebody else's by now. A reaper
OUTSIDE the library is a different thing, and it stays a precondition of the
caller: the caller's own `waitpid` would take the status the proof rests
on.

THE HANDLE MAY STAND FOR THE GROUP, and not only for the child. A leader
that ended is not a group that ended: the descendants of an owned group stay
in it after the leader left it, and a group that could not be stopped - a
member that changed its credentials refuses the signal - outlives the run.
Then the handle is the GROUP, `stands_for_group` says so, and the leader is
not reaped while the handle holds it: its number is what the group is
identified by, so the caller can still stop the group. A leader that ended
is never the proof that the group ended, and the two are asked apart: the
end of the leader is the leader's, and the stop of the group is the group's.

A GROUP THAT WAS REACHED IS NOT A GROUP THAT IS EMPTY. The group kill says
that the signal was DELIVERED - to at least one member the caller may
signal - and not that every member took it: a member that changed its
credentials refuses the signal of the user that started it, and the
operating system says nothing about it. So the group is asked about apart,
after the leader is gone: the members of a group are the processes whose
group is that number, and the ones that are still running are found in
`/proc`. A group that still holds a member that runs is not a stopped
group: the handle comes back, the leader stays unreaped, and the run does
not say that the cleanup finished. A member that only waits to be reaped is
dead and is not a survivor.

THE ANSWER ABOUT THE GROUP IS ONE OF THREE, and the third one is the point.
A group that holds nothing that RUNS is `EMPTY`. A group that holds a
member that runs is `ALIVE`. And a group that could not be LOOKED AT is
`UNKNOWN`: the members are read out of `/proc`, and a read can fail -
another user, a host with `hidepid`, a directory this process may not open.
An entry that could not be read is a member that could not be RULED OUT, and
a member that could not be ruled out is not a proof that the group is empty.
So `UNKNOWN` is never reported as empty: the handle comes back to the
caller, the leader stays unreaped, and the run does not say that the cleanup
finished. A member that RUNS beats the doubt about the entries that could
not be read - a fact is a fact - and a process that went away by the time
its entry was read is not a survivor either: that is the one read failure
that IS an answer.

AND A LISTING THAT IS NOT THE WHOLE TRUTH IS NOT A LOOK THAT FOUND NOTHING.
On a host whose `/proc` mount hides the processes of the other users
(`hidepid`), a member of the group that changed its credentials is not an
entry that could not be READ - it is an entry that is NOT THERE, and the
walk finds nothing because the member was never in the listing. The host
says so in the options of the mount, and the library reads them: the answer
is then `UNKNOWN`, the handle comes back, and nobody is told that a group
nobody could look at was stopped. On such a host the group strategy hands
the handle back on EVERY run - the group cannot be confirmed empty there -
and `capabilities()` says so before a run is made.

The reader is asked about as well, and not by its uid: the kernel hides
the other users' processes from a reader that may not TRACE them, so the
capabilities of the process are read - a root inside a user namespace may
not trace anything outside it - and a reader that may trace sees every
process whatever `hidepid` says. The capability counts only in the INITIAL
user namespace: a capability of a namespace of the caller's own reaches
the processes of that namespace and not the ones of the host. And a mount
table that cannot be read is not a proof of anything: the listing is
reported as incomplete there too, because the answer the library may not
give is the answer that says the group is empty.

THE LOOK IS A SNAPSHOT, AND A SNAPSHOT CAN MISS A MEMBER: the members are
read out of `/proc`, and a member that forks while the read is made leaves
a child the read cannot see - a new pid lands in the middle of the range,
and the walk has already passed it. So the group is asked about TWICE, and
only two looks in a row that find nothing running make the group empty. A
member that forked between the two looks is found by the second one.

AND THE LOOK IS BOUNDED, because the cleanup is. The walk of the listing
is work, and on a host with a great many processes it is work that could
outlast the window it belongs to: so the walk is given the deadline of the
phase it serves and stops when the deadline is past. A look that ran out of
time is `UNKNOWN` and not an empty group - a look that did not finish, and
a walk that ended late, is not a look that found nothing running - and the
handle comes back instead of a bound that is not kept.

`stop_left_running` answers about BOTH, and it says `True` only when
everything the handle holds is gone. A group that could not be reached is
not a stopped group - whatever happened to the leader - so the answer is
`False`, the handle is still the caller's, and the leader stays unreaped:
the number is what the group is identified by, and the next attempt is
still safe.

THE HANDLE IS ASKED IN ITS OWN STATES, and the states are what two calls
agree on - one closed set, and not a set of flags that may contradict each
other:

| State | What it holds | A second stop |
| --- | --- | --- |
| `CHILD` | the direct child, and it is still running | asks the child to end |
| `LEADER` | the leader of the owned group, and it is still running | asks the group to end |
| `GROUP` | the leader ended, and the group is what is left | asks the group to end |
| `UNPROVEN` | the question failed, and nobody may say what it holds | asks nothing, and may be asked again |
| `REAPED` | nothing of the invocation runs any more | an idempotent success |
| `LOST_CHILD` | the ownership of the number was lost | signals nothing any more |
| `LOST_GROUP` | the ownership of the number was lost, and the group may still be there | signals nothing any more |

The handle may be asked twice, and the answer follows the state it is in: a
handle the library already reaped is an idempotent success, a handle whose
ownership was lost is never signalled again, and a handle that still holds
something is stopped once more.

A LOST OWNERSHIP IS NOT A STOPPED GROUP EITHER. The ownership of the group
rests on the leader being waitable as our child, and a leader somebody else
reaped cannot be asked about: its number may be somebody else's by now, and
the group it led may be another group's. The group is then left alone -
reaching for it could stop a stranger - and the answer is `False`: the
library cannot prove that the group is stopped, and it does not say that it
is. The caller that has to know may look at the group itself - the number
the handle exposes is the group's own id - but the library does not dress a
lost ownership up as a finished cleanup.

`ECHILD` IS TWO FACTS, AND NOT ONE. It says the child is gone - the
kernel has no such child to wait for - AND that the ownership of its number
is lost with it. The two are kept apart: a child that is gone does not run
any more, and the ownership of its number may name another process by now.
So a lost ownership is never read as a child that is still running, and it
is never read as a group that was stopped either - the group is asked about
apart, and a group that cannot be reached is not called stopped.

A QUESTION THAT FAILED IS A THIRD THING, AND NOT A LOST OWNERSHIP. The
operating system could not be asked about the leader, so the library cannot
say whether it runs and cannot say that it is gone: the ownership of the
number is UNPROVEN rather than lost. The two are different facts, and the
library keeps them apart. Nothing is signalled on a guess - a number that
may be somebody else's by now could stop a stranger - and the handle is NOT
frozen as lost: it may be asked again, and the question may be answered
then.

So a `TimedOut` never hides a live child, and `stopped` says the truth: a
run whose child refused the signal stopped nothing, and the result says so.

An EXCEPTION does not lose the child either. A run that breaks somewhere in
the supervisor still owns the child it started, and the cleanup stops it the
way the strategy promised. The error that propagates is the one that broke
the run - a `KeyboardInterrupt` stays a `KeyboardInterrupt` - and it is
never replaced by a result. A child that REFUSED the signal travels WITH
the error: `left_running_of(error)` is the handle, and the caller owns the
child from then on. A cleanup that failed itself is reported beside the
original error (`cleanup_error`), never over it.

### The leader is not reaped until the cleanup is done

The exit of the child is noticed WITHOUT reaping it, and the leader is
reaped after the pipes are drained and the group is settled. A reaped
leader's pid may be handed to another process, and the group it led may be
handed to another group - so a group kill sent after the reap can land on a
stranger's group, and the check that the leader is gone would not save it:
the pid is gone and the group is not the same group. While the leader is
ours - a zombie keeps its pid - the group id is ours too, so the owned
group is stopped while it is still this invocation's.

The ownership is PROVED before the signal goes out: the leader has to be
waitable as our child, and a leader we cannot ask about - one somebody else
reaped, or one whose question failed - is a leader whose number may be
somebody else's by now. The group is then left alone, because reaching for
it could stop a stranger's processes, and the run says so rather than
reaching. There is no fallback to the poll, which reaps: the package
supports Linux only, and a fallback that quietly gave the ownership up
would put the group back in the hands of a number that may belong to
somebody else.

THE PROOF AND THE SIGNAL ARE IN THE SAME BREATH. The ownership is
proved where the signal is sent - `waitid(WNOWAIT)` and then the kill,
two system calls apart and nothing in between: no work, no wait, no other
question. The proof does not RESERVE the leader against a reaper of the
caller's own, though: a reaper that took the leader in that breath could
make the number somebody else's by now. There is no narrower window to be
had - a process group has no handle of its own that the kernel could
refuse to reuse - so the window is as small as the operating system allows
and the precondition below is the condition the proof rests on.

The proof rests on ONE thing, and it is the host's own: the leader has to
be waitable as our child. A process that set `SIGCHLD` to `SIG_IGN` has its
children reaped by the kernel the moment they end, and nobody may wait for
them: the leader is not waitable, its exit status cannot be taken, and the
number of the group may be handed to somebody else. Such a host is NOT
supported: `run` refuses it with `UnsupportedHost` BEFORE the child is
started, and the refusal says why.

The OTHER two ways of losing that proof are PRECONDITIONS of the calling
process, and they are not checked - they cannot be:

- `SA_NOCLDWAIT` is the same thing as `SIG_IGN`, set from C. Python cannot
  see it, and the library does not pretend to have refused a host it cannot
  recognise: it is a documented limit and not a checked one.
- a reaper of the caller's own that takes the status of the library's
  children does the same thing at runtime. The library cannot ask about a
  child it no longer owns, so the ownership of the group is lost with it -
  and a lost ownership is never reported as a cleanup that finished: the
  group is not reached for (its number may be somebody else's by now), and
  the handle comes back to the caller.

Both of those are PINNED by real processes, and the `SA_NOCLDWAIT` one is
pinned in the mode itself: the test sets the flag from C, the run starts
- the library cannot see the flag - and when the leader ends, the
ownership is lost with it. The group is NOT reached for, the run says the
status was taken by another reaper, and the handle of the group comes back
with the error. The reaper of the caller's own is pinned by a neighbour:
a component of the SAME process takes the status of the library's child
while the run goes on, and the library neither signals the group id it
saved nor reports a cleanup that finished.

That neighbour is the PRECONDITION, and it is part of the contract: the
process that runs the library must not reap the library's children.
Sharing one process with an arbitrary reaper is not supported, and the
library says so instead of signalling a number that may be somebody else's
by now.

A descendant that LEFT the group on its own is not stopped by the group
kill, and that is the documented limit of a group, not a containment
mechanism. What must never happen is the opposite: the cleanup must not
reach out of its own group.

### The payload is written in chunks, and the loop keeps its turn

The runner writes one chunk of the payload per turn and comes back to the
loop, where the deadline and the cancel flag are looked at. A write that
took the whole payload would keep the runner inside the write, and a run
that used up its budget has to be able to end it: the deadline and the
flag are limits on the RUN, not on the write.

The writer of the payload and the pipes of the child live in ONE selector,
and the two are told apart by their kind: a pipe is read, and a writer is
written to. The writer is taken out of the selector and closed on every
way out of the wait - before the cleanup, and not by the cleanup - and the
bounded drain that follows reads PIPES, and only pipes.

### The output is bytes

`RawResult.stdout` and `.stderr` are the bytes the child wrote. The package
never decodes them: a consumer decodes with its OWN error policy. That is why
`chatgpt-use` replaces undecodable bytes while `agent-isolation` keeps them
with `surrogateescape` - a library that decoded would pick one consumer's
policy for the other, and a path byte that is not valid UTF-8 must not be
dropped on the way to a snapshot.

### The cap is in bytes, and it is applied while reading

`stdout_cap` and `stderr_cap` are limits in BYTES, counted on the wire. `None`
means NO cap. The cap is applied while the pipe is read: a child that writes
more than the cap is not blocked on a full pipe - the reader keeps draining
and keeps what fits - so the memory a run costs is the cap and not the output.
A cap on an inherited stream is refused: nothing is captured, so there is
nothing to cap.

### The timeout is a deadline in seconds

`timeout` is a FINITE POSITIVE number of seconds, or `None` for no deadline.
Zero is not a deadline - it is a run that must end before it starts - so it is
refused, and so are NaN, infinity and booleans. A consumer whose own callers
pass a legacy zero (`chatgpt-use`'s `--bash-timeout 0` means "unlimited")
translates it at its own boundary, before a policy is built: the library stays
strict and the consumer keeps its own meaning.

The deadline ENDS THE WAITING. The child is stopped when it can be, and the
answer comes back on time whether or not the signal was refused: a child this
user may not be able to signal - a `sudo` that changed the uid - is left to
die on its own, and it is handed back to the caller rather than lost.

Nothing the runner does to the CHILD may push the answer past the deadline.
The OWNED group may wait a bounded moment for the child it stopped to be
gone - the group is this invocation's own - but the direct-child strategy
may not wait at all: the child is asked, and the question is asked ONCE,
without ever blocking. The answer comes at that moment - a child that
died anyway is gone, and one that is still there is handed back to the
caller, who ends it with `stop_left_running`.

The CAPTURE has a window of its own, and it may answer a little later. The
deadline is the budget for the child's own execution; a child that ends on
its own may leave a descendant holding the pipe, and the readers are then
given the strategy's drain grace to reach EOF. That window is a separate,
bounded budget - the drain grace, or the settle window where the strategy
has none - and it can add up to that much to the answer. A run that was
STOPPED gets no window at all: it has spent its budget, so its readers are
closed at once.

The ESCALATION has a window of its own, and it belongs to the GROUP. The
owned group is asked to end and is given the terminate grace to do it, and
the whole window passes whatever the leader does: a leader that ends the
moment it is asked does not shorten it, because the descendant that is
shutting itself down cleanly is what the grace is for, and a grace that
ended with the leader would be a grace the descendant never had. A run that
was STOPPED gets no second window: the group was already asked to end and
already waited, so the cleanup that settles the group again is the hard
stop.

THE DEADLINE IS CHECKED BEFORE AN EXIT IS ACCEPTED. A run that used up its
budget is not a run that finished inside it, even when the runner notices the
exit in the same breath: the runner cannot know when the child actually
finished, so it reports the budget - and a run that reports the budget
carries no exit status, because the child never chose one.

The cancel flag names ONE run, and it wins over the deadline: when the flag
and the budget arrive together, the flag is the answer. The flag is the
caller's own instruction about this call; the deadline is a general budget.
The flag is checked FIRST of all, so a run whose flag was set is a cancelled
run even when the child happened to be finishing at the same moment - and a
cancelled run carries no exit status either, because the runner does not
claim an exit status for a run the caller ended.

### The environment has three states

`env=None` inherits the caller's environment, `env={}` is intentionally
empty, and an explicit mapping is that mapping. The two empty ones are never
collapsed: an empty environment is a choice and inheritance is another one.
The package never mutates `os.environ`.

### The child's stdin has three states

`stdin=b"..."` writes the payload to the child, `inherit_stdin=True` gives
the child the CALLER's own stdin, and neither gives it the empty device: it
reads nothing and sees an EOF at once. A payload and an inherited stdin
together are refused - a child has one stdin, and two sources for it are two
different promises.

The third state is there for a consumer whose child inherits the caller's
stdin - `chatgpt-use`'s shell facade starts its shell that way, and a port
that turned it into the empty device would change what the command may
read. The library does not have to know WHICH consumer wants it; it has to
be able to say it.

### Capture completeness has one definition

| Word | Meaning |
|---|---|
| `complete` | the captured bytes are the WHOLE output |
| `partial` | the captured bytes are a PREFIX of the output, for any reason |
| `truncated` | the BYTE CAP is why |
| `stopped` | WE stopped the child - the deadline, the flag, or a cap that reached it while it was still running. A child that REFUSED the signal stopped nothing, and a GROUP that could not be stopped is not a stopped group either: the result says so in `left_running` |

A spawn failure has no output at all, so it is neither complete nor partial.
A capture that FAILED - a pipe that could not be read - is partial and is
not a truncation: no limit was reached, so no limit is what shortened it.

A cap the child reached ON ITS OWN - it wrote more than the cap and finished
a moment later - stopped nothing, so the run is not stopped even though the
output is a prefix. The return code is what says which of the two happened:
no return code means we stopped the child.

## The outcomes

The set is closed, and each end is its own type:

| Outcome | What happened | Return code |
|---|---|---|
| `Exited` | the child ran to its own end | the child's own, zero or not |
| `TimedOut` | the deadline stopped it - a child that was still alive when the answer came is handed back | none - it never chose one |
| `Cancelled` | the caller's flag stopped it - a child that was still alive when the answer came is handed back | none |
| `Capped` | the byte cap stopped it, or its output hit the cap | the child's own if it finished on its own, none if the cap stopped it |
| `CaptureFailed` | the pipe failed under the reader, so the capture is a prefix | the child's own if it had already finished, none if the failure stopped it |
| `IncompleteCapture` | the child finished, but the capture did not: the pipe never reached EOF, usually because a descendant held it open | the child's own |
| `SpawnFailed` | it never started | none |

### The result refuses the combinations it does not allow

`RawResult` validates itself: an exited run always carries the child's own
exit status, a run we stopped never carries one, a spawn failure carries
neither an exit status nor any output, and the captured output is bytes. A
value that could not come out of a run is refused where it is built, and not
in every consumer that reads it.

A spawn failure is NOT a non-zero exit, and it says why: `SpawnFailureKind`
separates a missing executable (a name that does not exist) from a permission
failure (a command that exists and cannot be run) from any other operating
system refusal, and carries the `errno` and the message.

### The exit status is the child's own, or it is nothing

The exit status is taken from the operating system with `waitpid`, and NOT
with `Popen.wait()` or `Popen.poll()`: when the child has been reaped by
somebody else, CPython turns the `ECHILD` into the status 0 - so a command
that failed would be reported as a command that succeeded. A run that cannot
know the status says so: it raises `ChildProcessError` instead of reporting a
status that was made up. The runner never reports a zero it did not get.

## The two strategies

The strategy says how the child is stopped, and the runner keeps the promise:

| Strategy | How the child is started | What it stops |
|---|---|---|
| `OwnedProcessGroup(drain_grace=...)` | in a FRESH session, so it leads a group of its own | the processes that are still IN that owned group |
| `DirectChildOnly()` | in the CALLER'S session and process group, as any plain child | the direct child, best effort; `killpg` is NEVER called |

There is no cgroup, no namespace and no service manager here. The ownership
boundary of an invocation is the PROCESS GROUP it created, and the group is
identified by the leader's own number - so a supervisor that is killed
leaves nothing behind but its children, and no directory for a later run to
guess about. A group is NOT a tree: a descendant that calls `setsid()` or
changes its process group leaves the group and is not stopped, and the
library says so in `capabilities().limits` and here rather than in one
footnote.

The owned group is settled on EVERY ending: when the deadline arrives, when
the capture did not finish after the drain grace, and when the run finished
on its own and the capture was complete. A descendant that held the pipe
open does not outlive the run that started it, and neither does a
descendant that closed the pipe it inherited and went on working. The
direct-child strategy never signals a group, so a descendant that holds the
pipe open keeps running there - that is the promise of that strategy, and
not an oversight.

THE GROUP IS LOOKED AT TWICE, AND STOPPED IN BETWEEN. The members of the
group are read out of `/proc`, and the read is a SNAPSHOT: a member that
forks while the read is made leaves a child the read cannot see. So a group
that looks empty is looked at again, and only two looks in a row that find
nothing running make the group empty. A HARD STOP goes out between the two
looks - while the ownership can still be proved - and that is what catches
the child a look could not see. The look is still a look and not a proof: a
member that forks after that stop can still leave a child the last look
cannot see. A process group is not a containment mechanism, and the
library says what it does instead: the group is not left behind on
purpose, and a group that could not be stopped comes back with its handle.

AND A HARD STOP THAT DID NOT GO OUT IS NOT A STOPPED GROUP. The hard stop
is refused when the ownership cannot be proved or when the signal is
refused, and the two empty looks that follow do not take that away: a look
is a snapshot, and a member that forked while one of them was taken is not
in it. So a group whose hard stop was refused is not reported as stopped,
and the handle comes back to the caller - who may stop the group itself.

A pipe that FAILS under the reader stops the child too, in both strategies: a
pipe nobody reads blocks the child that writes to it, so waiting for that
child would be waiting for ever. The failure is its own outcome, and not a
cap and not a timeout.

A group kill is not a containment mechanism: a descendant that left the group
on its own is not stopped by it, and a successful `killpg` on Linux means the
signal reached AT LEAST ONE member of the group. The drain grace belongs to
the group strategy, because it is the only strategy with a drain to bound: it
is how long the pipe readers are given to reach EOF after the child is gone.

THE STOP OF THE GROUP IS ANSWERED ON ITS OWN, and the answer is not the
leader's. A group kill that the operating system refused - a member that
changed its credentials, and nothing in the group the caller may signal -
leaves the group where it was, and the run says so: the group is handed back
with its leader unreaped, and the end of that leader is never read as the
end of the group. A group kill that reached the group is what the runner
reports as a stopped group, and the two facts - the leader's end and the
group's stop - are kept apart all the way to the caller.

And a group whose OWNERSHIP was lost is not a stopped group either: the
leader is not waitable any more, so the number the group is identified by
may name another group, and the library neither reaches for it nor reports
it as stopped.

The owned group is stopped GRACEFULLY FIRST: it is asked to end with SIGTERM,
and the survivors are killed with SIGKILL once the termination window is
gone. That window is the RUNNER's own - it is a stage of the cleanup and not
a parameter of a command - so a caller names only the drain grace, and the
cleanup it gets is the cleanup the library promises. The window is bounded,
so the escalation cannot run for ever. The grace belongs to the
GROUP and not to the leader: the whole window passes, whatever the leader
does, because the descendant that is shutting itself down cleanly is what
the grace is for - and a leader that ends in the first millisecond does not
shorten it. The ownership of the group is proved AGAIN before the kill: the
grace is a delay, and a leader that somebody else reaped in the meantime has
a number that may be somebody else's now - so the group is left alone rather
than reached for, and a late kill never lands on a stranger.

## The backend, and what it guarantees

Everything that is the operating system's lives in one module,
`process_kit.backend`: the spawn options a strategy needs, the signals it may
send, the way a group is stopped, and the questions that have to be asked of a
leader without reaping it. The runner asks that module questions and does
not call the operating system itself, so a second platform is a second
module and not a second runner.

`capabilities(strategy)` says what the backend on THIS host does, and what it
cannot do:

```python
from process_kit import OwnedProcessGroup, capabilities

report = capabilities(OwnedProcessGroup())
print(report.mechanism)  # 'posix_process_group'
print(report.signals_process_group)  # True
print(report.limits)  # what the mechanism does NOT keep
```

The report is per strategy, because the strategy is what picks the
mechanism, and the limits are part of it and not a footnote: a descendant
that left the group on its own is not stopped, a group kill reaches at least
one member and not every one, a member that changed its credentials may be
beyond the caller's rights, and the direct-child strategy signals one
process, is not waited for after the deadline, and hands a child it could
not signal back to the caller.

The report says what the strategy DOES and not what it achieves: a group
signal reaches the members that are still IN the group, and the field is
named after the signal for that reason.

And the report is per READER, and not only per strategy: the limit of the
LISTING belongs to the reader that does the listing. A reader that may
trace every process sees what a reader that may not cannot see, so the
limit of the listing is named only where the listing is not the whole truth
for THIS process - a report that named it for a reader that sees everything
would refuse a strategy the host supports.

## One finalization path

A normal exit, a timeout, a cancellation, a byte cap that reached the child,
a pipe that failed under the reader, a capture that never finished and a
CONTEXT EXIT - an exception on the way out - all end in the SAME place, and
they end in the same order: the child is stopped the way the strategy
promised, the pipes are given their bounded window, the group that outlived
the child is settled, and the leader is reaped last - while its number, and
the group it leads, are still ours.

The pieces live in one place each, and each of them owns one thing.
`command.py` says what to run, `supervision.py` says how it is supervised,
`backend.py` answers the questions about the operating system,
`capture.py` owns the pipes, the payload and the byte cap, `lifecycle.py`
owns the ONE lifecycle and the finalization, and `runner.py` is the
composition: it starts the child, waits, and hands the run to the
lifecycle. The backend answers and the lifecycle decides, so every question
about the operating system has ONE implementation.

A context exit is one of the endings and not a way around them: the error
that broke the run is the one that travels to the caller, and a failure of
the cleanup is reported beside it and never over it. A child that refused
the signal is not lost behind the error - the handle travels with it, and
the caller owns the child from then on.

A cleanup that FAILED is a last attempt and not a surrender. The group is
asked to end once more - hard, and while the leader is still ours - and a
leader that is gone is not a group that is gone: the descendants of an
owned group stay in it after the leader left it. So when the group could
not be reached, the handle comes back with the error, and the leader stays
UNREAPED: its number is what the group is identified by, and a group that
outlives the run is a group nobody owns. The caller stops it with
`stop_left_running`, and the number it stops is the one the library kept
reserved.

The stops are idempotent: a stop that finds nothing to stop is not a
failure, so the path that settles the group twice - the deadline and then
the capture that did not finish - is the same path twice and not a race.
The successful exit settles the group once, and it settles it the same way.

And a handle that the SECOND stop made STALE is dropped. The handle comes
back when the first attempt to stop the group did not reach it; the second
attempt - the hard one that settles the capture that did not finish - may
reach it, and then the group is stopped. A handle about a group that is
already stopped is not the caller's to stop, so it is dropped, and the
leader is reaped instead of being left behind as a zombie for the caller
to clean up.

## The cleanup has a bound, and the bound is a number

The windows the runner spends on its own - the termination window, the reap
window, the tail window and the settle window - live in ONE place
(`process_kit.budgets`), and nowhere else. They are not part of the public
contract: a caller that had to name them would be carrying the runner's
states around, and the runner's states are the runner's business.

The promise they add up to is a BOUND: the cleanup of a run cannot take
longer than the sum of the windows. With the library's own windows that is
**3.7 seconds** after the deadline: the termination window, the reap
window, the tail window and the drain window - whose length is the LARGER
of the settle window and the caller's own drain grace, so a drain grace of
your own that is longer than the settle window adds the difference and no
more.

THE CLEANUP HAS ONE DEADLINE. The stages do not each carry a window of
their own that they may spend on top of the others: the phase has one
monotonic deadline, every stage inside it is given what is LEFT of it, and
the cleanup as a whole cannot take longer than the bound above. A stage
that added a window of its own would push the answer past that bound
without anybody noticing.

So the answer to "how long can `run` take after the timeout" is: the
deadline, plus that bound, and never longer. The bound is computed by the
library, and a test proves it on a real child that ignores SIGTERM - a
hostile child does not stretch the cleanup, and the cleanup of a run is
never open ended. A tree that survives its leader is the harder case: the
leader ignores the SIGTERM and the descendant ignores it too, and the
cleanup still stays inside the bound.

## How the two consumers map the outcome

The mapping is the CONSUMER's, and it is the consumer's own contract. It is
recorded here so the two are not confused with each other.

`chatgpt-use` keeps its own vocabulary (`End`: `exited`, `timed_out`,
`cancelled`, `capped`, `pipe_held`) and its own port (`ProcessOutcome`, with
`end` as a string and `missing` as a flag). Its bounded capture decodes the
bytes with `errors="replace"`.

`agent-isolation` keeps its own result (`Result(rc, out, err)`) and its own
mapping:

| Outcome | `agent-isolation` | `chatgpt-use` |
|---|---|---|
| `Exited` | the child's own return code | `exited` |
| `TimedOut` | 124, with the timeout diagnostic and NO captured output | `timed_out` |
| `Cancelled` | the caller's own contract | `cancelled` |
| `Capped` | the caller's own contract | `capped` |
| `IncompleteCapture` | the caller's own contract | `pipe_held` |
| `CaptureFailed` | the caller's own contract | the caller's own contract |
| `SpawnFailed`, missing | 127, `command not found` | `missing=True` |
| `SpawnFailed`, other | 126, the operating system's reason | `missing=True` |

A timeout in `agent-isolation` returns NO captured output today, and the
library's partial bytes must not turn that into one: the consumer maps the
outcome, and it keeps its own promise.

### The rest of each consumer's contract stays its own

The mapping above is about the OUTCOME. The rest of each consumer's
behaviour is the consumer's, and the library does not take it over:

- `agent-isolation` keeps its own environment policy (its sanitized
  environment), its own dry run, its own `surrogateescape` decoding and its
  own exit codes - 126, 127 and 124 are ITS vocabulary, and the library
  never invents one.
- `agent-isolation` keeps `DirectChildOnly`: it stops the direct child, and
  a port must not silently turn that into a group kill, which reaches more
  processes than the consumer promised.
- `chatgpt-use` keeps its own bounded capture and its own browser process
  lifecycle. The browser lifecycle is not process mechanics, and it does not
  move into this library.
- `chatgpt-use`'s shell facade inherits the caller's stdin, and the
  library's third stdin state is what keeps that promise on a port.

The rule is the same in every direction: the library provides the
mechanics, and the consumer keeps the policy. A port that changes a
consumer's promise is not a port, and each adapter gets a parity test
before the old implementation is removed.

## The contract matrix

The rules above are the contract, and the two consumers check them against
the library they pin. `docs/contract-matrix.md` is the MAP: every contract,
the library's own proof of it, and the test in `chatgpt-use` and in
`agent-isolation` that checks the same promise - and the gaps, where a
consumer checks nothing about it yet.

The map is CHECKED, not written and forgotten: `tests/test_contract_matrix.py`
reads it, and a name in it that does not exist - a library test that was
renamed, or a consumer test that is not there at the pinned commit - fails
the library's own suite. A malformed row, a reference that is twice in one
cell, a reference that names a file and not a test, a cell that carries text
around its references and a gap list that is not the gap list of the table
fail it too.

WHAT THE MAP IS NOT YET: a cross-repository compatibility gate. Both
consumers pin a RELEASED wheel of this package, so a change made here
reaches a consumer when it is released and the consumer bumps its pin, and
not before - the consumer's own test runs against the wheel it pins. The
checker proves that the promises and the proofs of the map are still there;
it does not run a consumer's test against this branch, and a name that
exists proves neither what the test means nor that the test runs this
library. The ENFORCEMENT - the wiring that makes a change here arrive in a
consumer as a broken test - is `chatgpt-use` #85 and `agent-isolation` #86,
and this map is the inventory they are built on: it keeps every promise,
every proof and every gap from going stale.

The gate has nine rules - the pinned commit and nothing else, fail closed in
CI, an explicit offline skip for a developer and never for a wrong answer,
a server that answered and stayed down, a TLS failure or an error the
checker does not know, bounded network work under ONE budget for the two
consumers, a complete matrix, a reference that names ONE file of the tests
and ONE declaration in it under the naming convention of the two
repositories, exact gaps, no claim of semantic equivalence and no runtime
coupling - and they are written out one by one in
`docs/contract-matrix.md` under "The invariants".

THE CHECKER IS A STATIC INVENTORY, AND NOT A SIMULATOR OF PYTEST. It
proves that a DECLARATION with the name of the map is in the file the map
names, at the pinned commit, read with the parser of Python, and it runs
no code of a consumer. It does not prove that pytest COLLECTS that
declaration: the configuration of pytest, the `conftest.py` of a consumer,
its plugins, its hooks, its `testpaths` and its `norecursedirs` are the
business of the pytest of the consumer, in the environment of the consumer,
and the checker reads NONE of them. The proving of a collection is the work
of the CI of the consumers themselves, and it is the work of
`chatgpt-use` #85 and `agent-isolation` #86.

Only the files the matrix NAMES are asked for, with the same machinery, the
same retry policy and the same budget: a file nobody named is not a file
of this check, and every request that is not asked for is one more way to
fail. A file that is not there at the pinned commit is a FAILURE, and no
other commit and no branch is asked about it.

## The compatibility matrix

`docs/compatibility-matrix.md` is the MAP of the proposed workload
Supervisor against the two consumers: every contract of the table above is
mapped to a verdict out of six - supported as-is, supported by an adapter,
needs a separate capability or profile, incompatible (it stays where it
is), not yet proven, or answered elsewhere - and every row that is not
supported is a BLOCKER or an explicit non-goal of the ADR of #18, and not
a remark.

The two consumers have SEPARATE results, and they are not the same answer:
the session daemon of `chatgpt-use` is a descendant of the CLI that started
it, so a cgroup stop reaches it, and the scope of `agent-isolation` stays
with the agent's own user manager. The map says which measurement each of
those verdicts rests on, and the measurement is in `experiments/`.

It is a MEASUREMENT and a JUDGEMENT about a model that is not written yet:
it changes no runtime, no consumer and no unit. It is checked by
`tests/test_compatibility_matrix.py`, which proves that the map is well
formed, that it drops no contract, that a verdict which is not supported
names a blocker, and that every consumer test the map names is a
DECLARATION at the pinned commit. The check runs no code of a consumer, and
it is not a cross-repository compatibility gate: it does not run a
consumer's test against this branch.

## The ADRs

The workload Supervisor of the compatibility matrix above is a DECISION
before it is a program, and the decisions are written down in
`docs/adr/`:

- `docs/adr/0001-invocation-boundary.md` is the invocation boundary of
  #15: the threat model of the unprivileged caller, the four candidates
  and the three that are rejected, and the narrow channel that is chosen -
  a fixed root-owned systemd unit with a UNIX domain socket, the peer's uid
  as the identity, a closed set of request fields and a root-owned policy
  for everything else;
- `docs/adr/0002-workload-supervisor.md` is the ADR of #18: the
  architecture and the API of the Supervisor, the evidence it stands on,
  the lifecycle and its states, the launch protocol and the credential drop
  that #14 measured, the host matrix, the rejected alternatives and the
  GO/NO-GO with the conditions that are still missing.

Neither ADR is an implementation, and neither is a promise that the two
consumers may adopt the Supervisor: the compatibility matrix above says
that `chatgpt-use` and `agent-isolation` are NO-GO, and the ADR says the
same in the same words.
## The release audit

The snapshot of the release lives in ONE machine-readable file,
`compatibility.toml`: the identifiers of the consumers, the immutable
commits they are audited at, the releases they pin, the named suites and
the evidence level of each. It holds the facts that cannot be discovered
at runtime, and nothing else: a version, a digest and a pin are DERIVED
from the package metadata, from the artifact itself and from the metadata
of the consumer, and the manifest holds the EXPECTATION of them.

THE RELEASES ARE MANY, and not one: a consumer advances its pin in a
reviewed change of its own repository, and the consumers do not advance
together. The manifest holds every release a consumer pins - the version,
the artifact and the digest of it - and every one of them is downloaded
and hashed by the check, so that the digest of a release is a claim and
not a decoration. Each consumer names the release it pins.

The small tool in `tools/release_audit` does four things, with the
standard library and nothing else:

- `check` compares the snapshot with the facts: the pin of a consumer
  against its own metadata, the digest of an artifact against its bytes,
  the suites against the checkouts, and the default branch of a consumer
  against the commit it was audited at. Every check answers PASS, FAIL,
  SKIPPED or UNAVAILABLE, and it says which evidence it carries - static,
  library, consumer or host. A check that did not run is never a pass.
  A suite that is asked for by name is a suite of the manifest: a name
  that is not there runs nothing at all, and a check that ran nothing is
  a FAIL. A suite that was asked for and did not run - because the
  checkout of its consumer was not given, or because it was not asked to
  run - keeps the gate from being green, and the gate says which one it
  was.
  The pyproject of a consumer and its lock file are ONE dependency
  snapshot: the check reads both, and a consumer whose two files name two
  different artifacts is a FAIL, and not a source that is read first and
  believed. A consumer that locks must declare its pin in its metadata
  as well: a pin that is in one of the two halves of the snapshot and not
  in the other one is a FAIL too, and the audit says which half is
  missing it. EVERY DECLARATION OF THE PACKAGE IS READ: a metadata that
  states the package twice - in the dependencies, in the optional
  dependencies or in a dependency group - says twice what it wants, and
  two declarations that do not say the same thing are a FAIL, and not the
  first one that was read. The candidate artifact must be the wheel of
  THIS package: a wheel of another package is a FAIL, and the checks that
  follow it are not run.
- `render` writes `docs/release-matrix.md` and the rows of the pins out
  of the manifest, and `render --check` fails with a diff when the
  checked-in document is stale.
- `verify-artifact` hashes a wheel, compares the digest with the one that
  is expected, and holds the package of the wheel to the package of the
  manifest: the artifact the consumers pin is the artifact of THIS
  package, and a wheel of another package is a FAIL even when its version
  and its digest are right.
- `propose-updates` prints the patch that moves a consumer's pin to the
  published artifact of the candidate's version: the URL of the release
  and the digest of the bytes that URL serves are read out of the release
  itself, and the release must carry the same code AND the same install
  metadata as the candidate that was evaluated: the METADATA, the WHEEL
  and the entry points of a wheel say what is installed with it, and a
  release that says something else installs differently. A release that
  is not published yet has no bytes to pin, and the proposal is refused. It prints the patch and touches nothing:
  the pin of a consumer advances only in a reviewed change of the
  consumer's own repository. The patch is a WHOLE dependency snapshot: a
  consumer that locks gets its lock file updated too, with the resolver of
  the consumer itself, in a copy of the checkout - the original checkout
  is not written to - and the result is checked with `uv lock --check`
  before it is printed. A lock file that did not come out, and a lock file
  that still names another artifact, end the proposal: a half updated
  snapshot is not published at all.

The workflow `.github/workflows/compatibility.yml` builds the candidate
wheel ONCE, installs THAT wheel in the environment of each consumer, runs
the consumer's own parity tests against it, and reports the three kinds of
evidence apart. A value of the manifest never reaches the shell of a
workflow as code: it is passed as an environment variable and quoted where
it is used. The privileged suites are NOT run by that workflow: a runner
label does not prove that a host is disposable, and they stay UNAVAILABLE
- with the reason - until a separately verified infrastructure runs them
on a host that is.

## The experiments

Three directories measure things the package deliberately does NOT do. They
are not part of `process-kit`, nothing in `src/process_kit` imports them or
knows they exist, and they are excluded from the lint rules that the package
itself is held to.

- `experiments/cgroup_v2` measures what a supervisor can do with a cgroup
  v2 subtree: the ownership of a workload that leaves its session and its
  process group, the window of the attach path and the barrier that closes
  it, the `clone3(CLONE_INTO_CGROUP)` this kernel accepts and does not do,
  the whole-workload stop with one write, and the boundary that is a
  permission boundary and not a kinship one.
- `experiments/host_root` measures the containment of a ROOT supervisor
  inside a systemd system unit with `Delegate=yes`, over a workload that
  runs under a dedicated unprivileged host uid and gid: that the workload
  cannot migrate itself out of its cgroup, that its descendants stay in the
  cgroup through `setsid(2)`, reparenting and the exit of the leader, that
  one write to `cgroup.kill` stops the whole workload and the empty state is
  observed independently, who cleans up when the supervisor is SIGKILLed
  under `KillMode=control-group`, and that every partial failure fails
  closed.
- `experiments/namespaces` measures which isolation layers can be enabled
  INDEPENDENTLY around an owned workload - the six namespaces the issue
  names (user, mount, PID, network, IPC, UTS) and seccomp beside them -
  against the baseline of `host_root`: that a profile enters exactly the
  layers it names and no others (the measurement is the inode of every
  namespace), that on an unprivileged host the other namespaces exist only
  inside a user namespace, that the PID namespace's local pid is never the
  host pid, that an empty network namespace is not a deny policy unless it
  cannot be left, and that a seccomp profile which cannot be installed
  fails closed. The architectural split supported by the evidence is systemd
  + cgroup v2 for lifecycle, Bubblewrap for the per-launch
  namespace/filesystem sandbox, and libseccomp only for an additional
  per-launch syscall policy that the unit-wide `SystemCallFilter=` cannot
  express; direct `unshare` is research-only.

  This directory is a measurement base for #8, not completion of #8. Two of
  the open items are now measured against ONE pinned external consumer and
  only against it: its syscall policy (`docs/syscall-policy.md`) and its host
  PID producer/consumer inventory (`docs/pid-inventory.md`). The inventory
  is checked for completeness AND for correctness (the class of a callsite
  is derived from the code, not read back from the table), but the
  acceptance criteria of issue #35 are NOT met yet: the pinned consumer
  still has a `kill(pid)` fallback in its bound wrapper, so
  **issue #35 stays open** - naming the fallback is not removing it, and
  closing it needs a change in `agent-isolation` and a moved pinned SHA.
  The privileged root-Supervisor integration and the root-Supervisor
  user-namespace model remain unproven. No production default, consumer
  behavior or completed production ADR is declared here.

Their recorded scenarios were measured on real booted hosts - an Ubuntu 24.04
guest under KVM for the first two, and an unprivileged Fedora host for the
third. Privileged or policy paths that were not run remain `not-tested`.
Each experiment says what it does NOT prove. The second one does not claim that a cgroup
isolates two workloads from one another: it is a membership and a
termination boundary, and the filesystem, the signals, the network and the
kernel are outside it. The third does not claim that a namespace is a
security boundary between two workloads, and it does not answer whether the
root Supervisor needs a user namespace: that is the backend decision of #6.

## Development

The package is developed HERE, with its own lock, its own pinned tools and
its own CI: the contract suite runs on real child processes on every change,
and the wheel smoke test proves that the built artifacts install and run
outside this checkout.

The package is deliberately NOT a RUNTIME dependency of `chatgpt-use` yet:
a published wheel must not carry a dependency the published code does not
use, and the release that the consumers pin is published here - see "The
release".

## Licence

MIT - the licence the CODE was cut out with travels with the code:
`Copyright (c) 2026 leeguooooo`. It is the package's own file,
`src/process_kit/LICENSE`, and the wheel ships it; the repository's own
`LICENSE` is the repository's, and the two name the same person under two
names. The package's own test keeps the licence, this README and the
metadata from drifting apart: a package that claims a different holder
than the one its licence names is a licensing question nobody answered on
purpose.
