# The cgroup v2 workload lifecycle: an experiment

This directory is an EXPERIMENT, not a package and not a part of
`process-kit`.  The package says in its own contract that it knows
nothing about cgroups, namespaces or service managers, and that stays
true: nothing in `src/process_kit` knows this directory exists.  The
experiment lives here because it is a question about the operating system,
and the answer belongs to nobody but the operating system.

The question is the one of issue #7 of this repository: **can a supervisor
own a workload with a cgroup v2 subtree, without a race at the start and
without a second authority over the same subtree?**  The short answer the
experiment gives is yes for the ownership and the stop, no for the race
free start on this kernel, and for containment a careful answer: a
workload of the SAME uid walks out of the subtree, and a workload of
ANOTHER uid is refused by the kernel.

Everything below was MEASURED on the host described in the next section.
Every MEASUREMENT in this file comes out of a scenario that prints one line
of JSON, and every scenario is run by a test that says what the measurement
means.  The version thresholds and the exit codes in this file are facts
about the kernel and about the code, and not measurements.

## The host it was measured on

- Linux `7.2.10-200.fc44.x86_64`, cgroup v2 (unified hierarchy), the
  mount at `/sys/fs/cgroup`.
- The supervisor runs as an unprivileged user (uid 1000).  The subtree it
  may create is the one the user manager delegated:
  `/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/hc-hold-e32afad1.service`.
- The controllers on offer there: `cpu`, `io`, `memory`, `pids`.
  `cgroup.kill` exists (Linux 5.14 and later).

## The two managers, and why there are two

A subtree has exactly ONE manager in this experiment, and the manager is
the one that created it.  That is a RULE OF THE EXPERIMENT and not a rule
of the kernel: Linux does not give a cgroup an owner, and another process
with the rights may write to it and stop its members.  What the kernel
does enforce is the PERMISSION: who may write to `cgroup.procs` and who
may write to `cgroup.kill`.  The experiment measures both ways of being
that manager and never mixes them:

- **The direct manager.**  The supervisor creates the subtree itself and
  owns it.  It needs a delegated cgroup, and for the race free start it
  needs a user namespace and a cgroup namespace of its own.
- **The user manager.**  The supervisor asks the user manager for a
  scope (`systemd-run --user --scope`) and the user manager owns the
  subtree.  The scope was measured at
  `/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/poc-scope-<pid>.scope`,
  owned by uid 1000 - the user manager runs as the same user - holding
  exactly the one member it was given, and stopped with
  `systemctl --user stop`, which removes the cgroup with the unit.

The direct manager and the user manager never overlap: the direct
manager's subtree is created by the supervisor, the scope is created by
the user manager, and neither of them adopts the other.

## What the experiment found

### 1. The cgroup owns the workload, not the process that started it

The leader of the workload forks two descendants, each of them calls
`setsid(2)` and so gets a session and a process group of its own, and
then the leader exits.  Measured:

- the leader is gone;
- both descendants are still members of the subtree;
- each of them has its own session and its own process group
  (`session == pid`, `pgrp == pid`);
- both were reparented (`ppid` is no longer the leader).

A process group is a property of the PROCESSES that are in it, and it
does not die with its leader: a group lives as long as it has members.
The descendants left the group of the leader with `setsid(2)` - each of
them has a session and a group of its own now - and the group of the
leader says nothing about them any more.  The cgroup says something
about them without asking them: they are still in the subtree, and the
subtree is still there, and the leader that made it is gone.  This is
the difference between a process group and a cgroup, and it is the
reason the package and a cgroup are two different things.

### 2. The window of the attach path is real, and it is measured

The attach path is `fork`, then write the pid into `cgroup.procs`.
Between the two the child exists and is NOT in the subtree.

Measured, without a barrier: the child wrote its marker BEFORE the
attachment, and the cgroup it was in when it wrote it was the caller's
(`0::/`), not the subtree.  The user code of the workload ran outside
the workload.

Measured, with a barrier (the child waits for a gate before it runs a
single instruction of the WORKLOAD's own): during the window the marker
did not exist and the child was not in the subtree; after the gate was
opened the code ran and the cgroup the code ran in was the subtree
(`0::/poc-race-barrier-<pid>`).  The barrier closes the window for the
USER's code.  The child process itself is outside the subtree until the
attachment, and no barrier in user space can change that.

The gate is a token, and it is read WHOLE: the forked process reads it
before it runs the code of the workload, and the program itself reads it
again before it dispatches a workload.  The bootstrap of the child (the
interpreter, the reading of the token) runs before the gate, and the
WORKLOAD does not: a byte of the token, a wrong token and the end of
the pipe all keep the workload out - a supervisor that dies before it
opens the gate does not release the workload.

### 3. clone3(CLONE_INTO_CGROUP) does not place the child on this kernel

This is the headline finding, and it is a negative one.

- **Outside a cgroup namespace** the call is refused with `EPERM`: the
  errno is what the kernel said, and the experiment reports it as a
  refusal.  The CAUSE of the refusal was not measured: the call is
  placed by the ordinary rules of the cgroup v2 hierarchy, and the
  experiment does not claim which of them was not met.
- **Inside a user namespace and a cgroup namespace** (the privilege model
  the experiment wants) the call SUCCEEDS - it returns a pid - and the
  child is NOT in the target cgroup.  It is in the cgroup of the caller.
  Measured three ways, all agreeing:
  - the parent's view of `/proc/<pid>/cgroup`: `0::/`;
  - the child's own view, written by the child itself: `0::/`;
  - the target's `cgroup.procs`: empty.

  This contradicts the documented behaviour of the flag, and the
  experiment does not explain it away: it measures it and refuses it.

  The refusal is not explained away, and it is not corroborated from
  outside either: the C reproduction and the privileged container this
  finding was first seen in are NOT part of the experiment, nothing in
  this directory reproduces them, and no test checks them.  The reason
  for the behaviour is not known here.

**The consequence for the design:** the placement is never taken on
faith.  `spawn_clone3()` VERIFIES that the child is in the subtree
after the call, and a child that is not there is refused with the
evidence - the child is killed and reaped, and the refusal says which
cgroup the child was really in.  A workload that is not owned is not
reported as a workload.  There is no silent fallback to the attach path:
the two are different named paths, and a host that cannot do the race
free one is told so.

The placement has THREE answers, and they are apart on purpose:

| The answer | What it means |
| --- | --- |
| `PLACED` | the child is in the subtree, and the placement is proved |
| `EXITED` | the child had already left when the placement was checked - the kernel does not list a dying task in `cgroup.procs`, so its absence is not a proof that the kernel did not place it |
| `MISPLACED` | the child is alive and it is somewhere else - this is a failure of the kernel, and it is refused with the evidence |

The answer travels with the pid: `spawn_clone3()` returns the pid AND
the placement, so a caller that needs a workload that is still there can
tell the two apart instead of reading a spawn of a child that had left
as an ordinary success.  The MEASUREMENT path (`clone3_into()`) never
refuses a placement - it measures it - and the scenario records the
answer.  An `EXITED` answer counts as a run only when the program
proved that it ran: the marker the program wrote is the proof.

The program itself is checked as well, and the check is made BEFORE
anything is done: an empty argv, an empty executable and an argument
that is not a string are refused with a `ValueError`, before a
descriptor is made and before a child is started.  A program that
cannot be run is not a workload, and the caller hears about it instead
of a child that fails in the middle of its own bootstrap.

### 4. One write stops the whole workload, and the stop is idempotent

The members of the workload ignore `SIGTERM` on purpose, and one of them
is moved into a NESTED cgroup, so that a stop which only reaches the top
of the subtree would be caught.

Measured after `cgroup.kill`:

- both members were RUNNING before the stop (`S`/`R` - a zombie would
  have made the stop look good without the stop doing anything);
- both members were dead (`Z` - killed, not yet reaped);
- the subtree was ALREADY empty while the two zombies were not reaped:
  `cgroup.procs` was empty and `cgroup.events` said `populated 0`;
- the subtree was `EMPTY`, and the nested cgroup was empty too;
- the kill of an already empty subtree was accepted, and the subtree
  stayed empty.

The `Z` matters, but not the way one would guess: a killed child is a
zombie until it is reaped.  A zombie is not a LIVE task of the cgroup,
but it is not detached from it either: after the exit a process stays
ASSOCIATED with the cgroup it belonged to at the time of the exit until
it is reaped, and yet the kernel does not list it in `cgroup.procs` and
does not count it as live, so a cgroup that holds nothing but unreaped
zombies is empty by the kernel's own measure and can be removed.  That
is why the subtree of the killed workload read `EMPTY` before the reap.
The reap is still the right thing to do - a zombie is a task of its
parent, and a supervisor that does not reap its children leaves them
behind - but the cgroup does not wait for it, and it is not the
emptiness of the cgroup that asks for the reap.

### 5. The boundary is a permission boundary and not a kinship boundary

This is the honest negative result of the experiment.

A workload of the SAME uid can move ITSELF out of the subtree: it writes
its own pid into `cgroup.procs` of a sibling subtree that the
supervisor owns, and the kernel lets it.  Measured: the workload left
(`containment: ESCAPED`), and the sibling took it.

The same attempt towards a cgroup the workload does NOT own - the root of
the real hierarchy, which belongs to root - is REFUSED with `EACCES`.
The kernel enforces it.

So: on this host, and for the two attempts that were measured, a cgroup
v2 subtree held a workload of a DIFFERENT uid, and held nothing against
a workload of the SAME uid.  That is what was measured here, and not a
promise about every host and every workload: containment of an untrusted
workload needs a uid the workload does not have, or a subtree that the
workload cannot write to.  `setsid` does not help, a new process group
does not help, and the cgroup alone does not help.

### 6. A workload of ANOTHER uid does not get out

The same write, by a workload that is somebody else, is refused.

The sandbox maps a RANGE of ids into the user namespace when the host
gives this user a subordinate id range (`newuidmap(1)`): the supervisor
is uid 0 inside the namespace and the workload is uid 1 - a different
uid, with the permissions of a different uid.

Measured: the workload of uid 1 writing its own pid into the
`cgroup.procs` of a sibling subtree the supervisor owns.

- the write was REFUSED with `EACCES` (errno 13) - the file belongs to
  the supervisor's uid;
- the workload was STILL a member of its own subtree;
- the sibling took nobody.

So the boundary is now measured on both sides: the same uid walks out of
the subtree, and another uid does not.  A supervisor that wants
containment gives the workload a uid the workload cannot write the
subtree with - and on THIS host, with THIS subordinate id range, the
cgroup does that for it: the write of the other uid was refused with
`EACCES`.  That is what was measured here, and it is a permission
boundary of this uid mapping: a host that maps the ids differently, or
that gives the workload a uid the supervisor may write with, is a
different measurement, and this one does not speak for it.

The host has to give a subordinate id range for this.  Without one the
sandbox has a single uid, the scenario says "this host gives the sandbox
no second uid", and the test skips with that reason.  The measurement is
not faked.

### 7. The death of the supervisor is not the death of the workload

The supervisor is killed with `SIGKILL` - no polite signal, no chance to
clean up, no chance to stop the workload on the way out.  Measured:

- the workload was RUNNING before the supervisor died, and still RUNNING
  after it died - not a zombie with a `/proc` entry, which is what a
  stopped workload looks like for a while;
- it was still a member of the subtree;
- a DIFFERENT process - the one that owns the subtree - saw it from the
  outside and stopped it with one write to `cgroup.kill`.

The ownership of the subtree outlived the supervisor, and the subtree was
still recoverable by its owner.  This is the difference between a cgroup
and a process group: a group has no owner - anybody who may signal it
may stop it, with `kill(-pgid, ...)`, and it is only the processes that
are in it - while the subtree has one manager in this experiment, the one
that created it, and that one stopped the workload from the outside with
one write.  The kernel does not make the manager of a subtree the only
one who may touch it: the manager is a convention of the experiment, and
what the kernel enforces is the permission of every single write.  The
same is true of a process group: `kill(-pgid, ...)` asks the kernel to
signal every member of the group, and the kernel checks the permission
of every member on its own - a member the caller may not signal is
skipped, and the call succeeds when at least one member was signalled.
When NO member of the group may be signalled by the caller, the call
fails with `EPERM`.

One caveat, measured: the orphan is reparented to the nearest SUBREAPER,
and on this host that is the user manager (pid 1275), not init.  What
that reaper does with a process it cannot place in a scope of its own is
not a property of the cgroup, and it was not measured; what the
experiment measures is the window in which the subtree still owns the
workload, and the fact that the owner can still stop it.

### 8. Ownership and resource control are two different things

The subtree the supervisor owns has NO controllers of its own and NO
limits of its own (`pids.max`, `memory.max` and `cpu.max` do not
exist in it).  The controllers are the parent's decision: the parent
offers `cpu`, `io`, `memory` and `pids`, and the parent's
`cgroup.subtree_control` is empty, so the subtree gets nothing.  Owning
a subtree is not the same as limiting it, and the experiment is about the
first.

### 9. The daemon that left the group: the two stops are not the same stop

This is the measurement a consumer's promise about a reusable helper
rests on, and it is the `daemon` scenario.

The shape is the shape of a helper that outlives the command that
started it: the invocation leads a session and a process group of its
own, the daemon it starts leaves that group with `setsid(2)`, and the
invocation itself is over.  The daemon keeps running, and the two stops
are measured ON THE SAME PROCESS: the stop of the group the invocation
owned, and the stop of the cgroup the invocation was born in.

Measured:

- the daemon left the group of the invocation and leads a group of its
  own (`pgrp == pid`);
- the group of the invocation has NO member left - it is empty, and it
  is empty BECAUSE the daemon left it and not because it ended;
- the daemon is a member of the cgroup of the invocation, and it is
  still running after the invocation is over and reaped;
- the pid of the daemon in `cgroup.procs` is the HOST pid: `/proc/<pid>`
  names the same process;
- the stop of the cgroup reached it: it was `gone` after the stop, and
  the subtree was `EMPTY`.

So the two stops are two sets of processes.  A stop that owns a process
group cannot stop a helper that left the group - the group is empty and
the helper runs on - and a stop that owns a cgroup stops it.  A consumer
that promises to keep a shared helper alive has to be on the first side
of that line, and a workload Supervisor is on the second side of it.

## The limits of this experiment

- One host, one kernel, one privilege model.  The numbers are the
  numbers of that host.
- The clone3 finding is a finding about THIS kernel.  The experiment
  measures it three ways that agree, and it refuses the placement it
  cannot verify, but the reason for the behaviour is not known here and
  nothing outside the experiment corroborates it.
- The workload of the experiments is well behaved: it runs the code it
  was told to run.  The escape of section 5 is measured with a workload
  that is TOLD to escape; a workload that is not told anything was not
  measured.  The escape of section 6 is a workload that is TOLD to
  escape as well: the point there is not the escape, it is the refusal.
- The workload of section 6 runs under a second uid that the host lends
  this user (`newuidmap` and a subordinate id range).  A host without
  that range cannot run that measurement at all, and says so.
- RECOVERY AFTER A REBOOT was not measured: the experiment cannot reboot
  the host it runs on.  What survives a reboot is the delegation of the
  subtree, and that is the host's configuration and not the cgroup's
  doing.
- The systemd scope was measured with the USER manager, where the manager
  and the supervisor share the uid.  A system manager would own the
  subtree with a uid the workload cannot write to, and that case was not
  measured.
- `libcontainer` was not compared here: the spawn comparison of this
  experiment is between `clone3(CLONE_INTO_CGROUP)` and the attach
  path, which is the direct manager.  The comparison with libcontainer is
  the question of issue #6, and it is not answered here.

## Fail closed

Every refusal of the experiment says what the host cannot do and what to
do about it, and none of them is a silent change of plan:

| What | What the experiment says |
| --- | --- |
| No cgroup v2 | "this host has no unified hierarchy to own a workload in" |
| No delegation | "a subtree cannot be created there - delegate it, or run as root" |
| No `cgroup.kill` | "this kernel cannot stop a whole workload with one write" |
| `clone3` refused | "this process needs CAP_SYS_ADMIN in the user namespace that owns the cgroup namespace" |
| `clone3` accepted, child not placed | "the kernel did not do what the call promised" - with the cgroup the child was really in |
| A program that is not a program | "the program to run is empty" - the check is made before a descriptor is made and before a child is started |
| A subtree that somebody else created | "a subtree has exactly one manager, and this process did not create that one" |
| A handle made by hand for somebody else's subtree | "this handle was not created by this process: it belongs to another manager" |
| No second uid for the workload | "this host gives the sandbox no second uid" - the boundary against another uid is not measured here |
| No `cgroup.kill` | "this kernel cannot stop a whole workload with one write" |
| A sandbox that breaks AFTER the namespaces are entered | the run dies with 126 and says why - it does not run plainly as an unmapped uid |

The refusals are tested, not only written down: a host without a cgroup
directory to work in, a subtree that is not delegated and a kernel
without `cgroup.kill` are each refused with a reason.

## The criteria of issue #7, and where each one is answered

| The criterion | The answer | Where |
| --- | --- | --- |
| Descendants stay owned after setsid, the reparenting and the leader's exit | Measured: both descendants are still members, each with a session and a process group of its own | section 1, `ownership` |
| The workload cannot migrate itself out of the boundary | Measured ON BOTH SIDES: a workload of the SAME uid walks out (the boundary is permission, not kinship), a workload of ANOTHER uid is refused with `EACCES` and stays | sections 5 and 6, `migration` and `containment` |
| The spawn race is eliminated, or a safe barrier is proven, and unsupported kernels fail closed | Measured: without a barrier the code runs outside the subtree, with a barrier it runs inside it; `clone3` is refused when it is refused and REFUSED when it is accepted and does not place the child | sections 2 and 3, `spawn-race` |
| The whole-workload kill and an independent empty-state confirmation | Measured: one write stops the nested cgroup too, the subtree is `EMPTY`, the stop is idempotent | section 4, `kill` |
| The stop reaches what left the process group | Measured: the group of the invocation is empty, the daemon that left it is a member of the cgroup, and the cgroup stop reaches it | section 9, `daemon` |
| Supervisor crash and repeated cleanup have truthful outcomes | Measured: the subtree outlives the SIGKILLed supervisor and its owner stops the workload from the outside; the repeated stop is accepted | section 7, `kill` and `supervisor-death` |
| A host that cannot do it fails closed with actionable diagnostics | Measured and tested: no cgroup directory, no delegation and no `cgroup.kill` are each refused with a reason | the fail-closed table, `test_the_host_that_cannot_do_it_is_refused_with_a_reason` |
| The systemd and the direct manager are separate and never overlap | Measured: the scope belongs to the user manager and the subtree belongs to the process that created it | the two managers, `systemd` |
| No rootfs, namespace, daemon, database or production consumer migration | True: nothing in `src/process_kit` changed, and there is no rootfs, no daemon and no database | the contract of the package |

The namespaces of the sandbox are the PRIVILEGE MODEL of the direct
manager, not an isolation layer of the workload: the workload is not put
in a PID namespace, it is not given a rootfs, and the package learns
nothing about any of it.

## How to run it

```sh
uv run pytest experiments/cgroup_v2        # the proofs
uv run python experiments/cgroup_v2/scenarios.py host   # one scenario, one line of JSON
```

The scenarios run inside a user namespace and a cgroup namespace
(`run_in_sandbox.py`).  On a host that does not give unprivileged user
namespaces the scenarios run plainly instead, and the parts of the
experiment that need the namespaces are reported as refused rather than
skipped silently.  The `containment` scenario needs a second uid, and
the host has to lend one (`newuidmap` and a subordinate id range); a
host that does not is told so.

The scenarios are:

| Scenario | What it measures |
| --- | --- |
| `host` | what the host can do, and whether it is delegated |
| `ownership` | the descendants after setsid, reparenting and the leader's end |
| `daemon` | the helper that left the group: the group stop has no member left and the cgroup stop reaches it |
| `spawn-race` | the window of the attach path, the barrier, and clone3 |
| `kill` | the whole-workload stop, the nested cgroup, the idempotence |
| `migration` | the escape to a sibling subtree, and the refusal by a root owned one |
| `containment` | the same escape by a workload of ANOTHER uid, and the refusal by the kernel |
| `supervisor-death` | the workload after the supervisor is killed |
| `resources` | the controllers and the limits, and who decides them |
| `systemd` | the scope the user manager owns |

## The bugs the experiment found in itself

The scenarios are not a demonstration of a finished thing, and the bugs
below were found by the tests while it was being written, and then by a
review of the change that read the code the way a reader would.  Every
one of them is fixed, and every one of them is a bug of the MEASUREMENT
and not of the kernel:

- the non-barrier path of the attach passed a GATE OBJECT where a pid was
  expected, and the kernel answered `EINVAL` for a cgroup write - which
  looked exactly like a kernel refusal;
- the marker file was created with `mkstemp`, so it EXISTED before the
  code of the workload ran, and the "did the code run yet" question was
  answered by a file that was always there.
- the workload child REJECTED a mode it was given no arguments for, and
  exited with code 2 instead of staying alive.  The stop and the death
  of the supervisor were therefore measuring a process that was already
  dead - and they looked good.  The tests now read the STATE of the
  process (`S`/`R`) before and after the stop, so a corpse cannot pass
  for a workload any more.
- the manifest of the workload of another uid lived in a STICKY
  directory (`/tmp`), and a sticky directory refuses a write to a file
  of somebody else whatever the mode of the file says.  The workload
  could not write what the kernel said to it, the note was missing, and
  the scenario reported the workload as ESCAPED - the wrong answer, from
  a measurement that never happened.  The manifest now lives in a
  directory of its own that is not sticky.
- the GATE of the attach path was OPENED even when the attachment had
  failed, so a child that was not in the subtree was released and ran as
  a workload of nobody.  A failed attachment now kills the child and
  reaps it, and the gate stays shut.
- the gate was FAIL-OPEN: the child only waited for a byte and did not
  look at it, so a supervisor that died before opening the gate released
  the child instead of stopping it.  The child now needs the token, and
  the end of the pipe stops it.
- a HANDLE for a subtree could be made by hand - the flag that says "this
  process created it" was true by default - so a handle for somebody
  else's subtree was a valid handle.  Only `create()` may make one now.
- the scenarios did not REAP their children: a killed child is a zombie
  until it is reaped, and a zombie is a task of its parent until it is
  reaped: the scenarios left their children behind on the host.  The
  scenarios now reap what they started and say what they could not clean
  up.
- the scenarios left their TEMPORARY FILES behind, and the sandbox made
  a new mount point every run; a host that runs the experiment a lot
  fills up with empty directories.
- a half written MAP was reported as a broken sandbox without saying
  which of the two maps was committed: `newuidmap` may succeed and
  `newgidmap` fail, and the single-uid fallback cannot write a map that
  is already written.  The mapper says which one failed, and a failure
  of the second one is a broken sandbox with a reason.
- a scenario that PRINTED a record and then FAILED was read as a result
  by the test, and cached as one.  The exit code of a scenario is part
  of its result now.
- the workload INHERITED the descriptors of the supervisor, and the
  isolation of the descriptors was given up silently when `/proc` could
  not be read.  The child now closes every descriptor but the three
  standard ones - and the gate the program waits for - before it runs
  any code, and it refuses to run at all when the isolation cannot be
  established.  The fallback is the WHOLE range now (`close_range`),
  and not a bound somebody picked: a descriptor above 4095 does not
  survive into the workload either.
- the gate LEAKED its descriptor when the child was gone before the gate
  was opened: the write failed and the descriptor stayed open.  The gate
  closes its descriptor whatever the write does.
- the STOP of a child reported it as GONE for every error of the wait,
  including the errors that say nothing about the child.  The answer is
  now GONE, ALIVE or UNKNOWN, and only the first one means that the
  child was really reaped.
- the mount point of the sandbox was named after the uid INSIDE the
  namespace, which is always 0, so every user of a host mounted on the
  same directory.  It is named after the uid of the host now.
- the MEASUREMENT child of the clone3 path was not reaped, and the
  systemd manager was killed but never waited for: both of them stayed
  zombies of the supervisor, and a zombie is a task of its parent until
  somebody reaps it.
- the temporary files of the spawn-race scenario were removed only when
  the scenario reached its end.  They are removed on every path out of
  the scenario now, and a removal that fails is reported.
- the placement of the clone3 child was read from the answer of the
  parent, which says that the call was accepted and not that the child
  was in the subtree.  The child is asked where IT is now.
- the TOKEN of the ownership was in the NAMESPACE of the module, so a
  caller that read the module could forge a handle for somebody else's
  subtree.  The token lives in the closure that built the class now,
  and the class may not be subclassed either - a subclass could refuse
  the check itself.
- the STOP of a child called a process that is not a child of this one
  GONE, and killed it on the way: ECHILD says that nobody waits for
  the pid any more, and not that this process was reaped.  The answer
  is GONE only when the reap happened here or when the KERNEL says there
  is no such process - it is asked, with a signal that signals nothing -
  and UNKNOWN otherwise.
- the TIMEOUT of the stop of a child was not checked for being a
  timeout: an infinity or a NaN is not a wait, and it would have waited
  forever.  A timeout that is not finite and not positive is refused
  before anything is done.
- a PID of ZERO was accepted by the stop of a child, and by the wait of
  the scenarios: zero is not a process, it is a GROUP of processes, and
  the wait and the signal would have taken the whole group.  A pid that
  is not a pid is refused now, and it is refused before anything is
  done.
- the ENOSYS refusal named a cause it could not know: the kernel may be
  too old for `clone3` and the call may be filtered, and the experiment
  cannot tell the two apart.  It says so now.
- the report of the host said that `clone3` is SUPPORTED because the
  kernel version knows the flag.  The report says what the version
  knows, and the measurement of the call is the spawn-race scenario.
- the CLEANUP swallowed the refusals of the stop and of the wait, so a
  cleanup that could not stop anything looked like a cleanup that
  stopped everything.  Every refusal is in the report of the cleanup
  now, and a child whose state is UNKNOWN is not called running.
- two scenarios WAITED for a child without a deadline: a leader that
  does not end hung the scenario.  The waits are bounded now, and a
  wait that times out is said to have timed out.
- the scope of the USER manager was not stopped when the discovery of it
  failed: the client was killed and the scope - and the workload in it
  - survived.  The scope is stopped before the failure is reported.
- the DISCOVERY of the scope waited for the OUTPUT of the client before
  it stopped the scope, and the workload may hold the pipe of the
  client: the wait was for an end that never came, and the scope was
  never stopped.  The scope is stopped first, and the output is taken
  with a deadline.
- the OTHER path of the discovery waited for the END of the pipe of the
  client as well, and the workload may hold it there too.  The output
  is taken with a deadline on every path.
- a scope whose cgroup was NEVER SEEN was reported as GONE, and it was
  not: nothing had been observed, and what was not observed is not
  known to be gone.  It is reported as unverified now.
- the STOP of the scope waited for the user manager without a deadline:
  a manager that does not answer was a hang.  The stop has a deadline
  now, and a timeout is said to be a timeout and not a stop.
- the SETUP of the ownership scenario was outside the region that
  cleans up: a scratch that could not be made left the subtree of the
  workload behind.  The setup is inside it now, and a cleanup that
  fails does not hide the failure that brought it there.
- the SCRATCH of a scenario was made before it was ready: a directory
  that could not be given its mode stayed behind on the host.  It goes
  away now, and the failure that made it is not hidden by the removal.
- the LEADER of the ownership scenario was not reaped by the cleanup: a
  killed child is a zombie until it is reaped, and a zombie is a task
  of its parent until somebody reaps it.  The cleanup reaps it now.
- the systemd test read every failure as "this host has no manager", and
  the sandbox probe read every failure as "this host has no
  namespaces": a broken runner hid itself behind an unsupported host.
  Only an explicit refusal skips now, and everything else fails.
- the PROGRAM of the workload did not wait for the token of the gate: it
  dispatched its mode as soon as it was started.  It reads the whole
  token now, and a byte of it, a wrong one and the end of the pipe all
  keep the workload out.
- the GATE was FAIL-OPEN when it was HALF CONFIGURED: one of the two
  variables was enough to skip the wait, and a workload ran without a
  gate that nobody opened.  Half a gate is a gate that is shut now, and
  a descriptor that is not a number is a gate that cannot be opened.
- the TOKEN of the gate was encoded without a guard, and a token that
  the environment cannot turn into bytes ended the child with an
  exception instead of a closed gate.  A token that cannot be read is a
  gate that stays shut now.
- the DESCRIPTOR of the gate was closed on the path of the token and not
  on the paths that failed: a half-configured gate left the descriptor
  of the supervisor open in the child.  The child closes it on every
  path out of the gate now.
- the SANDBOX said that it was not there in a WORD of the stderr and not
  in a record, so any failure that said "sandbox:" was read as a host
  without namespaces.  The runner prints a record of the protocol now,
  and the exit code and the record are the answer together.
- the SUPERVISOR ran the scenario without the namespaces when the host
  did not give them, and the measurement was of a supervisor that is
  not the one the experiment is about.  The supervisor says that the
  host does not give the namespaces, and the test skips with that
  reason.
- the CHILDREN of the kill and of the migration scenarios were written
  down only when every spawn had succeeded, so a spawn that failed hid
  the children that came before it.  Every child is written down as it
  is started now.
- the CLIENT of the scope could die between the last poll and the kill,
  and the kill raised, and the scope was not stopped.  The scope is
  stopped whatever the client does now.
- the REMOVAL of the subtree of the dead supervisor was swallowed, and a
  subtree that stayed behind looked like a cleanup that worked.  The
  removal is waited for and said now, and the supervisor of the test is
  stopped on every path out of it.
- the KILL scenario made a NESTED cgroup and never removed it: a cgroup
  with a child cannot be removed, so the subtree of the workload was
  left behind on the host on every run of the experiment.  The cleanup
  removes the cgroups below the workload now, and the test says that
  the cleanup of the kill scenario left nothing behind.
- the ZOMBIE was explained wrongly: the README said that the kernel
  takes the dying task out of the hierarchy, and it does not - the task
  stays associated with the cgroup until it is reaped.  What the kernel
  does with it is that it is not listed in `cgroup.procs` and is not
  counted as live, so a subtree that holds nothing but unreaped children
  is empty.  The experiment now MEASURES it: the subtree of the killed
  workload read `EMPTY`, and `cgroup.procs` was empty, while the two
  children were still unreaped.
- the PROGRAM was not checked before it was started: an empty argv
  reached the child, and the failure of the child became a failure of
  the bootstrap instead of a refusal of the caller.  The argv is checked
  now, before a descriptor is made and before a child is started, and an
  argv that is not a program is refused with a ValueError.
- the PLACEMENT was one answer where it is three: a child that had
  already left was an ordinary spawn, and a child that was alive
  somewhere else was the same answer.  The three answers - PLACED,
  EXITED and MISPLACED - are told apart now, and the answer travels with
  the pid, so a spawn of a child that had left is not read as a
  workload that is running.

These are the reason the tests read the facts and not the story: a
scenario that says "it works" may well be wrong.  Some of the bugs above
were found by a test that read the state of the kernel and not the word
of the scenario, and some were found by reading the code of the
experiment - a review reads the code, and the test is the proof that the
reading was right.
