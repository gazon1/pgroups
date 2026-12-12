# The development note of the host-root experiment

This file is the HISTORY of the experiment: what each round of review
found, and what was changed about it.  It is not a changelog of the
package - the changelog of the package says what a consumer may rely
on, and this is the story of how the experiment got to be what it is.

The reader who wants to know WHAT the experiment measures is in
`README.md`.  The reader who wants to know WHY the experiment is
shaped the way it is, and what was tried and rejected on the way, is
here.

## The first version

The experiment was written to answer one question: can a root
supervisor that runs inside a delegated systemd unit contain an
unprivileged workload, and what does that containment actually
consist of?  The first version measured the cgroup membership, the
credentials of the workload, the migration attempt, the descendants,
the stop and the crash, and it found the first bugs in itself.

## The second round

The second review round tightened the proof further, and the changes
are part of the measurement: every scenario now REQUIRES the evidence
of the workload (a scenario without the report of the workload is
FAILED, not OK), the INHERITABLE set of capabilities is checked along
with the other four, the writes to `cgroup.kill` are counted (one
write stopped a populated cgroup), the injected faults NAME themselves
so that a test can tell one fault from another, the installer refuses
a workload account that is shared instead of dedicated, and the test
suite refuses the summary of an earlier run instead of believing it.

## The third round

The third review round turned three more claims into measurements, and
the changes are part of the measurement: the identity of the child is
now checked by the HOST out of `/proc/<pid>/status` and the check
happens BEFORE the gate that releases the program is opened (the
report of the child is a claim, and the kernel has its own word about
the same process); the cleanup proves that the child is gone AND
reaped, because a corpse that was not reaped is still a child and
still a duty; the state of a process is read in THREE states - alive,
gone and unknown - so that an unreadable `/proc` can no longer pass
for a corpse; the MEMBERSHIP of every child cgroup is read out of
`cgroup.procs`, so that "the manager did not touch the subtree" is a
claim about the processes and not about the names; `cgroup.subtree_control`
is READ and asked to be empty, as the issue says; the descriptors of
the bootstrap child are measured on the host instead of being claimed
in prose; and the `--unit` argument - parsed and then ignored - is
gone, because the unit is part of the experiment.

## The fourth round

The fourth review round found ten more, and they were fixed the same
way: the readings that FAIL now fail closed (the members of a cgroup,
the target of a descriptor, the state of a process), a close that failed
is fatal for the bootstrap except for `EBADF`, the state of a process is
read in four states - alive, zombie, gone and unknown - so that neither
a zombie nor an unreadable `/proc` passes for a corpse, the crash waits
until the entry of the workload is GONE from `/proc`, the driver asks
systemd whether its own unit is still running and fails when it is, the
EFFECTIVE `KillMode` of the unit is checked and a unit that does not say
`control-group` is refused, and the count of the tests in the README is
the count of the suite.

## The fifth round

The fifth round found the same kind of number drifting again: the README
named eighteen tests that need a root host, and the suite had twenty of
them.  A number in a prose is a number that nobody checks, so the count
is now COUNTED OUT of the suite itself by a test - the tests that ask
for the `measured` fixture are the tests that need a root host - and the
README names them.

## The sixth round

The sixth round found eight more, and they were fixed the same way: the
verdict of the crash asks the state of the UNIT and fails closed on a
timeout, it compares the two readings of the MEMBERSHIP of the subtree
instead of writing both down and comparing neither, and it asks EVERY
process of the workload and not only its leader; the cleanup of the
bootstrap child says "gone" only when the reap of the direct child was
CONFIRMED; the readings of the events of a cgroup and of the cgroup of a
process fail closed instead of answering "nothing"; the driver refuses
to overwrite a unit of somebody else in `/etc/systemd/system`; and the
number of the setuid-root binaries of the README is read out of the
README and compared with the list that the run measured.

## The seventh round

The seventh round found nine more, and they were fixed the same way: the
workload cgroup and the sibling cgroup are REGISTERED before they are
created, so that a failure of the `mkdir` is a failure the cleanup can
account for; the removal of the cgroups tells the three answers apart -
removed, already gone, and LEFT; the cleanup of the child says whether
the kill was written or what error stopped it; the driver recognizes its
own unit by its marker OR by the line that declares it, and it writes
the unit ATOMICALLY and refuses a target that is a symlink; the setuid
programs of the host are no longer nine NAMES in the source of the
workload but a SCAN of the directories of the programs, and the FILE
CAPABILITIES are read out of the xattr of the kernel and executed and
measured the same way; and the reading of the descriptors of the
workload fails closed instead of answering "no descriptors" when it
could not read them.  The credentials of a child are read where they
survive the exit - the zombie of the child holds the credentials of the
process that exited - so that a program that is gone within a millisecond
cannot be missed by a sampler that sleeps between its samples.

## The eighth round

The eighth round found eight more, and they were fixed the same way: the
observation of a child no longer WAITS FOR EVER (the wait for the exit
is a non-blocking wait with a deadline, and the reap is non-blocking as
well), and a child that did NOT exit is not an answer of the kernel any
more - it says `process-did-not-exit` and measures nothing; the
evidence of the cleanup is collected in ONE place, every reading of it
is attempted, a reading that failed is an error and not an empty cgroup,
the cgroup is removed only on COMPLETE evidence, and the cleanup does
not raise, so that an error of the cleanup cannot take the reason of the
failure with it; the reason of the cleanup is built out of the
independent facts - the workload was empty, the child was gone, the child
was reaped, the cgroup was removed, the evidence was complete - and it
names the part that is not proven; the flag that keeps the two
descriptors of the protocol out of the program is SET and CHECKED, and a
bootstrap that cannot guarantee it refuses to run the program; the
identification of the pipes of the protocol fails closed, and BOTH of
them have to be identified before the bootstrap is started at all; the
unit of the experiment is a TRANSACTION - it is started, it is measured,
it is stopped, and the stop is VERIFIED - and a unit whose state cannot
be confirmed ends the experiment there instead of letting the next
scenario run on top of it; and the scan of the privileged programs says
WHICH DIRECTORIES it walked, because six directories are not the whole
host and the scan is an extra piece of evidence and not the mechanism
that forbids the elevation.  The manual drop and `setpriv` are MEASURED
against each other on the host of the run, field by field, and the manual
drop stays: a replacement of a mechanism that works needs a measurement,
and the measurement is in the record of the privilege scenario.

## The ninth round

The ninth round found three more, and they are of the same kind as the
others: a read that had no deadline.

The probe of a program was bounded in the child but not in the pipes:
the read of the pipe of the error of the child had no deadline, and a
child that hung and held the write end of that pipe open would hold the
whole experiment for ever.  The probe has ONE deadline now, and it
covers the child and its pipes together: the pipes are read to their
end or until the deadline passes, the child is waited for within what is
left of it, the kill is CHECKED rather than assumed, and a probe whose
evidence was not read whole says so instead of being read as an answer.

The privilege scenario judged the workload by the programs it had
executed, and the result of the setuid(2) syscall itself was not
judged by the scenario: a setuid(0) that had SUCCEEDED would have left
the scenario saying OK.  The scenario now forms that verdict itself -
a success is a failure of the scenario, a refusal that is not EPERM is a
refusal that was not measured, and a missing result is not a refusal -
and it checks that the workload is still the identity it was given.

And the shutdown of the experiment asked systemd whether the unit was
active, and read the EMPTY ANSWER of a command that failed as a unit
that was not running: an error of the manager was a clean shutdown.  The
state of the unit is now READ, the exit code and the error of the
command are part of the record, and a state that is unknown is a failed
shutdown and not a clean one.

## The tenth round

The tenth round found two more, and both of them are about the meaning
of a word.

The probe had ONE deadline, but the deadline was not ONE deadline: the
pipes were read against it, and the child was then given what was LEFT
of it, and after that the observation waited for the exit of a killed
child for a second of its own.  The observation is now given the SAME
moment that the pipes were given, and nothing waits past it: the child
that is still there at the deadline is killed, the kill is CHECKED, the
exit is looked for ONCE and WITHOUT waiting, and a child that did not
exit before the deadline is NOT a measurement - not even when the kill
worked and the exit turned up a moment later, because what happens
after the deadline is not an answer of the kernel about the exec.  The
child that is left is the duty of the supervisor that owns it, and the
supervisor registers every child of every probe.

And the state of the unit was read with a rule that said everything
that was not "running" and not "auto-restart" was stopped: a unit that
FAILED with an EMPTY substate, or with a substate nobody knows, was a
unit that was stopped.  Only the substates that are known to be final
say that now, and an unknown substate is an unknown state - and an
unknown state is never a proven shutdown.

One thing came out of the tighter rule, and it is worth writing down:
the budget of the probe of ONE program is now three seconds, and not
the second it was.  A program that asks for a password - `su` on a
Debian host asks PAM - takes about a second to fail, and the old code
did not measure that at all: it killed the child at the deadline and
then read the corpse of it, and the corpse of a child that was killed
between the exec and its answer was read as the answer of the program.
With the rule of this round that corpse is not an answer any more, so
the program needs the time it needs: the budget is a budget of the
PROGRAM, and it is still bounded - a program that hangs is killed when
the budget is over, and the probe of it measures nothing.

## What was tried and NOT done

- **The privilege drop was NOT replaced with `setpriv`.**  The two are
  measured against each other on the host of the run, field by field,
  and the measurement is in the record of the privilege scenario.  The
  manual drop stays: it is checked by the protocol that is already
  there, it is minimal, it lives in the trusted bootstrap, and the order
  of its steps matters.  Replacing a mechanism that works, at the same
  time as the lifecycle of the measurement is being fixed, would be two
  changes at once.
- **The cgroup lifecycle was NOT moved into the package.**  The
  experiment is outside `src/process_kit` on purpose: the contract of
  the package says it knows nothing about cgroups.
- **No container runtime, no libcontainer, no third-party supervisor.**
  systemd, the cgroup v2 filesystem and the Python standard library are
  enough for the question, and a dependency would be a dependency of a
  thing that is not shipped.
