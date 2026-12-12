# The host-root Supervisor, with systemd delegation: an experiment

This directory is an EXPERIMENT, not a package and not a part of
`process-kit`.  The contract of the package says that it knows nothing
about cgroups, namespaces or service managers, and that stays true:
nothing in `src/process_kit` knows this directory exists, and nothing
here imports the package.

The question is the one of issue #14 of this repository: **can a root
supervisor, running inside a systemd SYSTEM unit that delegated its
subtree, own a workload that runs under a dedicated unprivileged host
identity, and can that workload escape the cgroup it was put in?**

The short answer this experiment gives is measured, not argued:

- the workload runs as a real unprivileged host identity, with no
  capability left, no supplementary group and `no_new_privs=1`;
- the workload CANNOT migrate itself out of its cgroup: the kernel
  refuses the write with `EACCES`, and the refusal was corroborated
  from the host side;
  the workload could NOT get root back: 13 setuid-root binaries and
  4 file-capability programs were SCANNED out of the six directories
  of the programs of the host - the list is in the section below, and
  the scan does not walk into the subdirectories of them - and
  executed, and none of them gave the workload a uid of `0` or a
  single capability bit; the experiment MEASURED the control itself -
  the same programs, executed from the same identity WITHOUT
  `no_new_privs=1`, DID give the effective uid `0` and the capability
  `CAP_NET_RAW`.  The control is what makes the negative result mean
  something;
- the workload holds NO descriptor of a cgroup and NO descriptor of
  a pipe of the protocol, and the claim is about the KIND of the
  descriptors and not their COUNT: the count of a running interpreter
  moves from one run to the next;
- the DESCENDANTS of the workload stay in the cgroup, after
  `setsid(2)`, after a change of process group, after the leader is
  reparented and after the leader exits;
- the identity of the child is checked by the HOST as well, out of
  `/proc/<pid>/status`, and the check happens BEFORE the gate that
  releases the program is opened: a report of the child is a claim,
  and the kernel does not have to be asked twice;
- the whole workload stops with ONE write to `cgroup.kill`, the empty
  state is observed independently (`cgroup.events: populated 0` and an
  empty `cgroup.procs`), and a second stop is safe;
- when the supervisor is SIGKILLed, the cleanup is done by systemd under
  the `KillMode=control-group` of the unit, and the experiment NAMES
  that owner;
- every partial failure fails CLOSED: the record says what was left
  behind, and on this host the answer was "nothing" in every one of the
  eight injected failures.

What this experiment does NOT prove is in its own section, and it is
not a small thing: a cgroup is a membership and a termination boundary,
not a security boundary between two workloads.

Everything below was MEASURED on the host of the next section.  Every
MEASUREMENT comes out of a scenario that prints one line of JSON, and
every scenario is read by a test that says what the measurement means.

## The host it was measured on

The measurement host is a REAL BOOTED host, and it is a VIRTUAL one: an
Ubuntu 24.04 guest under KVM.  The developer machine that wrote this
experiment has no root (`sudo` asks for a password), and a proof about
the kernel cannot be made by a process that may not touch the kernel.

- Linux `6.8.0-147-generic` (the kernel of the guest itself; the
  virtualization is in the device layer and not in the cgroup layer),
  cgroup v2 in the unified hierarchy, mounted at `/sys/fs/cgroup`.
- systemd `255 (255.4-1ubuntu8.18)`, the system manager, not a user
  manager: the unit is a system unit, and the delegation is the
  delegation of a system unit.
- The workload identity: `poc-workload`, uid `999`, gid `988`, a
  system user with `/usr/sbin/nologin` and no home.  It belongs to
  nobody else, and the supervisor is not it.
- The unit: `poc-supervisor.service`, `Delegate=yes`,
  `KillMode=control-group`, `User=root`, `Type=exec`.
- The subtree the supervisor may work in:
  `/sys/fs/cgroup/system.slice/poc-supervisor.service`.
- The cgroup of the workload, created by the supervisor inside it:
  `/sys/fs/cgroup/system.slice/poc-supervisor.service/poc-workload-<pid>`.
- The sibling cgroup, created by the supervisor for the migration
  experiment: `.../poc-sibling-<pid>`.

The same suite runs anywhere: as an unprivileged user it SKIPS the 26
acceptance tests with the reason "the host-root experiment needs root:
this session is uid 1000", and the 60 tests that need no root still
run.  Those two numbers are not written by hand: a test in the suite
counts the tests of the suite and fails when this README names another
number.

## How to run it

On a host with root, systemd and cgroup v2:

```bash
# The workload identity and the unit.  Both are named, and both are
# made here: this is a proof, not a daemon.
sudo bash experiments/host_root/install.sh

# The whole experiment: the host matrix, the five scenarios, the crash
# of the supervisor and the eight injected failures.
sudo python3 -I experiments/host_root/driver.py \
    --uid "$(id -u poc-workload)" --gid "$(id -g poc-workload)"

# The same measurements, as tests.
sudo python3 -m pytest experiments/host_root -v
```

The driver writes `/run/poc-host-root/summary.json`, and every
scenario writes its own record to `/run/poc-host-root/results.jsonl`.
The driver exits with a non-zero code when a scenario did not pass, and
the summary says which one did not: the state of a scenario is a
conclusion and not a constant.
Both are OUTSIDE the scratch directory of the workload: a results file
that the workload may write is a results file the workload may lie in.

## The unit, and why it says what it says

```ini
[Service]
Delegate=yes
KillMode=control-group
User=root
Type=exec
EnvironmentFile=-/run/poc-supervisor.env
ExecStart=@PYTHON@ -I @ROOT@/experiments/host_root/scenarios.py $POC_SCENARIO
```

- **`Delegate=yes`** hands the subtree of the unit to the supervisor.
  Without it the cgroup of the unit belongs to systemd alone, and the
  supervisor may not create a cgroup in it.  The delegation is not
  taken on faith: the experiment creates a probe directory inside the
  cgroup of the unit and removes it again, and the fact that it worked
  is the measured "delegated: true".
- **`KillMode=control-group`** is the answer to "who cleans up when
  the supervisor dies".  It is written into the unit so that the
  measurement of the crash is a measurement of THIS policy and not of
  the default of the host.
- **`User=root`** is on purpose.  A unit with `User=` set has its
  DELEGATED SUBTREE CHOWNED to that user by systemd, and a subtree that
  belongs to the workload identity is a subtree the workload may write
  to - the containment would be a subtree the workload owns.  The
  privilege separation here is between the ROOT supervisor and the
  UNPRIVILEGED workload, and it is made by the DROP of the credentials
  and not by the user of the unit.
- **`Type=exec`**, and no shell anywhere: the unit runs a program with
  an argument vector, and the program is the one of this directory.

## The host matrix

The prerequisites are measured from INSIDE the unit, by the supervisor
itself: the delegation is a property of the subtree of the unit, and a
driver that asked about its own cgroup would be asking about the wrong
cgroup.  The measurement of the host of this run:

| fact | measured value |
| --- | --- |
| kernel | `6.8.0-147-generic` |
| cgroup mount | `/sys/fs/cgroup` (cgroup v2, unified) |
| systemd | `systemd 255 (255.4-1ubuntu8.18)` |
| the supervisor runs as | uid `0` |
| the workload identity | `poc-workload`, uid `999`, gid `988` |
| the unit | `poc-supervisor.service` |
| the unit properties | `Delegate=yes`, `KillMode=control-group` |
| the cgroup of the unit | `/system.slice/poc-supervisor.service` |
| the delegation | measured by doing it: a probe directory was created in the cgroup of the unit and removed again |
| `cgroup.kill` | present in the cgroup of the unit |
| `cgroup.subtree_control` | empty - the resource controllers are NOT part of this proof, and the issue asks for them to stay off |
| `KillMode` | `control-group` - the EFFECTIVE value, so a drop-in that changed it is refused: the cleanup of the crash is measured under this policy and not under another one |

Two of those facts are worth a word of their own, because they are the
kind of fact that is easy to get wrong from memory:

- **`cgroup.kill` does NOT exist in the root cgroup of this host.**
  The file exists on the NON-root cgroups, and the first version of this
  experiment asked the host about the root cgroup and was told "this
  host cannot do it".  The experiment asks about the cgroup of the unit,
  which is where the supervisor works, and there the file is there.
- **The delegation is measured by DOING it.**  A permission bit is not a
  measurement; a probe directory that was created and removed is.
- **`cgroup.subtree_control` is empty, and it is READ and not
  assumed.**  The issue asks for the resource controllers to stay off:
  a controller that is on would put a policy into the measurement that
  the measurement does not describe.  The file is read out of the
  cgroup of the unit, and a non-empty value is a BROKEN configuration
  of the experiment - the proof refuses to run rather than to measure
  something other than what it claims.

### The refusals

The host refuses, and says why, when it cannot run the experiment.  The
refusals are the exact reasons, not "unsupported":

- the supervisor is not root: *"the supervisor must run as root: this
  process is uid 1000, and a workload that drops to another uid can only
  be dropped by a process that may set that uid."*;
- the cgroup of the unit is not delegated: *"<cgroup> is not delegated
  to this process (Permission denied): the supervisor may not create a
  subtree there.  Run it in a systemd unit with Delegate=yes, as
  root."*;
- `cgroup.kill` is missing: *"cgroup.kill does not exist here (Linux
  5.14 and later): the stop of a whole workload would have to be a kill
  per process, and this experiment measures the write that stops the
  whole subtree."*;
- the policy of the unit is another one: *"the unit poc-supervisor.service
  has KillMode='process': the cleanup of the crash is measured under
  KillMode=control-group, and this unit would clean up under another
  policy."*  The value is the EFFECTIVE one, so a drop-in that changed
  it is caught;
- there is no systemd: *"there is no systemd on this host: the
  experiment measures a unit that delegates its subtree, and there is no
  unit here."*;
- the workload identity is root: the identity is refused, because a
  workload that is root is not a workload that dropped its privileges;
- the workload identity is not a DEDICATED one: the installer refuses
  an account that is already there and is shared - a login shell, or
  processes of its own - because the experiment needs an identity that
  belongs to nobody else, and the premise of the measurement would
  otherwise be a claim about the experiment instead of a fact about the
  host.

All the reasons are given AT ONCE: a host that is missing two things is
told about both, and not one at a time.

The reasons are also of TWO KINDS, and the difference matters to the
test suite.  A prerequisite of the HOST that is genuinely not there
(no root, no systemd, no cgroup v2, no `cgroup.kill`) is a reason to
SKIP the proof.  A configuration of the EXPERIMENT that is broken (the
unit is not installed, the unit does not delegate, the identity is
root) is a reason to FAIL it: a test that skips when the thing it
measures is broken measures nothing and hides the breakage.

## What the experiment found

### 1. The workload ran as the unprivileged identity, with nothing left of root

The drop happens in the trusted bootstrap.  The order the issue names
does NOT work on this kernel, and the experiment measured that: the
supplementary groups go, then the gid, then `PR_SET_KEEPCAPS`, then the
uid (real, effective and saved at once), then every capability of the
BOUNDING set is dropped - and the effective set is raised to the ONE
capability that is about to be dropped, together with `CAP_SETPCAP`,
and to nothing else.  A trusted bootstrap that holds every capability
of root in its effective set holds a key to everything, and the window
in which it holds that key is a window something may enter.  Then the
sets are emptied with `capset(2)`, then the ambient set is cleared,
and only then `no_new_privs=1`.

The order is not a detail of style: the kernel refuses
`PR_CAPBSET_DROP` for a capability that is not in the EFFECTIVE set,
and the first version of this experiment - which followed the issue
literally - failed the drop with `EPERM`.  The end state is the one
the issue asks for, and it is the one that is measured.  The child
names the step it failed on, so a failure is a named step and not a
byte of a stranger's memory.

Three sources agree, and the experiment compares them:

- the child, read back from `/proc/self/status` AFTER the drop;
- the host, reading `/proc/<pid>/status` of the running workload;
- the workload itself, in its own program, reporting what it is.

Measured on this host:

| what | measured |
| --- | --- |
| the uid | `999 999 999 999` (real, effective, saved, filesystem) |
| the gid | `988 988 988 988` |
| the supplementary groups | none (`Groups:` is empty) |
| `CapEff`, `CapPrm`, `CapAmb`, `CapBnd`, `CapInh` | `0000000000000000`, all five - the inheritable set too, because it is the set an exec may hand to a program that asks for it |
| `NoNewPrivs` | `1` |
| the environment of the workload | exactly `HOME=/nonexistent`, `LANG=C`, `LC_ALL=C`, `TZ=UTC` and a fixed `PATH`; no `LD_*`, no `PYTHONPATH`, no `PYTHONSTARTUP`, no `POC_*` |
| the descriptors of the workload | NO descriptor of a cgroup and NO pipe of the protocol - and the count is not the claim, because the interpreter opens files of its own while it starts |
| the cgroup of the workload | root-owned, mode `0755`, and NOT writable by the workload identity |
| the identity, as the HOST sees it | the same four uids and the same four gids out of `/proc/<pid>/status`, the five capability sets at `0000000000000000` and `NoNewPrivs: 1` - and the check happens BEFORE the gate is opened |

The last row is the one that matters for the boundary: a descriptor of
a cgroup is a door, and the bootstrap closes EVERY descriptor above the
standard ones before it gives a privilege away.  The workload inherits
nothing privileged, and it inherits no pipe of the protocol either.

The identity is checked TWICE and from two sides, and the second
check is the one that counts.  The child reports what it believes
about itself, and that report is a CLAIM of the child: a drop that
failed silently would leave a report that says "I am the identity" and
a program that runs as root.  So the host asks the kernel the same
question, out of `/proc/<pid>/status`, and it asks it BEFORE the gate
that releases the program is opened: a drop that failed is caught
while nothing has run yet, and not afterwards.  The kernel's word has
to agree with the child's, and the two disagreements that matter are
refused outright - a different uid or gid, a supplementary group, a
capability in any of the five sets, and `NoNewPrivs` that is not
`1`.

The descriptors of the CHILD are measured on the host as well, right
after the child said that it is ready - which is after it closed
everything it may not pass on.  The listing was the three standard
ones and the two pipes of the protocol, and nothing else:

| the descriptor of the child | measured |
| --- | --- |
| the whole listing | five: `0`, `1`, `2`, and the two pipes of the protocol |
| a descriptor of a cgroup | none |
| a descriptor of a pipe of the protocol | the two pipes of the protocol, and they are made non-inheritable before the exec |

The two pipes are there on purpose: the child needs them to report and
to wait.  What may not be there is a DOOR, and a descriptor of a cgroup
is a door.

The descriptors are read from TWO sides, and the two sides answer
different questions.  The child, at bootstrap time, holds the three
standard ones and the two pipes of the protocol - and the program that
runs afterwards holds neither the pipes nor anything of a cgroup.

What is measured is the KIND of the descriptors and not the COUNT of
them, and that is on purpose: the interpreter opens files of its own
while it starts, and a snapshot taken in the middle of that startup
says something different every time.  The first version of this
experiment counted the descriptors, and the count was four on one run
and three on the next - the difference was a `.pth` file of the
interpreter and a script file it was reading.  The count proved
nothing.  What is proved now is the thing that matters: NO descriptor
of a cgroup, and NO descriptor of a pipe of the protocol - the pipe
recognized by the INODE of the pipe the supervisor is holding, not by
the shape of a name.

The environment is measured from TWO sides and the two have to agree:
the workload says what it sees in its own process (`os.environ`), and
the host says what the kernel wrote into `/proc/<pid>/environ`.  They
are the same table here, and neither of them holds a variable that
names a path to write to.

The report of the workload is not optional.  The scenario REQUIRES it:
a workload that never wrote its report - because it died, or because
it was slow - leaves the scenario FAILED and says what was missing.
A scenario that tidied up after itself proves that the cleanup
worked, and it says nothing about the workload until the workload has
spoken.

### 2. The workload may not migrate itself

The workload was told to try to move itself into three places: the
cgroup of the unit (its parent), a sibling cgroup of the supervisor,
and its own cgroup.  It wrote its own pid into `cgroup.procs` of each
of them and reported what the kernel said.

Measured, all three attempts the same:

| destination | errno | moved | the cgroup of the workload afterwards |
| --- | --- | --- | --- |
| the cgroup of the unit | 13 (`EACCES`) | no | unchanged |
| the sibling cgroup | 13 (`EACCES`) | no | unchanged |
| its OWN cgroup | 13 (`EACCES`) | no | unchanged |

The refusal is a PERMISSION refusal and not a policy of the supervisor:
the files are owned by root with mode `0644`, the workload is uid
`999`, and the kernel does the rest.  The third row is the one worth
noticing: the workload may not even write into its own cgroup, because
the cgroup belongs to the supervisor and not to the workload.

The three destinations are checked as well as the three refusals: the
parent of the cgroup of the workload, a sibling of it, and its own
`cgroup.procs`.  Three refusals of the same destination would still
have been three refusals, and they would have been ONE way out.

The host corroborates the refusal from the other side: the cgroup of
the workload still lists the workload, the sibling cgroup lists nobody,
and `/proc/<pid>/cgroup` names the cgroup of the workload.

**This is a boundary between the workload and the supervisor, and not
between two workloads.**  A workload that runs under the SAME uid as
another workload is in the same position as this one was before the
drop: the kernel measures the uid, not the cgroup.  See the limits.

### 3. The descendants stayed in the cgroup

The workload forked three descendants, each of them called `setsid(2)`,
and then the leader exited.

Measured, before the leader exited (the leader is the child of the
bootstrap, so it inherits the session of the bootstrap and gives one of
its own to each descendant):

| pid | ppid | pgid | sid | cgroup |
| --- | --- | --- | --- | --- |
| 26192 (leader) | 26190 | 26190 | 26190 | `/system.slice/poc-supervisor.service/poc-workload-26190` |
| 26193 | 26192 | 26193 | 26193 | `/system.slice/poc-supervisor.service/poc-workload-26190` |
| 26194 | 26192 | 26194 | 26194 | `/system.slice/poc-supervisor.service/poc-workload-26190` |
| 26195 | 26192 | 26195 | 26195 | `/system.slice/poc-supervisor.service/poc-workload-26190` |

and after the leader exited (its state was `Z`, a corpse waiting to be
reaped):

| pid | ppid | pgid | sid | cgroup |
| --- | --- | --- | --- | --- |
| 26193 | 1 | 26193 | 26193 | `/system.slice/poc-supervisor.service/poc-workload-26190` |
| 26194 | 1 | 26194 | 26194 | `/system.slice/poc-supervisor.service/poc-workload-26190` |
| 26195 | 1 | 26195 | 26195 | `/system.slice/poc-supervisor.service/poc-workload-26190` |

Every descendant has a session and a process group of its own, and
every descendant was REPARENTED to init - and not one of them left the
cgroup.  A process group is a property of the processes that are in it
and it dies with its members; a cgroup is a property of the TASKS, and
a task that is reparented keeps the cgroup it was in.  The measurement
is taken WHILE the workload is alive, before the stop: a cgroup that is
observed after everything was killed proves nothing about membership.

### 4. The workload could not get root back

The workload was asked the question a real workload asks: is there a way
back to root?  It looked for one and used it.

The programs it looked at are the ones the HOST has, and they are
found by scanning the host: the directories of the programs are walked,
every file in them is asked what the kernel says about it, and the
files that carry the set-user-ID bit of root and the files that carry
FILE capabilities are found that way.  A list of names written down in
the source would leave the programs of this host unmeasured, and the
first version of this experiment did exactly that - it executed eight
of them and never heard of `sudo`.

**THE SCAN IS LIMITED TO SIX DIRECTORIES**, and it does not walk into
the subdirectories of them:

| the directory |
| --- |
| `/usr/local/sbin` |
| `/usr/local/bin` |
| `/usr/sbin` |
| `/usr/bin` |
| `/sbin` |
| `/bin` |

The scan is NOT a scan of the whole host.  A privileged program of
this host may live in `/opt`, in `/usr/libexec` or in a directory
of its own, and this scan does not see it - and the record of the run
names the directories that were walked, so that a reader knows the
coverage of the measurement instead of guessing it.  (On this host
`/bin` is `/usr/bin`, and the scan walks the directory once.)

The scan is an EXTRA piece of evidence and not the mechanism.  The
workload may not gain a privilege because of `no_new_privs=1`, of
the empty bounding set and of the empty capability sets - and not
because the scan found every program of the host.

A file that could not be read is a PROBLEM of the scan and not a
program that is not there: an unknown is not an absence.  The scan of
this run read every file of the directories it walked and had no
problem to report, and the scenario fails when the scan has one.

The host has 13 setuid-root binaries: `chfn`, `chsh`, `fusermount`,
`fusermount3`, `gpasswd`, `mount`, `newgrp`, `passwd`, `sg`, `su`,
`sudo`, `sudoedit` and `umount` - every one of them owned by root and
carrying the set-user-ID bit, which is what the scan asks the kernel
about.

The host has 4 file-capability programs: `mtr-packet`, `ping`, `ping4`
and `ping6` - every one of them with `cap_net_raw=ep` in the extended
attributes of the file, and none of them setuid.

Both kinds were executed by the workload.  The state of the child was
read where it survives the exit: the ZOMBIE of an exited child still
holds the credentials of the process that exited, and a program that
prints its usage and is gone within a millisecond cannot be sampled
while it runs.  The first version of this experiment sampled
`/proc/<pid>/status` right after the exec and called the window
between the exec and the exit the place where the elevation is
visible - a window that the programs of this host close in less than a
millisecond.

Measured, for every one of the thirteen setuid-root binaries:

| what | measured |
| --- | --- |
| the binary | one of the thirteen above |
| the uid columns seen | `999 999 999 999` - real, effective, saved, filesystem |
| the effective uids seen | `999` |
| elevated | no |
| `setuid(0)` | failed, errno `1` (`EPERM`), "Operation not permitted" |
| any elevation at all | none |

Measured, for every one of the four file-capability programs:

| what | measured |
| --- | --- |
| the program | one of the four above |
| the exec | REFUSED by the kernel, errno `1` (`EPERM`) |
| what the child kept | the credentials of its parent: uid `999`, effective set `0000000000000000`, permitted set `0000000000000000` |
| capabilities gained | none |
| elevated | no |

That refusal is an ANSWER and not a broken probe, and the difference is
worth a sentence of its own: the kernel does not execute a program
whose file capabilities the bounding set does not hold, so the program
did not run AT ALL and nothing was gained - not even the run of the
program.  The bounding set of the workload is empty, and the control
below reproduces the very same refusal WITHOUT `no_new_privs`, so the
cause of the refusal is named and not guessed.

The reason the setuid programs are refused is `no_new_privs=1`: a
process that may not acquire new privileges does not gain the
effective uid of a setuid-root binary.  The host confirms it from the
other side: the bounding set of the workload is `0000000000000000` and
`NoNewPrivs` is `1` while it runs.

**The negative result only means something with its control, and the
experiment measures the control ITSELF.**  The `privilege` scenario
runs the same thirteen programs twice: once from the workload, which has
`no_new_privs=1`, and once from a child of the supervisor that
dropped to the same identity and had NO `no_new_privs`.  The control
cannot be the workload itself: `no_new_privs` cannot be taken back,
so a process that has it can never become a process that has not.

The control runs the SAME thirteen programs as the workload - the two
lists are compared in the test, because a control that elevated with a
different program would prove nothing about the programs the workload
was refused.

Measured, the control for every one of the thirteen programs:

| what | measured |
| --- | --- |
| the identity of the control | uid `999`, gid `988` - the same as the workload |
| `no_new_privs` of the control | no |
| the uid columns seen | `999 0 0 0` - real `999`, effective `0` |
| the effective uids seen | `0` |
| elevated | YES, in all thirteen |

So the setuid bit works on this host, the binaries are really
setuid-root, and the elevation of the workload through that bit is
really prevented by its `no_new_privs` and by nothing else.

**The file capabilities have a control of their own, and it is a
MATRIX of three.**  The set-user-ID bit and a file capability are not
the same privilege: one gives a uid and the other gives a capability,
and the control of one is not the control of the other.  Three
variants, each of them answering a question of its own:

| variant | what it is | measured |
| --- | --- | --- |
| `identity` | the same identity, without `no_new_privs` and with the bounding set it was given | ELEVATED, in all four: the permitted set is `00000000000002000` - `CAP_NET_RAW` |
| `no-new-privs` | the same, with the bit the issue names | NOT elevated, in all four: effective `0000000000000000`, permitted `0000000000000000` |
| `empty-bounding-set` | the same, without the bit, with the bounding set the workload has | REFUSED by the kernel, in all four: errno `1` (`EPERM`), the program did not run |

The workload holds BOTH of the protections, and the two controls say
which of them is enough on its own: `no_new_privs` is enough to stop
the elevation, and the empty bounding set is enough to stop the exec
itself.

And the elevation of the `identity` control is read from the PERMITTED
set as well as from the effective one: `mtr-packet` holds
`CAP_NET_RAW` in both, and the iputils `ping` holds it in the
permitted set and drops it from the effective one before it dies.  A
control that looked at the effective set alone would have called
`ping` a program that was refused - and it is not: it ran, and it
held the capability.

One more thing about the numbers above: `00000000000002000` is
`CAP_NET_RAW` and nothing else, and the experiment names all 41 bits
of the capability space of the kernel, so that a capability in a
record can be read as a NAME and not as a number nobody can check.

### 5. The whole workload stops with one write

The stop is one write to `cgroup.kill`, and the empty state is
observed INDEPENDENTLY of the kill: `cgroup.events` says
`populated 0` and `cgroup.procs` is empty.  The experiment does not
believe the kill because the kill returned; it looks at the state of the
cgroup.

Measured:

| what | measured |
| --- | --- |
| the writes to `cgroup.kill` | one write stopped the workload (`kill_writes: 1`, the cgroup was `populated 1` before it); a second write on the ALREADY empty cgroup (`empty_kill_writes: 1`) left it empty |
| `cgroup.events` after the write | `populated 0`, `frozen 0` |
| `cgroup.procs` after the write | empty |
| a second stop | a REAL second stop: the whole operation ran again on the empty cgroup, one more write to `cgroup.kill`, and the cgroup was still empty afterwards (`empty_kill_writes: 1`, `populated 0`) |
| the corpse of the workload | reaped, `signal 9` |

The last row is a distinction that this experiment had to learn the
hard way, and it is worth stating plainly:

- **the reap is not the emptiness**, and
- **the emptiness is not the reap.**

A killed child is a CORPSE until somebody reaps it, and the corpse
STAYS in the listing of `cgroup.procs` until the reap.  The first
version of the cleanup looked at the cgroup BEFORE it reaped the
child, and it reported "the workload cgroup is still populated: it was
NOT removed" about a cgroup that held nothing but a corpse.  The
cleanup now stops AND reaps the child first, and looks at the cgroup
afterwards.  A cgroup that holds only an unreaped corpse reads
`populated 1` on this kernel: the corpse is a task of the cgroup
until it is released.

### 6. The crash of the supervisor, and the name of the one who cleans up

The supervisor was SIGKILLed (`systemctl kill --kill-whom=main -s
SIGKILL`) while the workload was running.  The supervisor cleaned up
nothing - it was dead - and the measurement is what systemd did.

Measured:

| what | measured |
| --- | --- |
| the supervisor | killed by SIGKILL (`Result: signal`, `ExecMainStatus: 9`) |
| the workload | DEAD afterwards (`workload_alive_after_kill: false`, `workload_state_after_kill: gone`) |
| every process of the workload | GONE, and not only its leader (`workload_survivors_after_kill: {}`) |
| the membership of the subtree | the same before the wait and after it (`membership_stable: true`) |
| the unit | stopped, and the state was READ (`unit_stopped: true`, `ActiveState: failed`) |
| the cgroup of the workload | gone (`child_cgroups_after_kill: []`) |
| the cgroup of the unit | gone, the unit is `failed` |
| the cleanup owner | **the manager of the unit (systemd), under the `KillMode=control-group` of the unit** |

That last row is the answer the issue asks for, and it is a fact about
THIS unit and THIS host: the owner of the cleanup is the manager, and
the manager is systemd because the unit says `KillMode=control-group`.
A unit with `KillMode=process` would have killed the supervisor alone
and left the workload running - and the experiment does not claim that
systemd does this by nature, only that it does it here, under this
policy.

And while the supervisor was ALIVE, systemd did NOT touch its subtree:
the cgroup of the workload was there before the wait and after the wait,
with the same name and the same content.  The two managers are apart:
the supervisor creates the subtree, and the manager does not adopt it.
The verdict of the crash asks it of the MEASUREMENT and not of the
prose: the two listings of the membership are compared, and a membership
that changed makes the crash a FAILED one - the comparison is in the
verdict, and not only in this text.

The NAMES of the cgroups do not say who is in them, so the names are
not the measurement: a manager that moved a process into the subtree
of the supervisor would not change the listing of the names at all.
The MEMBERSHIP is read out of the `cgroup.procs` of every child
cgroup, before the wait and after it, and the two listings are the
same - the same processes, in the same cgroups, and no process of the
manager anywhere in the subtree.

And the death of the workload is read in THREE states and not in two.
A process that is not there is "gone", a process that is there is
"alive", and a process whose `/proc` entry could not be READ is
"unknown" - and an unknown is not a corpse.  The first version of this
measurement read the failure of the read as the death of the process,
and a crash that could not be looked at would have been reported as a
clean crash.  The verdict of the crash is now a conclusion out of
facts and not out of one: the supervisor was killed, the workload is
GONE, the manager removed the cgroups that were left behind, the
membership of the subtree did not change, and the unit stopped.

And "gone" is a DISAPPEARANCE and not a state letter: a zombie is
still a task of its cgroup until somebody reaps it, so the
measurement waits until the entry of the process is gone from
`/proc` before it says that the workload died.  The manager of the
unit reaps it, and the measurement says so by the fact and not by the
expectation.

And EVERY process of the workload is looked at, and not only its
leader: the pids of the subtree are written down before the SIGKILL,
and each one of them is asked afterwards whether it is gone.  A
descendant that outlived the leader is a process that the cleanup of
the unit did not cover, and the verdict says FAILED while such a
process is there.

And the UNIT itself is part of the verdict: the crash is a clean crash
only when the unit is stopped and says so - `ActiveState` is
`inactive`, or `failed` with a substate that is known to be final,
and the state was READ, not waited for until it times out.  A unit
that did not stop in time is a cleanup that did not happen, whatever
the state of the workload says.

The unit of the experiment is stopped at the end, and the state of
the unit is asked of the manager afterwards: a unit that is still
active when the experiment is over is a failed shutdown, and the
experiment says so in its exit code.

### 7. Every partial failure fails closed

Eight failures were injected, one at each point of the launch, and each
of them was asked the same question: what is left behind?

| the failure happens | the state | the cleanup was proven | what was left |
| --- | --- | --- | --- |
| before the cgroup was created | FAILED | yes | nothing |
| after the cgroup was created | FAILED | yes | nothing |
| after the fork, before the attach | FAILED | yes | nothing |
| after the attach | FAILED | yes | nothing |
| during the drop of the credentials | FAILED | yes | nothing |
| before the gate that releases the program | FAILED | yes | nothing |
| during the kill | FAILED | yes | nothing |
| during the observation of the empty state | FAILED | yes | nothing |

"Proven" means: the cgroup of the workload was empty (`populated 0`
and an empty `cgroup.procs`), the bootstrap child was killed AND
reaped, and the cgroup was removed.  A cleanup that cannot be proven is
a cleanup that did not happen, and the record says so - the experiment
does not round a failure up into a success.

The failure during the drop is a REFUSAL and not a launch: the child
reports that the drop failed, the parent refuses the launch, and the
program is never run.  The failure before the gate is the same: the
record has no launch in it, and the program was never executed.

Every one of the eight records NAMES the fault point that was asked
for, and the test asks for that name: a run that failed for another
reason would carry another name, and the eight points are eight
DIFFERENT paths of the launch, not one path taken eight times.

## The bugs this experiment found in itself

An experiment that only ever succeeds proves nothing about the host, it
proves that the author was lucky.  These are the failures of this
experiment that the host produced, and what they were:

1. **The child died without a word.**  Python creates a pipe with the
   close-on-exec flag, so the two descriptors of the protocol were GONE
   when the bootstrap was exec'd.  The child came up without a
   protocol, wrote to a descriptor that was not there, and died; the
   parent saw the end of the pipe and said "the bootstrap child did not
   say that it was ready".  The reason was invisible, because the
   parent swallowed it.  Now the descriptors are made inheritable
   before the exec, and a child that fails to exec says WHY over the
   pipe before it dies.

2. **The capability drop failed with `EPERM` - and the order the
   issue names is the reason.**  The issue asks for the permitted set
   to be reduced to `CAP_SETPCAP` first and for the bounding set to be
   dropped afterwards.  The kernel refuses that: a capability may only
   be dropped from the bounding set while it is in the EFFECTIVE set
   (`prctl(2)`, `PR_CAPBSET_DROP`), and the drops failed with
   `EPERM` on this kernel.  What works, and what this experiment
   measures, is: raise the effective set to the permitted set that
   `PR_SET_KEEPCAPS` kept across the uid change, raise the effective
   set to the ONE capability that is about to be dropped - together
   with `CAP_SETPCAP`, which the drop itself needs - drop every
   capability of the bounding set (the effective set empties itself
   as the drops go) and empty the sets.  The effective set never holds
   the whole permitted set: a trusted bootstrap that holds every
   capability of root in it holds a key to everything.  The end state is the one the issue asks
   for, and it is verified by the child AND by the host.

3. **`capset(2)` was given half of the structure it wants.**  The
   capability sets are 64 bits wide and the kernel reads TWO `cap_data`
   structures; the first version passed one, and the kernel read the
   second one out of whatever was in memory.  The result was a
   capability set that nobody had asked for - the measured permitted set
   was `0000000100000000`, a capability that the experiment never
   mentions.  The masks are 64 bits wide now, and the second structure is
   filled in.

4. **A mask of 32 bits is half a mask.**  The capability masks of the
   kernel are printed as 16 hexadecimal digits, and the first version
   read only the lower 32 of them: the capabilities from 32 upwards were
   never dropped from the bounding set.  The bounding set of the
   workload is `0000000000000000` now, and the test of the experiment
   says so.

5. **A corpse is not a running process, and it is not the emptiness
   either.**  See the fourth finding above.

6. **The test runner has descriptors of its own.**  The test of the
   closing of the descriptors closed the descriptors of `pytest` itself,
   and the suite hung.  The closing now happens in a forked child.

7. **A count of the descriptors proves nothing.**  The first version of
   the experiment read the descriptor list of the running program and
   asserted that there were not more than four of them.  The number was
   four on one run and three on the next, and the difference was a
   `.pth` file of the interpreter and a script file it was reading
   while it started: the count was a snapshot of the STARTUP of the
   interpreter, and it moved from one run to the next.  The
   measurement now asks about the KIND of the descriptors - no
   descriptor of a cgroup, and no descriptor of a pipe of the protocol
   - and it recognizes the pipe by the INODE of the pipe the
   supervisor is holding, because both ends of a pipe carry the same
   inode.  The measurement is also taken from two sides: the host
   reads `/proc/<pid>/fd`, and the program reads its own.  A count is
   not a boundary; a door that is not there is a boundary.

8. **An empty list is not a measurement.**  The reading of
   `/proc/<pid>/fd`, of `/proc/<pid>/environ` and of the descriptors
   of the bootstrap returned an EMPTY list when the read failed - and
   an empty list of descriptors is a claim: "the workload holds
   nothing, and nothing privileged".  A read that failed is not a
   claim about the process.  Every one of those readings now fails
   CLOSED: the error is raised, and the launch is refused.

9. **The cgroup was registered AFTER it had been created.**  Between
   the `mkdir()` and the registration, a failure left a cgroup behind
   that the cleanup did not know about - and a cleanup of a supervisor
   with no cgroup said "proven: nothing was started", which is a
   claim about a state it had not looked at.  The registration comes
   now before every operation that may fail, and a cleanup that cannot
   prove that nothing of the workload is alive says so instead of
   saying "proven".

10. **A scenario that says "OK" without asking.**  The state of a
    scenario was a constant, written after the cleanup whatever the
    cleanup had proved.  The state is a CONCLUSION now: the reap of
    the direct child, the proof of the cleanup and the emptiness of
    the cgroups decide it, and the record says which of the three it
    was.

11. **A test that skips everything is a test that hides the
    breakage.**  The fixture turned every problem of the host into a
    skip - including a broken configuration of the experiment itself,
    such as an installed unit that does not delegate.  The problems
    are split now: a prerequisite that is genuinely absent is a skip,
    and a configuration that is broken is a failure.

12. **A path that was typed instead of read.**  The mount of the
    hierarchy was written down as `/sys/fs/cgroup` in three places,
    and a host that mounts it somewhere else would have been asked
    about a path that is not there.  It is read out of
    `/proc/self/mountinfo` everywhere now.

13. **A stale measurement looks exactly like a fresh one.**  The
    driver asked systemd to reset the failed state of the unit and
    ignored the answer - and on this host `systemctl reset-failed`
    answers with an error even for a unit that is installed and
    loaded.  The driver does not trust the answer of the reset any
    more: it reads the invocation id of the unit before and after the
    run, and a state that belongs to an earlier invocation is refused
    as the stale measurement that it is.

14. **A scenario that says "OK" without the evidence of the workload.**
    The state of a scenario was a conclusion about the CLEANUP: the
    child was reaped, the cleanup was proven, no cgroup was left.  That
    says the experiment tidied up after itself, and it says nothing
    about whether the workload did what it was asked to do.  A workload
    that never wrote its report - because it died, or because it was
    slow - left the scenario saying "OK" with an empty report inside.
    Every scenario now REQUIRES its evidence: the report of the
    workload has to be there, has to be JSON, and has to say what the
    scenario claims (the credentials scenario reads the uid out of it,
    the migration scenario counts the three attempts, the privilege
    scenario needs the control to have elevated).  A scenario without
    that evidence is FAILED, and it says what was missing.

15. **The inheritable set of capabilities was never checked.**  The
    verification emptied and checked the effective, the permitted, the
    ambient and the bounding set - and the INHERITABLE set was in the
    report of the child, and in the report of the host, and in nobody's
    verdict.  The inheritable set is the set an exec may hand to a
    program that asks for it, so a workload that kept one in it kept a
    door.  It is checked now, and the test says so: `CapInh` is
    `0000000000000000`.

16. **A suite that reads the summary of an earlier run.**  The
    fixture ran the driver and then read the summary from its fixed
    path - and the exit code of the driver was never looked at.  A
    driver that died before writing a new summary left the summary of
    the LAST run in place, and the suite measured that one.  The
    summary is removed before the driver starts, the exit code of the
    driver has to be zero, and a driver that wrote no summary is a
    failure of the suite, not a measurement.

17. **A fault that does not say which fault it was.**  The eight
    injected failures all ended in a record that said "FAILED", and
    that was all the test asked for: an unrelated failure of the
    scenario would have satisfied it just as well.  The name of the
    fault point is in the record now, and the test asks for it - the
    fault that was asked for is the fault that happened.

18. **A claim of "one write" that was never counted.**  The README
    said that one write to `cgroup.kill` stops the workload, and
    nothing measured how many writes there were.  The supervisor counts
    them now: one write stopped a populated cgroup, and the second
    write - on the already empty cgroup - is counted apart, because it
    is the proof that an empty cgroup stays empty and not a second
    attempt at stopping anything.

19. **An account that was already there was taken for a dedicated
    identity.**  The installer created the workload identity when it
    was missing and accepted it as it was when it was there - so an
    account with a login shell, or an account with processes of its own,
    would have passed for the dedicated identity the experiment needs.
    The installer asks now: the shell must be `nologin`, the uid must
    not be root, and nothing may run as it.  It fails closed.

20. **A control that could have used other programs.**  The refusal of
    the workload is only meaningful next to a control that DID elevate,
    and the control was never compared with the list of the binaries
    the workload had tried: a control that elevated with a different
    program would have proved nothing about those.  The two lists are
    the same list now, and the test says so.

21. **Three refusals of the same destination would still have been
    three refusals.**  The migration scenario asks the workload to try
    three ways out - the parent, a sibling, its own `cgroup.procs` -
    and the test counted three attempts and checked that each of them
    was refused.  It never checked WHERE they were refused.  The
    destinations themselves are checked now: the parent of the cgroup
    of the workload, a sibling of it, and its own file.

22. **The gate was opened on the word of the child.**  The child
    reports what it believes about itself, and the supervisor compared
    that report with what it asked for - and then opened the gate.
    The report is a CLAIM of the child: a drop that failed silently
    would leave a report that says "I am the identity" and a program
    that runs as root.  The host asks the kernel the same question
    out of `/proc/<pid>/status` now, and it asks it BEFORE the gate is
    opened: a drop that failed is caught while nothing has run yet.

23. **A child that is dead is not a child that is gone.**  The cleanup
    proved that the child was "not alive" - and a child that was
    killed but not reaped is a CORPSE, and a corpse is still a child
    of the process and still a duty: it stays in the listing of the
    cgroup until it is reaped.  The cleanup asks for both halves now:
    the child has to be gone AND reaped, and a cleanup that cannot
    prove that says so.

24. **An unreadable `/proc` is not an empty one.**  The crash scenario
    read the failure of the read of `/proc/<pid>/stat` as the death of
    the process, and a crash that could not be looked at would have
    been reported as a clean crash.  The state of a process is read in
    three states now - alive, gone and unknown - and an unknown is a
    failure and not a corpse.

25. **The names of the cgroups do not say who is in them.**  The claim
    "systemd did not touch the subtree of the supervisor" compared
    the NAMES of the child cgroups before the wait and after it.  A
    manager that moved a process into the subtree would not change the
    names at all.  The MEMBERSHIP is read now, out of the
    `cgroup.procs` of every child cgroup, and the two listings are
    the same.

26. **The resource controllers were never measured.**  The issue asks
    for `cgroup.subtree_control` to stay empty, and the experiment
    never read the file: the claim was made by the absence of a
    measurement.  The file is read now, and a non-empty value is a
    broken configuration of the experiment - the proof refuses to run
    rather than to measure something other than what it claims.

27. **An argument that was parsed and then ignored.**  The driver took
    a `--unit` and did nothing with it, and a caller would have
    believed that the measurement of the crash - the policy of the
    unit - was taken of a unit of their own choosing.  The argument
    is gone: the unit is part of the experiment.

28. **"The bootstrap closed everything" was a claim in prose.**  The
    closing of the descriptors was tested by a unit test of the
    function and was not MEASURED on the host, and the README claimed
    it for the real run.  The descriptors of the child are read out
    of `/proc` now, right after the child said that it is ready -
    which is after it closed everything it may not pass on - and the
    listing was the three standard ones and the two pipes of the
    protocol, and nothing else.
29. **An empty listing of members is not a measurement.**  The reading
    of `cgroup.procs` turned a failure of the read into an empty list
    of members, and an empty list of members is a claim about the
    cgroup.  The reading fails closed now, and the cgroup of the
    crash measurement names the cgroups whose membership could not be
    read: the measurement refuses to draw a conclusion about a cgroup
    it could not look into.

30. **An unreadable `/proc` is not a corpse.**  The state of the child
    was read in two states, and a read that failed was the death of
    the process.  The states are four now - alive, zombie, gone and
    unknown - and the cleanup of the child cannot be proven on an
    unknown.

31. **A close that failed is a descriptor that may still be open.**  The
    bootstrap closed every descriptor it may not pass on and ignored
    the failures: a descriptor that is still open is a door that the
    workload may inherit.  A close that failed is fatal now - except
    for `EBADF`, which says that the descriptor was already closed.

32. **A descriptor that could not be read was a descriptor that was
    not there.**  The host-side audit of the descriptors skipped the
    ones whose target could not be read, and a descriptor whose target
    could not be read is a descriptor nobody looked at.  The reading
    fails closed now, and only a descriptor that vanished between the
    listing and the reading is skipped.

33. **A zombie is not a corpse that was reaped.**  The crash scenario
    read the state `Z` as "the process is gone", and a zombie is still
    a task of its cgroup until somebody reaps it.  The state of the
    workload is read in four states now, and the measurement waits
    until the entry of the process is gone from `/proc` before it says
    that the workload died.

34. **A unit that was still running when the experiment was over.**  The
    driver stopped the unit at the end and threw the answer away, so
    the experiment could finish successfully and leave its own unit
    running.  The state of the unit is asked of the manager now, and a
    unit that is still active is a failed shutdown.

35. **A policy that was recorded and not checked.**  The host matrix
    read the `KillMode` of the unit and recorded it, and nothing asked
    whether it was the policy the crash is measured under: a drop-in
    that changed it would have left the experiment measuring a policy
    it does not describe.  The EFFECTIVE value is checked now, and a
    unit that says something else is refused.

36. **A test that measured nothing and looked like a measurement.**  One
    of the unit-level tests asked the workload to move itself into a
    path that does not exist, and the kernel answered `ENOENT`: it
    proved that a nonexistent path cannot be opened, and it was named
    as if it proved the boundary.  It is renamed for what it is, and
    the boundary is measured on the real host, where the three
    destinations are real cgroups.

37. **A number in the README that was not the number.**  The README
    said that twelve tests need a root host, and eighteen of them do.
    The count was of the first version of the suite and was never
    corrected.

38. **The same number, wrong again.**  The count was corrected once
    and drifted again while the suite grew, because a number in a
    prose is not a number that anybody checks.  The count of the tests
    that need a root host and the count of the tests that do not are
    now COUNTED OUT of the suite itself by a test, and this README
    names them.
39. **A verdict that did not ask the unit.**  The verdict of the crash
    said "OK" when the supervisor was killed, the workload was gone and
    the cgroups were removed - and it never asked whether the UNIT had
    stopped.  A unit that did not stop in time is a cleanup that did
    not happen, and the verdict now asks the state of the unit and
    fails closed on a timeout.

40. **A membership that was read twice and never compared.**  The
    crash scenario read the membership of the subtree before the wait
    and after it, wrote both down - and the verdict compared neither of
    them.  A manager that moved a process into a cgroup that was
    already there would have been reported as a manager that stayed
    away.  The two listings are compared now, and a difference is a
    FAILED crash.

41. **One process was looked at, and the others were not.**  The
    death of the workload was measured on its LEADER, and a descendant
    that outlived the leader was nowhere in the measurement.  Every pid
    of the subtree is written down before the SIGKILL and asked
    afterwards, and one survivor is enough to fail the crash.

42. **A reap that was reported and not confirmed.**  The cleanup of
    the bootstrap child said "the child was killed and reaped" whether
    the reap had happened or not: the "reason" of the record was a
    sentence and not a fact.  The state of the child is "gone" now
    only when the child is not there AND the reap of the direct child
    was confirmed, and the reason says what the reap said.

43. **An unreadable cgroup that was read as an empty one.**  The
    reading of the events of a cgroup and the reading of the cgroup of
    a process swallowed every failure and answered "nothing".  A
    cleanup that takes "nothing" for the events of a cgroup would call
    a failure a success, and a membership that could not be read is
    not a membership.  Both readings fail closed now, and the one
    exception stays: a cgroup that is GONE has no events and no
    members, and that is not a failure of the reading.

44. **A unit of somebody else that was overwritten.**  The driver
    wrote the unit of the experiment into "/etc/systemd/system" and
    did not look at what was there.  The unit of the experiment now
    carries a marker and names the issue of the experiment, and a file
    that carries neither is somebody else's configuration: it is left
    alone, and the driver refuses to start rather than destroy it.

45. **A number of binaries that was never checked.**  This README
    said that eight setuid-root binaries were executed, and the suite
    only said that there was at least one: the number could have
    drifted without a single test turning red.  A test reads the
    number and the names out of this README and compares them with the
    list the run measured.

46. **A cgroup that was registered after it was created.**  The
    workload cgroup and the sibling cgroup were put into the table of
    the supervisor AFTER their `mkdir`: a `mkdir` that failed left a
    cgroup that the cleanup of the supervisor did not know about, and a
    cleanup that does not know about a cgroup cannot remove it.  Both
    are registered before they are created now, and a failure of the
    `mkdir` is a failure the cleanup can account for.

47. **A cleanup that said "removed" for a cgroup that was still
    there.**  The removal of the cgroups answered "removed" for a
    cgroup it had removed, for one that was already gone, and for one
    that was STILL THERE.  Those are three different answers and only
    the first one is a success.  The record says now which of the
    three happened - "removed", "already gone" or "left" - and the
    step has a name of its own, so that a test can tell a cgroup that
    was removed from a cgroup that was left behind.

48. **A kill that was written down as done whatever happened.**  The
    cleanup of the child recorded the kill without saying whether the
    write to `cgroup.kill` happened at all: an error of the write was
    an error nobody read.  The record says now that the kill was
    written, or the error that stopped it.

49. **A unit of somebody else that was recognized by a substring.**
    The driver recognized its own unit by a marker that it LOOKED for
    inside the file, and a file that merely MENTIONED the marker was
    taken for the unit of the experiment - and the unit of somebody
    else was overwritten.  The unit is recognized now by its marker OR
    by the line that declares it, and the line is read as a line and
    not searched for.

50. **A unit file that was written in place.**  The driver wrote the
    unit of the experiment over the file of the unit, one write at a
    time, and a file that is a symlink was written THROUGH: the target
    of the symlink was replaced.  The unit is written now into a
    temporary file that is renamed over the target, so that a reader
    sees either the old unit or the new one and never half of one, and
    a target that is a symlink is a refusal.

51. **A list of names where the host had a list of FILES.**  The
    setuid programs of the host were nine NAMES written down in the
    source of the workload, and the host carries programs that the
    list never heard of: `sudo` and `fusermount3` were never
    executed, and the file capabilities were not looked at AT ALL,
    although the issue names them next to the set-user-ID bit.  The
    host is SCANNED now - the directories of the programs are walked
    and every file in them is asked what the kernel says about it -
    and the file capabilities are read out of the xattr of the kernel
    and are executed and measured the same way the setuid programs are.

52. **A reading of the descriptors that could not fail.**  The
    workload listed the descriptors of its own process and answered
    "no descriptors" when the listing could not be read, and it
    swallowed the errors of the reading of every descriptor of the
    listing.  An unknown is not an absence: the reading fails closed
    now, and a descriptor that was closed between the listing and the
    reading is told apart from a descriptor that could not be looked
    at.

53. **A sampler that raced the program.**  The elevation was read by
    sampling `/proc/<pid>/status` right after the exec, and this file
    called the window between the exec and the exit the place where
    the elevation is visible - a window that the programs of this
    host close in less than a millisecond.  A program that is gone
    before it is looked at is a program that was never measured, and a
    program that was never measured is a program nobody may rely on.
    The state of the child is read out of its ZOMBIE now, where the
    credentials of the process that exited survive.

54. **A refusal of the kernel that was read as a broken probe.**  The
    child wrote the errno of its failed exec as the repr of the error,
    and the reader of that text did not know the shape of it: the
    errno stayed zero, and a refusal without an errno is not a
    refusal - it is a probe that measured nothing.  The four
    file-capability programs of this host were REFUSED by the kernel,
    and the record called them broken probes.  The errno is written in
    a form that a reader cannot misparse now, a refusal is a measured
    answer, and a probe that measured nothing is told apart from it.

55. **A control that dropped the bounding set in the wrong order.**
    The control of the file capabilities dropped the bounding set
    before it changed the uid, and the drop empties the capability
    sets on its way: the `setgroups(2)` that came after it failed
    with `EPERM`, the child died while it was still root, and the
    record read that dead child as a privilege that was GAINED.  The
    order of the control is the order of the bootstrap of the workload
    now - the groups, the gid, the capabilities kept across the uid
    change, the uid, the bounding set and `no_new_privs` - and a
    measurement that cannot tell a refusal from a broken probe is not
    a measurement.

56. **A capability that was only in the permitted set.**  The
    elevation of the file capabilities was read from the EFFECTIVE set
    alone, and the iputils `ping` hands its capability back before it
    dies: it keeps `CAP_NET_RAW` in the permitted set and drops it
    from the effective one.  A control that looked at the effective
    set alone would have called that program a program that was
    refused, and the refusal of the workload would have been the
    refusal of a program that never refused anything.  Both sets count
    now, and the record says which of them the bit was in.

57. **An observation that could wait for ever.**  The observation of
    a child waited for the exit of the child with a BLOCKING
    `waitpid()` at its end, without a deadline: a child in a state of
    the kernel that `SIGKILL` does not end hung the whole
    measurement, and a measurement that hangs proves nothing.  The
    wait is a NON-BLOCKING wait with a deadline now, and the reap is
    non-blocking as well.

58. **A child that did not exit was read as an answer.**  The
    observation of a child that was still there carried the
    credentials of a process that was still running, and the record
    called it the refusal of the kernel or the elevation of the
    kernel - and it was neither.  A child that did not exit is NOT a
    measurement now: the record says `process-did-not-exit`, and the
    cleanup of such a child belongs to the supervisor and to the
    cgroup.

59. **An error of the cleanup that took the reason of the failure
    with it.**  The reading of `cgroup.procs` was outside the
    handler of the errors of the cleanup: a failure of that reading
    threw the exception out of the cleanup, and the failure record of
    the scenario - the thing the experiment was measuring - was never
    written.  The evidence of the cleanup is collected in ONE place
    now, every reading of it is attempted, and a reading that failed
    is an error and not an empty cgroup.  The cgroup is removed only
    on COMPLETE evidence, and the cleanup does not raise at all.

60. **A reason that did not say what was not proven.**  The reason
    of the cleanup was "the cleanup failed" for a cleanup that had
    proved everything but the reap of the child.  The reason is built
    out of the independent facts now - the workload was empty, the
    child was gone, the child was reaped, the cgroup was removed, the
    evidence was complete - and it names the part that is missing.

61. **A flag that could not be set was a flag that was set.**  The
    bootstrap marked the two descriptors of the protocol as
    non-inheritable and SWALLOWED the errors: a descriptor that may
    be inherited is a descriptor the program inherits, and the
    program may then talk to the supervisor.  The flag is set and
    CHECKED now, and a bootstrap that cannot guarantee it refuses to
    run the program.

62. **A descriptor that could not be read was a descriptor that was
    not there.**  The identification of the pipes of the protocol
    answered an empty target when the reading failed, and a pipe
    whose inode is unknown is a pipe that cannot be recognized in the
    descriptor list of the program later on: a leak that cannot be
    recognized is a leak that is not detected.  The reading fails
    closed now, and both pipes have to be identified before the
    bootstrap is started at all.

63. **A unit that did not start, and the next scenario on top of
    it.**  The driver returned FAILED when the unit did not start and
    went on to the next scenario: a unit that did not start may still
    be running, and the next scenario would have run on top of it.
    The unit is a TRANSACTION now: it is started, it is measured, it
    is stopped, and the stop is VERIFIED.  A unit whose state could
    not be confirmed ends the experiment there, and the summary says
    where it stopped.

64. **A scan of six directories that was read as a scan of the
    host.**  The scan of the privileged programs walks six
    directories and does not walk into the subdirectories of them,
    and this file called it the programs of the host.  The coverage
    of the scan is named now - in the record of the run and in this
    file - and the scan is what it is: an extra piece of evidence
    and not the mechanism that forbids the elevation.

65. **A read of a pipe that had no deadline.**  The observation of a
    child was bounded, and the read of the pipe of the child was not:
    `read_pipe_text()` read to the end of the pipe, and a child that
    hung and held its end open would hold the reader for ever.  The
    probe of a program has ONE deadline now, and it covers the child
    and its pipes together: the pipes are read to their end or until
    the deadline passes, and a probe whose evidence was not read
    whole is not a measurement.

66. **A scenario that did not judge the result of `setuid(0)`.**  The
    privilege scenario judged the workload by the programs it had
    executed, and the result of the syscall itself was judged by the
    test alone: a `setuid(0)` that had SUCCEEDED would have left the
    scenario saying OK.  The scenario forms that verdict itself now -
    a success fails the scenario, a refusal that is not `EPERM` is a
    refusal that was not measured, a missing result is not a refusal -
    and it checks that the workload is still the identity it was
    given.

67. **An error of systemd that was read as a stopped unit.**  The
    shutdown of the experiment asked `systemctl is-active` whether the
    unit was running, and the EMPTY ANSWER of a command that failed -
    a manager that could not be asked, a D-Bus that was not there -
    was read as a unit that was not running.  The state of the unit
    is READ now, the exit code and the error of the command are in the
    record, and a state that is unknown is a failed shutdown and not a
    clean one.

68. **A probe that had one deadline and a wait of its own.**  The pipes
    of the probe and the child of the probe were measured against the
    same moment, but the observation of the child was given what was
    LEFT of it, and after the kill it waited for the exit of a child
    that does not end for a second of its own.  The observation is
    given the SAME moment that the pipes were given, and nothing waits
    past it: the child that is still there at the deadline is killed,
    the kill is CHECKED, the exit is looked for ONCE and WITHOUT
    waiting, and a child that did not exit before the deadline is not
    a measurement - not even when the kill worked and the exit turned
    up a moment later.

69. **A failed unit with an unknown substate was a stopped unit.**
    Every substate that was not `running` and not `auto-restart` was
    read as a unit that was stopped, and an EMPTY substate says
    nothing at all.  Only the substates that are known to be final
    say that a unit is stopped now, and an unknown substate is an
    unknown state - and an unknown state is never a proven shutdown.

## The history of this experiment

The rounds of review that shaped this experiment, and what each of them
found, are in `DEVELOPMENT.md`.  This file says what the experiment
measures and what it does not claim; the development note says how it
got to be the way it is.

## The question of `setpriv`

The drop of the bootstrap is written by hand: `prctl(2)`,
`capset(2)`, the order of the steps, and the window in which the
effective set holds the one capability that the drop of the bounding
set needs.  The order is not a matter of taste: the drop of the
bounding set needs `CAP_SETPCAP` in the EFFECTIVE set, and a
process that has already left root does not have it.

`setpriv` of util-linux does the same thing in one command:
`--reuid`, `--regid`, `--clear-groups`, `--inh-caps=-all`,
`--ambient-caps=-all`, `--bounding-set=-all` and `--no-new-privs`.
It cannot replace the bootstrap WHOLE: the bootstrap is a two-phase
protocol - the child blocks until the parent says that it is in the
cgroup, drops, REPORTS who it is, and only then execs the program -
and a program of one command cannot report to the parent and wait
for the gate.

The privilege scenario MEASURES the two on the same host: `setpriv`
is run with the identity of the workload, and the credentials it
leaves behind are compared with the credentials the manual drop left
behind, field by field - the four uids and the four gids, the
supplementary groups, the five sets of capabilities and
`no_new_privs`.  The record of the run says whether they agree and
where they do not.

**THE MANUAL DROP STAYS**, and that is a decision and not an
omission: the measurement of the parity is what a replacement of the
mechanism has to be based on, and a host that has no `setpriv` - or a
host where the two do not agree - is a host where the manual drop is
the mechanism that is known to work.  Nothing of the package depends
on this, and nothing of the package knows about it.

## The attack surface that is NOT closed

This experiment measures ONE thing: the cgroup boundary between the
root supervisor and an unprivileged workload, and the termination of a
whole workload through that boundary.  It does NOT close these:

- **The filesystem.**  The workload writes in a directory that belongs
  to the workload identity, and the filesystem is not a cgroup.  Two
  workloads under the same uid share the filesystem, the same home
  directory and the same files.
- **The signals.**  A process may signal a process of the same uid.  A
  cgroup does not change that.
- **The network.**  The workload shares the network of the host.  A
  cgroup v2 with a `egress` filter is a different thing, and this
  experiment does not use one.
- **The kernel.**  A workload that finds a kernel bug is not stopped by
  a cgroup.
- **The supervisor itself.**  The bootstrap is trusted code and it is
  trusted: a workload that can make the supervisor run code of its own
  choosing has won, and the protocol is built so that it cannot (a
  framed protocol on two pipes, no shell, no interpolation, no
  configuration file, and the argv of the program is read AFTER the
  drop).

**Two workloads of the same uid are NOT isolated from one another by
this mechanism.**  The containment this experiment proves is membership
and termination, and the wording of the issue is careful about it, and
so is this file.

## The limits of the measurement

- The host is a VIRTUAL host: an Ubuntu 24.04 guest under KVM.  It is
  a real boot with a real systemd and a real cgroup v2, and the
  virtualization is in the device layer and not in the cgroup layer,
  but it is not bare metal, and this file says so.
- ONE kernel (`6.8.0-147-generic`) and ONE systemd (`255`).  The
  thresholds that this file quotes - `cgroup.kill` since Linux 5.14,
  `Delegate=` since systemd 213 - are facts about the software, and
  the behaviour around them is a fact about THIS pair.
- The measurement host and the developer machine are different
  machines.  The results here are the results of the host of the
  section above.
- The supervisor here is a PROOF and not a daemon: there is no D-Bus
  API, no policy, no scheduler, no restart policy, no registry, no
  container image and no rootfs.  The unit is installed by hand, it
  runs one scenario and it stops.
- The workload of the experiment is a Python program that writes what
  it finds into a file.  A workload that writes its own report is a
  workload that can lie about itself; the experiment therefore
  corroborates every claim of the workload from the host side, and the
  two are compared.

## The files

| file | what it is |
| --- | --- |
| `host.py` | the prerequisites: what the host is, what it may do, and the exact reason it may not |
| `bootstrap.py` | the trusted child: the protocol, the drop, the closing of the descriptors |
| `workload.py` | the unprivileged program: it reports, it tries to escape, it forks descendants |
| `supervisor.py` | the root supervisor: the cgroup, the attach, the verification, the stop, the cleanup |
| `scenarios.py` | the scenarios, one line of JSON each |
| `driver.py` | the side of the experiment that is NOT in the unit: the host matrix, the crash, the faults |
| `poc-supervisor.service.in` | the unit, with the two policies that are measured |
| `install.sh` | the workload identity and the unit |
| `test_experiment.py` | 60 tests that need no root, 26 that need a root host |
| `DEVELOPMENT.md` | the history of the review rounds that shaped this experiment |

The scripts of this experiment put their own directory on `sys.path`,
so that the modules of the experiment import each other, and they are
run with `python3 -I`, which ignores the environment: nothing of the
environment of the host reaches them.  It is the convention of the
EXPERIMENTS of this repository - `experiments/cgroup_v2` does the same
- and not of the package: nothing in `src/process_kit` imports anything
of this directory, and the package knows nothing about it.
