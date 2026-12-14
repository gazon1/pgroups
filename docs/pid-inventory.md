# The PID producers and consumers of `agent-isolation`

This is the inventory of issue #35: every place where the pinned
`agent-isolation` checkout (`61773d3fa53cb4159c1016f9064cc9757e1dd7f4`)
produces a pid or consumes one, and what PID identity each of those places
needs.

THE INVENTORY IS CHECKED, NOT CLAIMED - AND THE CHECK HAS TWO PARTS, because
they are two different proofs.  `experiments/namespaces/pid_inventory.py`
reads the pinned checkout with the AST, finds every PID callsite, and
compares it with the table below.

1. **COMPLETENESS.**  A callsite the table does not name is a DRIFT, and a
   row the scan does not find is a STALE row.  Both fail the test: an
   inventory that does not cover the code is not an inventory.
2. **CORRECTNESS.**  The class of a row must be the class the CODE gives
   that callsite.  The class follows from what the code does with the pid:
   a `/proc/self` path is the reader's own, a `/proc/<pid>` path is the
   pid the host's procfs named, a child of the reader is the reader's own
   child, and a pid that is only part of a name is diagnostic.  A table
   that swapped two classes would still be COMPLETE, and the derivation is
   what notices.  The class of every signalling callsite is also the class
   of the pid it consumes - the source of the pid and the API that takes
   it are checked against each other.

WHAT THE DERIVATION DOES NOT FOLLOW.  It is intra-procedural: it follows a
pid from the assignment that made it to the call that consumes it, inside
one scope and through the module-level names of the file.  A pid that
crosses a function boundary is NOT followed, and a callsite whose class
depends on WHERE THE READER RUNS cannot be decided by the code at all.
Those rows are not guessed: they are the rows this document has to NAME as
unsupported, and a row that is not named fails the check.

WHAT COUNTS AS A CALLSITE: a call that produces a pid (`getpid`, `fork`, a
child process), a call that consumes one (`kill`, `waitpid`, `pidfd_open`),
and a path that names one (`/proc/<pid>/...`, the enumeration of `/proc`).
The Python source that the consumer embeds in a string and runs as a script
is scanned as well: the bound wrapper is such a script, and its `kill` and
`waitpid` are callsites like any other.

THE THREE CLASSES are the ones the issue names:

- **host-pid** - the number must be the one the HOST gives a process.  It is
  read from the host's `/proc`, or it is the pid of a child the consumer
  started outside any agent namespace.
- **namespace-local** - the number is meaningful only inside the PID
  namespace of the process that holds it: a child of the reader, or the
  reader itself (`self`).
- **diagnostic-only** - the pid is only part of a name (a unit name, a file
  name) and nothing is ever signalled with it.

## What the inventory says

The consumer's own code keeps the two kinds apart, and the table says which
is which:

- The **session management** does not use pids at all.  A session is named
  by a session id, not by a pid, because "a pid is a name the kernel hands
  out again".  The pids that appear in a session are diagnostic only: the
  pid in `agent-check-<pid>` and in `agent-ready-<pid>-<uuid>` is part of a
  unit name.
- The **heavy-pool holder records** are read from the kernel, not from the
  file: the holder is the pid the kernel's lock table (`/proc/locks`) names,
  the open descriptors are `/proc/<pid>/fd` of the host, and the identity
  that survives a pid reuse is the `(pid, start time)` pair read from
  `/proc/<pid>/stat`.  Every one of those is a **host-pid**: they are the
  host's numbers, read from the host's `/proc`.
- The **ancestor walk** that proves a reservation starts from the reader's
  own pid (`os.getpid()`) and follows `/proc/<pid>/stat` upwards.  Both the
  seed and every step must be host pids - the seed is the reader's pid as
  the HOST names it.
- The **process inspection** (`accounts.processes_of`) enumerates the
  host's `/proc` and returns the host pids of the processes of a uid; the
  cgroup of a process is read from `/proc/<pid>/cgroup`, so the subject of
  the cgroup API is a host pid.
- The **stop path** is the bound wrapper (`systemd.BOUND_SCRIPT`).  It runs
  in the agent's manager, OUTSIDE the agent's PID namespace, and it owns the
  whole of its own tree: the fork, the group, the wait and the pidfd all
  name the bound's own child.  The **pidfd is the verified signal path**:
  the child is watched through a pidfd, and the escalation is witnessed by
  that watch.
- The **diagnostics** (the quarantine file name, the check unit name, the
  ready unit name) use a pid only to make a name unique.

## The checked inventory

| callsite | class | required identity | note |
| --- | --- | --- | --- |
| `accounts.py:processes_of:/proc#1` | host-pid | the host pid of every process of a uid, enumerated from the host's /proc | the pids are the ones the host's procfs names; a private procfs of a PID namespace would name the namespace's pids instead |
| `acl.py:_fd_path:/proc/self/fd/<...>#1` | namespace-local | self: the reader's own descriptor table | the kernel resolves `self` in the reader's own namespace, so the name stays correct in a PID namespace |
| `acl.py:_xattr:/proc/self/fd/<...>#1` | namespace-local | self: the reader's own descriptor table | the kernel resolves `self` in the reader's own namespace, so the name stays correct in a PID namespace |
| `ansible.py:run:subprocess.run#1` | namespace-local | the pid of the consumer's own child, in the consumer's own namespace | the consumer waits for the child it started; the two are in one namespace by construction |
| `artifact.py:_build:subprocess.run#1` | namespace-local | the pid of the consumer's own child, in the consumer's own namespace | the consumer waits for the child it started; the two are in one namespace by construction |
| `artifact.py:_is_real_root:/proc/1/uid_map#1` | namespace-local | pid 1 of the procfs that is read | UNSUPPORTED under a private procfs: pid 1 would be the namespace's init and not the host's |
| `artifact.py:_is_real_root:/proc/self/uid_map#1` | namespace-local | self: the reader's own id map | the kernel resolves `self` in the reader's own namespace, so the name stays correct in a PID namespace |
| `check.py:_scope_probe:os.getpid#1` | diagnostic-only | none: the pid is part of a unit name | the pid is only a name in `agent-check-<pid>`; nothing is signalled with it |
| `claims.py:pin_a_descriptor:/proc/self/fd/<...>#1` | namespace-local | self: the reader's own descriptor table | the kernel resolves `self` in the reader's own namespace, so the name stays correct in a PID namespace |
| `heavy.py:_descriptor_identities:/proc/<...>/fd#1` | host-pid | the host pid of the holder, read from the host's /proc | the pid comes from the kernel's procfs, so it is the host's pid of the holder |
| `heavy.py:_descriptor_identities:/proc/<...>/fd/<...>#1` | host-pid | the host pid of the holder, read from the host's /proc | the pid comes from the kernel's procfs, so it is the host's pid of the holder |
| `heavy.py:_holds_one_of:/proc/<...>/fd#1` | host-pid | the host pid of the holder, read from the host's /proc | the pid comes from the kernel's procfs, so it is the host's pid of the holder |
| `heavy.py:_parent_pid:/proc/<...>/stat#1` | host-pid | the host pid of the parent, read from the host's /proc | the parent of a host pid is a host pid; the chain the ancestor walk follows is the host's chain |
| `heavy.py:_starttime:/proc/<...>/stat#1` | host-pid | the (pid, start time) pair of the host process | the start time is what tells two processes apart after a pid is reused |
| `heavy.py:ancestor_pids:os.getpid#1` | host-pid | the reader's own pid, as the host names it | the seed of the ancestor walk: inside a PID namespace `getpid` is local and the walk is broken |
| `heavy.py:flock_claims:/proc/locks#1` | host-pid | the host pid the kernel names as the flock holder | the kernel's lock table names the holder in the reader's pid namespace |
| `heavy.py:open_holders:/proc#1` | host-pid | the host pid of every process of the host | the enumeration is of the host's procfs, so every name in it is a host pid |
| `heavy.py:open_holders:/proc/<...>/fd#1` | host-pid | the host pid of the holder, read from the host's /proc | the pid comes from the kernel's procfs, so it is the host's pid of the holder |
| `heavy.py:open_holders:os.getpid#1` | host-pid | the reader's own pid, as the host names it | the reader is compared with the host pids it found, so the two numbers must be the same kind |
| `heavy.py:prove_the_kernel_has_no_claim:os.getpid#1` | host-pid | the reader's own pid, as the host names it | the reader is compared with the host pids of the claims, so the two numbers must be the same kind |
| `quarantine.py:_a_name_of_its_own:os.getpid#1` | diagnostic-only | none: the pid is part of a file name | the pid only makes the name unique; nothing is signalled with it |
| `quarantine.py:_a_name_of_its_own:os.getpid#2` | diagnostic-only | none: the pid is part of a file name | the pid only makes the name unique; nothing is signalled with it |
| `runner.py:_exec:subprocess.run#1` | namespace-local | the pid of the consumer's own child, in the consumer's own namespace | the consumer waits for the child it started; the two are in one namespace by construction |
| `runner.py:_exec_bounded:subprocess.Popen#1` | namespace-local | the pid of the consumer's own child, in the consumer's own namespace | the child is started by the consumer and stopped with `Popen.kill`, a kill of its own child pid |
| `systemd.py:BOUND_SCRIPT:os.fork#1` | namespace-local | the child's pid in the bound's own namespace | the bound runs in the agent's manager, outside the agent's PID namespace |
| `systemd.py:BOUND_SCRIPT:os.getpid#1` | namespace-local | self: the bound's own pid | the bound re-raises a signal on itself; the pid is its own |
| `systemd.py:BOUND_SCRIPT:os.getpid#2` | namespace-local | self: the bound's own pid | the bound re-raises a signal on itself; the pid is its own |
| `systemd.py:BOUND_SCRIPT:os.kill#1` | namespace-local | the bound's own child pid | the FALLBACK: a kill by pid when the child's group is not there yet; it is not the pidfd path |
| `systemd.py:BOUND_SCRIPT:os.kill#2` | namespace-local | self: the bound's own pid | the bound re-raises a signal on itself; the pid is its own |
| `systemd.py:BOUND_SCRIPT:os.kill#3` | namespace-local | self: the bound's own pid | the bound dies of the signal of its child; the pid is its own |
| `systemd.py:BOUND_SCRIPT:os.killpg#1` | namespace-local | the bound's own child group | the group is the one the bound made for its child; it is the bound's own group |
| `systemd.py:BOUND_SCRIPT:os.killpg#2` | namespace-local | the bound's own child group | the hard stop ends the group the bound made; it is the bound's own group |
| `systemd.py:BOUND_SCRIPT:os.pidfd_open#1` | namespace-local | the bound's own child pid | THE VERIFIED SIGNAL PATH: a pidfd on the child's own pid, watched instead of a kill |
| `systemd.py:BOUND_SCRIPT:os.setpgid#1` | namespace-local | the bound's own child pid | the child makes itself the leader of its own group before it execs |
| `systemd.py:BOUND_SCRIPT:os.setpgid#2` | namespace-local | the bound's own child pid | the bound puts the child in its own group; both numbers are the bound's own |
| `systemd.py:BOUND_SCRIPT:os.waitpid#1` | namespace-local | the bound's own child pid | the wait is for the bound's own child, in the bound's own namespace |
| `systemd.py:PROBE:/proc/self/cgroup#1` | namespace-local | self: the reader's own cgroup | the cgroup of the reader, read through `self`; correct in any namespace |
| `systemd.py:_can_bound:subprocess.run#1` | namespace-local | the pid of the consumer's own child, in the consumer's own namespace | the consumer waits for the child it started; the two are in one namespace by construction |
| `systemd.py:ask:subprocess.run#1` | namespace-local | the pid of the consumer's own child, in the consumer's own namespace | the consumer waits for the child it started; the two are in one namespace by construction |
| `systemd.py:cgroup_hierarchy:/proc/self/cgroup#1` | namespace-local | self: the reader's own cgroup | the cgroup of the reader, read through `self`; correct in any namespace |
| `systemd.py:process_cgroup:/proc/<...>/cgroup#1` | host-pid | the host pid whose cgroup is read | the cgroup of a host pid, read from the host's procfs; the cgroup API's subject is a host pid |
| `systemd.py:scope_can_be_created:os.getpid#1` | diagnostic-only | none: the pid is part of a unit name | the pid is only a name in `agent-ready-<pid>-<uuid>`; nothing is signalled with it |

## The paths that are NOT ready for a PID namespace

They are named here, and not inferred away:

1. **The heavy holder record and the ancestor walk.**  The external `heavy`
   binary opens the slot file, takes the `flock` and writes its holder
   record - the pid, the timestamp and the command - INTO that file.  When
   `heavy` runs inside the agent's PID namespace, the pid it writes is a
   NAMESPACE-LOCAL pid, while the consumer reads the holder from the
   kernel's lock table (`/proc/locks`), which names a HOST pid, and walks
   its own ancestors through `/proc/<pid>/stat`, which are host pids too.
   The two kinds of number cannot be compared.  The consumer fails closed
   there - an unproven reservation refuses the launch - but the proof is
   NOT established, and this inventory does not enable `--unshare-pid`.
2. **The `kill(pid)` fallback of the bound wrapper.**  `systemd.BOUND_SCRIPT`
   falls back to `os.kill(pid, signum)` when the child's process group is not
   there yet.  The pid is the bound's own child, in the bound's own
   namespace, so it is not a host-pid hazard; but it is NOT the verified
   path.  The verified path is the pidfd, and the statement "pidfd
   signalling is the only verified host-side signal path" does not mean
   "there is no kill at all".
3. **`/proc/1/uid_map`.**  `artifact._is_real_root` reads the host's own uid
   map through pid 1.  With a private procfs of a PID namespace, pid 1 is
   the namespace's init and not the host's, and the answer would be about
   the namespace.  The check fails closed (a map that cannot be read cannot
   make anybody host root), but the host's answer is not established under a
   private procfs.
4. **The cgroup read of the agent's sessions** (`/proc/<pid>/cgroup`) takes a
   host pid of a process of the agent's account, enumerated from the host's
   `/proc`.  It is correct as long as the READER is outside the agent's PID
   namespace, which it is: the reader is the root-side launcher, and the
   agent's processes are the host's processes.

The callsites whose class the CODE cannot decide are these two, and the
check reads this section for them: a class that depends on where the
reader runs is not a class the AST can derive, so the document has to
name the callsite instead of asserting a class for it.

- `heavy.py:flock_claims:/proc/locks#1`
- `artifact.py:_is_real_root:/proc/1/uid_map#1`

## What is still OPEN in issue #35

The issue asks for two things, and the inventory answers one of them.

- **The inventory is here**, and it is checked: every PID callsite of the
  pinned checkout is classified, the class of every row is derived from
  the code, and the crossings are measured by the `pid-paths` scenario.
- **The `kill(pid)` fallback is NOT gone.**  Issue #35 asks that pidfd
  signalling is the only verified host-side signal path AND that there is
  no `kill(pid)` fallback.  The pinned checkout still has the fallback:
  `systemd.BOUND_SCRIPT` falls back to `os.kill(pid, signum)` when the
  child's process group is not there yet.

**NAMING THE FALLBACK IS NOT REMOVING IT.**  This document names it, the
inventory lists it, and the tests name it - and issue #35 is NOT closed by
that: **issue #35 stays open** until the fallback is gone from the
consumer.  Closing it needs a change in `agent-isolation` itself: the
fallback may only go after the order of the process group and the pidfd
has been proven safe, and the pinned SHA has to be moved to the commit
that carries the change before the measurements are repeated.  Until
that happens, `#35` stays open.

## What the crossing measurement adds

The table says what each callsite needs; the `pid-paths` scenario MEASURES
the path every one of them rests on, across a real PID namespace:

- the workload is pid 1 inside its namespace and its HOST pid on the host;
- the host sees the workload by the host pid, and `/proc/<hostpid>/status`
   names the chain with the host pid FIRST and the local pid LAST;
- the stop is sent through a pidfd opened on the HOST pid, after the
  `(pid, start time)` identity has been checked - and that identity
  disappearing is what the bounded wait observes;
- the namespace-local pid is NOT a host pid: it names a different process
  (or none) on the host, which is why a host kill, a pidfd, a wait, a
  `/proc` lookup, a systemd API or a cgroup API must never be given it.

The inventory is what says WHICH of the consumer's callsites would hand
such a number to such an API; the crossing measurement is what says the
number would be wrong.  Neither of them changes the consumer's behaviour.

## How it is checked

`experiments/namespaces/pid_inventory.py` scans the pinned checkout and the
`pid-inventory` scenario reports the result:

- `unclassified` - a callsite the table does not name: a DRIFT;
- `stale` - a row of the table the scan does not find: the code moved;
- `wrong_class` - a row whose class is not one of the three;
- `misclassified` - a row whose class the CODE does not give it.

The first three are the proof of COMPLETENESS and the last one is the proof
of CORRECTNESS, and they are proved by different means: the scan finds the
callsites of the AST, and the derivation decides the class of a callsite
from what the code does with the pid - the source of the pid and the API
that takes it are resolved against each other, and a callsite whose class
depends on where the reader runs is not decided at all and has to be named
in the section above.

Any of the four fails the scenario, and the scenario is `not-tested` when
there is no consumer checkout to scan - the same rule the parity
measurement follows.

WHAT THE CHECK DOES NOT PROVE.  The derivation is intra-procedural: it
follows a pid from the assignment that made it to the call that consumes it,
inside one scope and through the module-level names of the file.  A pid
that crosses a function boundary is NOT followed, and the check does NOT
prove that no namespace-local pid can reach a host API anywhere in the
consumer - it proves that the callsites it can see are classified, that
their classes follow from the code, and that the ones it cannot decide are
named as unsupported.  The crossing measurement (`pid-paths`) says what
would happen to such a number; this table says which callsites would hand
one over.

