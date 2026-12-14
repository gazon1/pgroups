# ADR 0002: the architecture and the API of the workload Supervisor

- **Status:** PROPOSED - GO for the standalone capability, with conditions;
  NO-GO for both consumers today
- **Date:** 2026-12-14
- **Issue:** #18
- **Parent:** #5
- **Related:** ADR 0001 (#15), #6, #7, #8, #14, #16, #17
- **Decides:** the implementation language and its dependencies, the cgroup v2
  and systemd approach, the activation and the ownership boundary, the
  workload identity and the credential drop, the invocation boundary, the
  launch barrier, the lifecycle and its states, the stop and the verified
  empty state, the crash and the recovery, the optional layers, the
  consumer compatibility, and the host matrix
- **Does not decide:** any code, any deployment, any consumer migration

## The decision, in one read

A **root Supervisor in a systemd system service** with `Delegate=yes`, written
in **Python 3.12 with the standard library only**, talking the **cgroup v2
filesystem interface directly**, owning **one root-owned cgroup per workload**
below the delegation boundary, launching every workload through
**fork + a private gate + an explicit attach + an independent verification**,
running it under **one fixed unprivileged uid/gid** with the credential drop
that #14 measured, answering an unprivileged caller over the **narrow channel
of ADR 0001**, and reporting a **closed set of states** in which an unknown
is never read as a stop.

There is no container runtime here, no rootfs, no image, no init shim, no
scheduler, no database, no restart policy and no persistent registry.

## What this ADR is not

- it is not an implementation: there is no daemon, no unit file, no socket
  and no client in this repository;
- it is not a change to `process-kit`: the library stays independent,
  stdlib-only, and it does not know this component exists;
- it is not a migration of either consumer: both are NO-GO below;
- it is not a security boundary BETWEEN two workloads: a cgroup is a
  membership and a termination boundary, and #14 says so;
- it is not a general remote-execution API: the request is a bounded argv
  under a fixed identity.

## The evidence this ADR stands on

Every row names what was MEASURED and what was NOT.  A decision that rests
on a measurement says which one, and a decision that rests on an argument
says that too.

| the issue | what it established | what it did NOT establish |
| --- | --- | --- |
| #7 (cgroup v2 experiment) | the cgroup owns the workload: the descendants stay in it after `setsid()`, after the reparenting and after the leader's exit; the attach path has a real window and the gate closes it for the user's code; `clone3(CLONE_INTO_CGROUP)` is ACCEPTED and does NOT place the child on this kernel; one write to `cgroup.kill` stops the whole workload and the empty state is read out of the kernel; the stop is idempotent; a workload of the SAME uid walks out of the subtree and a workload of ANOTHER uid is refused with `EACCES`; a helper that left the process group is still a member of the cgroup and the cgroup stop reaches it | the model of a root Supervisor: #7 ran under a user manager, and the same-uid escape is a property of the permission model, not of the cgroup |
| #14 (host-root experiment) | a root Supervisor in a delegated system unit owns the workload; the workload runs under a separate uid/gid with no capability, no supplementary group and `no_new_privs=1`; the workload cannot migrate itself out (`EACCES`, corroborated from the host side); it cannot get root back (13 setuid-root binaries and 4 file-capability programs scanned and executed, with the control that DID get root); the workload holds no cgroup descriptor and no protocol descriptor; the child's identity is checked from the host side before the gate opens; one write plus an independent emptiness confirmation; a second stop is safe; the SIGKILLed Supervisor is cleaned up by systemd under `KillMode=control-group`; eight injected failures all fail closed | a cgroup is not a security boundary between two workloads; the scan does not walk into the subdirectories of the program directories; the DURATION of the stop is not measured |
| #8 (namespaces experiment) | each of the six namespaces and seccomp is an independent option, measured by the inode of each namespace; on an unprivileged host the other namespaces need a user namespace first; a PID namespace gives the workload pid 1 and a procfs of its own, and the host identity stays `(pid, starttime)` with a pidfd for the signal; an empty network namespace is not a deny policy; seccomp fails closed when it cannot be installed | the root Supervisor + Bubblewrap integration is `not-tested` (it needs a disposable privileged host); the host-PID producer/consumer inventory is missing; the real agent syscall policy is undefined; LSM enforcement is not tested; the measurements do not say whether the root Supervisor needs a user namespace |
| #16, #17 (the matrices) | the contracts of the library and of the two consumers, the six verdicts, the six blockers and the explicit non-goals; the `daemon` scenario that decided `chatgpt-use` | a compatibility gate that RUNS a consumer's test against this branch: the matrix is a static inventory |
| #15 (ADR 0001) | the threat model, the four candidates, the rejected ones and the narrow channel | anything measured: it is a design |
| #6 | that the DIRECT approach is the one that is going to be built: the issue asked whether runc/libcontainer should be used and was closed as NOT_PLANNED, so the comparison was never made | the comparison itself: no runc/libcontainer evidence exists in this repository, and the direct approach was adopted by #5's selected direction and by #14's measurement |

## The decisions

### 1. The implementation language and the dependencies

**Python 3.12, the standard library only**, for the Supervisor and for its
client.  The `ctypes` surface is exactly the one #14's bootstrap already
used and no more: `prctl` and `capset`.  `libseccomp` enters through
`ctypes` and only for an optional profile.

Why:

- the cgroup v2 interface is FILES, and the systemd interface is the UNIT
  and nothing else - there is no library to bind to;
- the same language and the same runtime as the library of this repository,
  so there is no second toolchain, no second supply chain and no second
  test matrix to keep alive;
- the Supervisor parses one bounded JSON frame and never executes caller
  code: the surface it parses is small, and the code it runs is its own.

The cost is stated and not hidden: a root daemon in a memory-unsafe
language.  The mitigation is the narrow protocol of ADR 0001, the refusal
of everything that is not a request, and the fact that the daemon never
evaluates anything the caller wrote as code.  Go or Rust would remove that
cost and add a second language, a second build pipeline and a second
dependency graph for a component that does not need them yet; that is a
decision for a measured need, and there is none.

**Where the code lives:** in its own tree beside the experiments, NOT in
`src/process_kit`.  The library keeps its contract - it knows nothing
about cgroups, namespaces or service managers - and it gains **no third
backend**: a cgroup workload has a different ownership, a different
activation model and a different failure contract, and the library's two
strategies are about a process group and a direct child.

**What the Supervisor is not:** it is not a process runner.  It does not
capture the output of the workload, it does not implement the byte caps,
and it does not implement the library's finalization.  The capture, the
caps and the finalization stay in the library.

### 2. The cgroup v2 and the systemd approach, and the minimum syscall bindings

The direct **cgroup v2 filesystem interface** below the delegation
boundary:

| what | how |
| --- | --- |
| create the cgroup of a workload | `mkdir` under the delegated subtree |
| place a process | write its pid into `cgroup.procs` |
| stop the workload | one write to `cgroup.kill` |
| confirm the emptiness | read `cgroup.events` (`populated 0`) and `cgroup.procs` |
| remove the cgroup | `rmdir`, only when it is empty |

The **systemd interface is the unit**, and nothing else: no D-Bus client, no
transient unit, no scope, no `systemd-run`.  The delegation is in the unit
file and the lifecycle of the unit is systemd's.

The syscall bindings, and nothing beyond them:

`fork`, `execve`, `waitid`/`waitpid`, `setgroups`, `setgid`,
`setuid`, `prctl(PR_SET_KEEPCAPS)`, `prctl(PR_CAPBSET_DROP)`,
`prctl(PR_CAP_AMBIENT)`, `prctl(PR_SET_NO_NEW_PRIVS)`, `capset`,
`close_range`, `pidfd_open`/`pidfd_send_signal`, `openat`/`unlinkat`
for the cgroup directories, and the read of `/proc/<pid>/status` and
`/proc/<pid>/cgroup`.  All of them are in the standard library or in the
two `ctypes` calls above.

**`clone3(CLONE_INTO_CGROUP)` is NOT used.**  It is accepted and does NOT
place the child on the measured kernel (#7), and the placement is never
taken on faith: a host that cannot do the race-free path is told so.  It
may be used later on a host that proves it, and then only behind the same
verification as everything else.

### 3. The activation, the delegation and the ownership boundary

Two root-owned unit files under `/etc/systemd/system`:

- `pgroups-supervisor.service`: `User=root`, `Delegate=yes`,
  `KillMode=control-group`, `Type=exec`, `Restart=no`, a root-owned
  `ExecStart`, and the hardening of the unit (`NoNewPrivileges=`,
  `ProtectSystem=strict`, `ProtectHome=`, `PrivateTmp=`,
  `RestrictAddressFamilies=AF_UNIX`, `DevicePolicy=closed`);
- `pgroups-supervisor.socket`: `ListenStream=/run/pgroups/supervisor.sock`,
  `SocketMode=0660`, `SocketGroup=pgroups-clients`, `Accept=no`.

**`User=root` is deliberate.**  systemd chowns a delegated subtree to the
`User=` of the unit, and a subtree that belongs to the workload identity is
a subtree the workload may write to: the containment would be a subtree the
workload owns.  The privilege separation here is between the ROOT
Supervisor and the UNPRIVILEGED workload, and it is made by the DROP of
the credentials and not by the user of the unit.

**The ownership boundary:**

```
systemd system manager
  └── pgroups-supervisor.service        (systemd owns this cgroup)
        └── pgroups-<invocation id>      (the Supervisor owns this one)
              └── the workload and its descendants
```

Exactly one manager per subtree: systemd above the delegation boundary, the
Supervisor below it, and never both over the same one.  The Supervisor
creates one cgroup per workload, and its name is derived from the caller's
invocation identifier - never from a path the caller may name.  The cgroup
files stay root-owned, so the workload cannot write them: the write is
refused with `EACCES` (measured in #14).

### 4. The workload identity and the credential drop

**The identity is fixed by the root-owned configuration.**  One uid/gid for
all the workloads is enough for the containment, because the cgroup files
stay root-owned and no privileged descriptor is inherited; a per-invocation
uid is not assumed and not needed.  The uid/gid is created at install time
and is not a request field.

**The drop is the one #14 MEASURED**, and the order matters:

1. close every descriptor except the three standard ones and the two pipes
   of the protocol, and mark the protocol pipes non-inheritable - a close
   that fails is a refusal and not a warning;
2. wait for the attach token, read WHOLE: a byte, a wrong token or the end
   of the pipe all keep the program out;
3. `setgroups([])`;
4. `setgid(gid)`;
5. `prctl(PR_SET_KEEPCAPS, 1)` - the capabilities are KEPT across the uid
   change on purpose;
6. `setuid(uid)` - real, effective and saved at once, so that nothing can
   be given back;
7. the capability drop: for every capability of the bounding set, raise the
   effective set to that ONE capability together with `CAP_SETPCAP`,
   `prctl(PR_CAPBSET_DROP)` it, and then empty the permitted, effective
   and inheritable sets and clear the ambient set;
8. `prctl(PR_SET_NO_NEW_PRIVS, 1)`;
9. report the identity, and the Supervisor verifies the report AND the same
   facts from the HOST side out of `/proc/<pid>/status`;
10. only then the `execve` of the requested argv, with the sanitized
    environment.

The order of step 7 is not the order the issue of #14 names, and the reason
is measured: a capability may only be dropped from the bounding set while
it is in the EFFECTIVE set, and the kernel refuses the drop with `EPERM`
when the effective set does not carry it.  The measured order raises the
effective set to the one capability that is about to be dropped, one at a
time.  This ADR follows the measurement.

The verification is not a belief: the identity of the child is read out of
`/proc/<pid>/status` from the HOST side, and it happens BEFORE the gate
that releases the program is opened.

### 5. The invocation boundary

**ADR 0001**, in five lines: a UNIX domain socket activated by systemd,
`SocketMode=0660` and `SocketGroup=pgroups-clients`; the peer's uid from
`SO_PEERCRED` is the identity and is checked against a root-owned policy
file; the request is a closed set of fields - an argv vector, a working
directory, an environment, a deadline, a profile name and a caller-chosen
128-bit identifier - and a field outside the set is a refusal; the state is
in memory, there is no restart policy and no persistent registry; a lost
answer is resolved by ASKING about the identifier and never by sending the
request again.

### 6. The launch barrier and the attach/verify protocol

The six steps of #14, in their order:

1. the Supervisor creates a FRESH cgroup for the workload, below the
   boundary it was given;
2. it forks a TRUSTED bootstrap child that blocks on a private gate before
   it runs any instruction of the workload;
3. it attaches the child with the explicit fork-then-write path - the pid
   into `cgroup.procs` - and it verifies the membership FROM THE HOST SIDE
   before it goes on;
4. the child drops the credentials and reports who it is;
5. the Supervisor verifies that report, and it verifies the same facts out
   of `/proc`;
6. only then does the child exec the requested argv.

Nothing is a silent fallback: a step that cannot be verified is a REFUSAL,
and the refusal kills and reaps the child, removes the cgroup and says
which step failed.  The window between the fork and the attachment is real
and is not closed by anything in user space - the child process itself is
outside the subtree until the attachment - and the gate is what keeps the
WORKLOAD's own code on the right side of it.

### 7. The handle, the states, the stop, the wait, the cancellation and the timeout

**The handle** is the invocation identifier of ADR 0001 plus the host pid.
Internally the Supervisor keys on the identifier and identifies the process
by `(pid, starttime)`, because a pid alone is not an identity: a pid is
reused, and the host pid is the one every consumer of a pid already uses.

**The states**, and the rules about them:

| state | what it means | what it carries |
| --- | --- | --- |
| `refused` | the request was refused; NOTHING was started | a reason from a closed set |
| `launching` | the Supervisor is creating the cgroup and forking | nothing |
| `running` | the workload is alive | the host pid |
| `ended` | the workload ended on its own | its exit status |
| `stopped` | the Supervisor stopped it | NOTHING - a stopped run has no exit status |
| `unknown` | the Supervisor cannot say | NOTHING - never read as running, never read as stopped |

The transitions are: `refused` and `unknown` are terminal; `launching`
becomes `running` or `refused`; `running` becomes `ended`, `stopped` or
`unknown`; a state is never invented and never guessed.

**The lifetime of a connection is not the lifetime of an invocation.**  The
Supervisor answers over a transport that may break at any moment, and a
broken transport ends the transport: the invocation keeps running to its
deadline, its record survives the break, and a caller that lost an answer
may reconnect and ask about its own invocation (ADR 0001).  A disconnect
does not stop the workload and does not erase the record.

**The stop** is one write to `cgroup.kill`, and then an INDEPENDENT
confirmation that the cgroup is empty: `cgroup.events` says
`populated 0` AND `cgroup.procs` is empty.  The stop is bounded, it is
idempotent (a second stop of an empty cgroup is accepted and safe), and a
stop whose emptiness could NOT be confirmed is an `unknown` and never a
`stopped`.  The reap is a separate thing: the Supervisor reaps its own
child, and a zombie is not a live task of the cgroup (measured) and is
reaped anyway.

**The deadline** is the Supervisor's own clock and not the caller's: when
it passes, the Supervisor performs the same stop, and the invocation ends
as `stopped` with no exit status.

**The wait** is bounded by the deadline and by the request's own timeout,
and it ends with `ended` and a status, or with `stopped`, or with
`unknown`.

**The cancellation** is the stop.  There is no graceful phase in the first
version: the stop is a kill, and a workload that needs a graceful shutdown
keeps its own mechanism until a named profile adds one.

### 8. The crash, the recovery and the partial failures

**The crash of the Supervisor** is cleaned up by systemd under
`KillMode=control-group`: the whole subtree dies with it (measured in
#14).  The Supervisor does **not** restart itself: a Supervisor that came
back would come back with an empty memory and would answer every old
identifier with `unknown`, which is true and useless.  After a crash the
identifiers are unknown and the workloads are dead, and the caller is told
that and not the opposite.

**The recovery at start** is bounded and small: the Supervisor looks at the
cgroups below its own boundary and removes the EMPTY ones it finds.  A
non-empty one is left alone and reported: it belongs to something alive,
and the Supervisor is not allowed to guess.

**The partial failures** fail closed, and #14 proved it at eight points
(before the cgroup, after the cgroup, after the fork, after the attach,
during the drop, before the gate, during the kill, during the empty check):
every one of them leaves nothing behind on that host, and the record names
the step that failed.  The ownership of a partial failure is the
Supervisor's while it lives, and systemd's `KillMode=control-group` is the
backstop.

### 9. The optional resource controls and the namespace/security profiles

**The first version has NONE of them.**  The controllers stay off: #14
measured an empty `cgroup.subtree_control` and #5 keeps the resource
controls out of the first version.  A namespace layer is a NAMED PROFILE in
the root-owned configuration, and a request may name a profile and nothing
else - the arguments of the profile are not a request field.

The split is the one #8 measured:

| guarantee | the mechanism |
| --- | --- |
| the lifecycle, the whole-tree stop, the cleanup after a crash | systemd + cgroup v2, the Supervisor of this ADR |
| the filesystem view and the namespaces of a launch | Bubblewrap, per launch |
| a per-launch syscall policy that the unit-wide filter cannot express | libseccomp, per launch |
| a unit-wide syscall policy | systemd `SystemCallFilter=` |
| a unit-wide namespace denial | systemd `RestrictNamespaces=` |

Direct `unshare`, namespace handshakes and manual uid/gid mapping stay
research tools.  The PID namespace is **not** a default and its enablement
is not established: the host-PID producers and consumers of
`agent-isolation` are not inventoried yet (#35).  The user namespace is
not decided here at all: #33 measures whether the root Supervisor needs
one, and no profile uses one before that.

### 10. The consumer compatibility and the adapters

The verdict of `docs/compatibility-matrix.md` stands, and it is not one
verdict but two:

| consumer | the verdict | the reason |
| --- | --- | --- |
| `chatgpt-use` | **NO-GO** | the daemon of a `--session` is a descendant of the CLI that started it, so a cgroup stop reaches it, and the consumer's promise is that the daemon outlives the invocation (blocker 1, measured in the `daemon` scenario); and both consumers promise a stop NARROWER than a workload stop (blocker 3) |
| `agent-isolation` | **NO-GO** | the scope of the agent's own user manager is the only owner of the agent's tree, and a Supervisor below it is a second manager over one subtree (blocker 2); the stops are narrower (blocker 3); the identity of the Supervisor is not the identity of the agent (blocker 4); the limits of the scope belong to the manager that owns it (blocker 6) |
| the generic `process-kit` package | **not blocked** | #19 does not gate the consumers of the library: the library is independent, and the Supervisor is not its third backend |

The migration sequence is: **#19** first, and then **#20** (`chatgpt-use`)
and **#21** (`agent-isolation`) separately, each with its own evidence and
its own decision - `#21` may conclude NO-GO, and this ADR says that it
may.

What an adapter MAY do: map the closed states of the Supervisor onto the
outcomes of the consumer.  What an adapter MAY NOT do: narrow a workload
stop into a child stop, own the session daemon of `chatgpt-use`, become a
second manager over the scope of `agent-isolation`, move the capture into
the Supervisor, or carry the resource limits of the scope.

### 11. The host matrix, the failure modes, the observability and the overhead

**The prerequisites:**

| the prerequisite | the floor | the measured host |
| --- | --- | --- |
| the kernel | 5.14 (the first with `cgroup.kill`) | 6.8.0-147-generic (the host-root experiment) and 7.2.10-200.fc44 (the namespaces experiment) |
| the cgroup hierarchy | cgroup v2, unified, mounted at `/sys/fs/cgroup` | the same |
| systemd | a version that can write `cgroup.kill` (247 or later) | 255 |
| the privilege | root, in the delegated unit | uid 0 |
| the delegation | the subtree of the unit, measured by DOING it | `/sys/fs/cgroup/system.slice/pgroups-supervisor.service` |
| the workload identity | one fixed uid/gid, created at install time | uid 999, gid 988 in #14 |
| the runtime | Python 3.12, the standard library | the same |
| the channel | AF_UNIX | the same |

**The failure modes, all fail-closed and all with a reason:**

| the host | the answer |
| --- | --- |
| no cgroup v2 | `unsupported_host`, naming the missing hierarchy |
| no delegation | `unsupported_host`, naming the delegation - the delegation is measured by creating and removing a probe directory, not by reading a bit |
| no `cgroup.kill` | `unsupported_host`, naming the missing file |
| no socket | the caller sees a connection error, and there is NO fallback that runs the workload locally |
| no uid | refused at the install, not at the launch |

**The observability:** the journal of the unit, one structured record per
invocation, one per step of the launch, one per stop.  A record says what
was VERIFIED and what was NOT, because a record that says only "the child
failed" hides the step that failed.

**The overhead is NOT MEASURED, and #19 has to measure it and publish the
numbers:** the launch latency, the duration of the stop, the steady-state
memory, the number of descriptors and the number of processes.  The
duration of the stop is the one the compatibility matrix names as a gap:
#7 and #14 measured that the stop is one write and that the emptiness is
read out of the kernel, and neither measured how long it takes.

## The API

The wire is the protocol of ADR 0001.  The client is a thin module in the
Supervisor's own tree - never in `src/process_kit` - and it says nothing
that the wire does not say:

```python
from pgroups_supervisor import SupervisorClient

client = SupervisorClient("/run/pgroups/supervisor.sock")

invocation = client.submit(["git", "diff", "--stat"], deadline=30.0)
invocation.state          # "running"
invocation.pid            # the host pid

state = client.wait(invocation.id, timeout=35.0)
state.status             # the exit status, and only for the state "ended"
```

| the call | what it does | what it returns |
| --- | --- | --- |
| `submit(argv, *, cwd=None, env=None, deadline=None, profile=None)` | starts a workload under the fixed identity | an invocation with an id, a pid and a state |
| `status(invocation_id)` | asks for the state | one of the six states |
| `stop(invocation_id)` | stops it | the state after the stop, and `unknown` if the emptiness could not be confirmed |
| `wait(invocation_id, timeout=None)` | waits for the end | `ended` with a status, `stopped`, or `unknown` |

The rules of the API are the rules of the states: a `submit` that was
refused starts nothing; an `unknown` is an `unknown`; a stopped workload
has no exit status; and a request whose ANSWER was lost is not sent again -
it is asked about, with the same identifier, and the answer is definitive
for as long as the record of that invocation is retained.

**The output of the workload is not captured in this version.**  The
workload's stdout and stderr go to the journal of the unit, and the
Supervisor does not read them.  The capture, the caps and the finalization
belong to the library; a later profile may hand the caller a read-only
pipe, and that pipe would be created by the Supervisor - a caller-supplied
descriptor is refused.

## The rejected alternatives

| the alternative | why it is rejected |
| --- | --- |
| runc / libcontainer | the comparison of #6 was never made (the issue was closed as NOT_PLANNED); the direct approach is the one #5 selected and #14 measured, and a container runtime brings a rootfs, an init shim and a state directory that this component must not have |
| Docker, Podman, containerd, Kubernetes | the same, and worse: a deployment model this repository forbids outright |
| transient systemd units with polkit | ADR 0001: the caller would own the unit policy, and `ExecStart=` is arbitrary root execution |
| sudoers or a setuid launcher | ADR 0001: the authorization would be expressed in a language looser than the property |
| a D-Bus method on the system bus | a bigger surface than one socket with one protocol, and the same property problem |
| a second manager over the scope of `agent-isolation` | the kernel does not refuse it, and that is exactly why the design has to |
| a persistent registry, a database, a scheduler, a restart policy | no evidence requires one, and they make an ambiguous outcome permanent |
| a per-command rootfs, an image, an init shim | no measured need, and #5 forbids it |
| direct `unshare` as the backend | research-only per #8; Bubblewrap is the sandbox, systemd and cgroup v2 are the lifecycle |
| all namespaces by default | #8 measured each layer as INDEPENDENT; a default that is not measured is not a default |
| a third backend in `process-kit` | the library is a process-group and direct-child library, and a cgroup workload has a different ownership, activation and failure contract |

## The consumer-by-consumer GO / NO-GO

| consumer | the decision | the condition that could change it |
| --- | --- | --- |
| `chatgpt-use` | **NO-GO** | a separately owned daemon boundary, designed and proven, plus a stop that is narrower than the cgroup stop.  A thin adapter cannot solve it: the daemon IS a member of the cgroup |
| `agent-isolation` | **NO-GO** | a distinct child workload boundary with exclusive ownership AND a real use case; otherwise the agent's own user manager keeps the session scope |
| the generic library | **GO, unchanged** | the Supervisor is not the library's backend and does not touch it |

## GO / NO-GO, and the conditions

**GO** for the standalone Supervisor capability described here, on the
conditions below.  **NO-GO** for both consumers, and NO-GO for anything
outside the decisions above.

The conditions are not a wish list; each one names the measurement that is
missing today:

1. **the duration of the stop** is measured and published - #7 and #14
   measured the stop and not its bound;
2. **the invocation boundary of ADR 0001** is implemented and proved by
   ADVERSARIAL tests on a real host: an unknown request field is refused,
   an unauthorized uid is refused, the frame is bounded, a disconnect stops
   the workload, a dead Supervisor answers `unknown`, and one caller
   cannot reach another caller's invocation;
3. **the privileged integration** of the Supervisor with Bubblewrap is
   measured on a disposable host (#34) - it is `not-tested` today;
4. **the user namespace question** (#33) is answered before any profile
   uses one;
5. **the host-PID inventory** (#35) is done before any PID namespace is
   enabled;
6. **the syscall policy** (#31) is defined before any seccomp profile is
   offered;
7. **the LSM proof** (#32) is done before any claim is made about an LSM;
8. **the `not yet proven` rows of the compatibility matrix** stay
   `not yet proven`: nothing here promotes them.

## What is NOT proven here

- Nothing in this ADR was MEASURED.  It records the decisions and the
  measurements of #7, #8, #14 and #17, and it does not add one.
- The overhead of the Supervisor is unknown, and the duration of the stop
  is unknown, and both are promised above as measurements of #19.
- The runc/libcontainer comparison of #6 was never made: this ADR adopts
  the direct approach and says so, and it does not claim that the
  comparison would have gone the other way.
- The namespaces are not a policy: #8 measured the layers, not a profile,
  and the profile of a real agent workflow is not written.
- The compatibility of the two consumers is not improved by this ADR: both
  are NO-GO, and the reasons are the measured ones.
