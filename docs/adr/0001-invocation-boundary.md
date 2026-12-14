# ADR 0001: the invocation boundary of the workload Supervisor

- **Status:** PROPOSED - GO for the boundary, NO-GO for the endpoint
- **Date:** 2026-12-14
- **Issue:** #15
- **Decides:** how an unprivileged caller asks the root Supervisor for a
  workload, who is allowed to ask, what a request may carry, how a request
  is bounded and what the caller is told
- **Does not decide:** the architecture of the Supervisor itself (that is
  ADR 0002), the code, the endpoint or the deployment

## What this ADR is

The Supervisor of ADR 0002 runs as ROOT inside a systemd system unit, and
it launches a workload that runs under a fixed unprivileged identity.  That
is a root service with a door in it, and this ADR is about the door: who may
knock, what may be said at the door, what the door answers and what happens
when the answer is lost.

It is a DESIGN and a THREAT MODEL.  There is no daemon here, no socket
activation unit, no D-Bus method, no polkit rule, no sudoers line and no
setuid helper; the endpoint is the work of #19, and this ADR is the contract
that #19 has to implement or to answer differently.

## The threat model

### The attacker

An unprivileged local user who is allowed to talk to the Supervisor.  The
attacker is not assumed to be stupid and is not assumed to be honest: every
field of a request is hostile, the connection may be dropped at any moment,
and the attacker may run many requests in parallel.  The attacker may also
be a compromised WORKLOAD, and a second attacker may hold a valid handle to
a workload that is not its own.

### The assets

1. **Root on the host.**  No request may ever cause code to run with the
   credentials of uid 0.
2. **The Supervisor's own configuration:** the unit file, the policy file,
   the executable and its imports.  A workload must not be able to change
   any of them.
3. **The delegated cgroup subtree.**  The Supervisor is the only manager
   below the delegation boundary, and the cgroup files stay root-owned.
4. **The control channel and the Supervisor's state.**  A caller may not
   reach them except through the operations of this ADR.
5. **Another caller's workload.**  One caller may not see, signal, stop or
   migrate the workload of another caller.

### The attacker-controlled inputs

The argv, the working directory, the environment, the deadline, the
invocation identifier, the number and the timing of the requests, the
identity of the peer (as the kernel reports it), and every descriptor the
caller tries to hand over.  The protocol of this ADR has no field for a
descriptor, so a descriptor is not an input: it is a refusal.

### The trusted computing base

- the systemd system manager, which owns the unit and the delegation
  boundary and cleans the subtree when the Supervisor dies;
- the root-owned unit file and the root-owned policy file;
- the Supervisor executable, its imports and the interpreter it runs under;
- the kernel's cgroup v2 permission checks, which refuse a write from a uid
  that does not own the cgroup (measured: `EACCES`);
- the root-owned socket file and the directory it lives in.

Everything else is the attacker's, including the whole workload tree.

### The privilege transitions

1. **unprivileged caller -> root Supervisor.**  This is a REQUEST and not a
   capability: the caller's request is bounded, validated and answered in
   the Supervisor's own vocabulary.  The caller gains no privilege of its
   own from this transition - it gains a workload it may not configure.
2. **root Supervisor -> unprivileged workload.**  This transition is
   irreversible and it is VERIFIED before the workload runs a single
   instruction of its own (measured in #14).
3. **root Supervisor -> systemd.**  The Supervisor asks systemd for nothing
   at run time: the delegation is in the unit file, and the unit file is
   root-owned and not writable by a caller.

### The confused-deputy risks

The Supervisor holds root and acts on the caller's behalf, so every place
where it does something on the caller's behalf with root rights is a place
where a caller could borrow root.  The ones that matter:

- **opening a caller path as root** - if the Supervisor resolved or opened
  the working directory as root, a caller could point it at a file only
  root may read, and the Supervisor would read it;
- **execing caller code as root** - the argv is the caller's, and the exec
  must happen AFTER the credential drop and not before it;
- **taking a unit property from the request** - `ExecStart=`, `User=`,
  `Delegate=`, `Environment=` and the rest are the root policy, and a
  request that carries them is a request for arbitrary root execution;
- **naming a cgroup path** - a caller that may name a path may name a
  subtree that belongs to somebody else, and the Supervisor would write
  into it;
- **passing a descriptor** - a descriptor that refers to a cgroup control
  file is a root door, and a descriptor that refers to the control channel
  is a second door;
- **signalling by pid** - a pid is reusable, and a pid alone is not an
  identity.

### The assumptions

- the workload identity is not uid 0 and holds no capability;
- the cgroup directories and control files under the delegation boundary are
  root-owned, so the workload cannot write them (measured in #14: the write
  is refused with `EACCES`);
- the Supervisor's files, the unit file and the policy file are root-owned
  and not writable by the workload or by a caller;
- the kernel's permission checks are the boundary, and the Supervisor does
  not widen them on the caller's behalf;
- the socket file and the directory that holds it are root-owned, so a
  caller cannot replace the socket with its own.

## The candidates

### 1. Transient systemd units through the system bus and polkit - NO-GO

The caller asks the system manager for a transient unit.

The polkit action behind it is `org.freedesktop.systemd1.manage-units`, and
the property set of `StartTransientUnit` is the WHOLE property set of a
unit: `ExecStart`, `User`, `Delegate`, `Environment`,
`CapabilityBoundingSet` and the rest.  A rule that grants the action to a
group grants the creation of a unit with an arbitrary `ExecStart` - that is
arbitrary root execution under a nicer name, and it is exactly what this ADR
must not allow.  The alternative is a rule per property, and polkit cannot
express "this property may be this value": it authorizes an ACTION, not a
property set.

It fails on the other axes too.  The unit NAME is chosen by the caller, so
one caller may squat a name another caller wants and may impersonate a unit
that an operator believes.  The unit lives in the manager, so it outlives
the caller's connection: that is the persistent registry this repository
forbids, and it makes the outcome of a lost request ambiguous in a way that
the manager itself cannot resolve.  The delegation is a caller-chosen
property too, and a caller that may set `Delegate=` may take a subtree away
from the manager.

**Rejected.**  It gives the caller the unit policy, and the unit policy is
root execution.

### 2. A fixed root-owned service with a narrow request channel - GO

The unit, its properties, its executable, its policy and its identity are
root-owned and fixed.  The only thing the caller may do is to send a
bounded request on a narrow channel and to ask about the invocations it
started.

This is the candidate this ADR chooses.  The reasons are in the table
below and in the design below.

### 3. sudoers or a root-owned launcher - NO-GO

sudoers constrains a COMMAND and its ARGUMENTS, and constraining them
safely is a known hard problem: a wildcard in an argument, a shell in the
path, an `env` in front of the command, a program that is itself a
wrapper - each of them is a way to make the rule mean something else than it
says.  The rule would also have to name a fixed launcher, and the launcher
would have to exec the caller's argv as root, which is a root command
execution interface with a sudoers rule in front of it.

A setuid helper is worse, not better: a setuid-root program that execs a
caller's argv IS the arbitrary root execution, with the privilege drop of
the exec replaced by the setuid bit.  The issue names this a high-risk
option and not the default, and it is right to.

**Rejected.**  The authorization is expressed in a language whose power is
larger than the property it has to express.

### 4. Other systemd-native mechanisms - NO-GO as a class

Every other systemd-native door has the same shape as candidate 1: the
unit properties are the policy, and the caller reaches them through a
mechanism whose authorization unit is the unit, not the property.  A fixed
socket-activated unit (candidate 2) is the one systemd-native mechanism
that is NOT in this class, because the unit is not created by the caller
and the caller never touches a unit property.

### 5. A command string of any kind - NO-GO

No shell, no `sh -c`, no string that is parsed into an argv.  The request
carries an argument VECTOR and the Supervisor passes it to `execve` as one.

### The comparison

| axis | transient unit + polkit | fixed service + narrow channel | sudoers / setuid launcher |
| --- | --- | --- | --- |
| least privilege | the caller owns the unit policy: `ExecStart`, `User`, `Delegate`, environment | the caller owns nothing but a request; the unit, the identity and the path of the workload are root policy | the caller owns an argument contract that a rule has to constrain by hand |
| auditability | every property is in the journal, and every property is a hole | one small protocol, one root-owned policy file, one audit line per invocation | one rule file, and the rule's meaning depends on sudo's argument matching |
| user experience | good (`systemd-run`) | one connection, one request, one answer | a password prompt, or `NOPASSWD`, which is its own risk |
| cancellation | `systemctl stop` of a unit the caller named | one stop request on a handle the caller owns | `sudo` has no cancellation of the started work |
| descriptor passing | not expressible | not offered at all: the protocol has no descriptor field | not expressible |
| failure recovery | the unit survives the caller, so the outcome of a lost request is ambiguous | the state is in memory and an unknown state is answered as unknown | the launcher is gone and the work is not |
| maintenance burden | polkit rules, D-Bus policy and a property surface that grows with systemd | one unit, one socket unit, one policy file | a rule that has to be re-audited on every sudo upgrade |
| verdict | NO-GO | **GO** | NO-GO |

## The chosen design

### The channel

A UNIX domain socket, activated by systemd and owned by the unit:

- `pgroups-supervisor.socket`: `ListenStream=/run/pgroups/supervisor.sock`,
  `SocketMode=0660`, `SocketGroup=pgroups-clients`;
- `pgroups-supervisor.service`: `Accept=no`, `User=root`,
  `Delegate=yes`, `KillMode=control-group`, `Restart=no`, a root-owned
  `ExecStart`, and the hardening properties the unit needs
  (`NoNewPrivileges=`, `ProtectSystem=strict`, `ProtectHome=`,
  `PrivateTmp=`, `RestrictAddressFamilies=AF_UNIX`, `DevicePolicy=closed`).

The socket is activated by systemd and not created by the Supervisor, so
there is no window in which a caller may create a socket of its own where
the real one should be, and there is no race between the socket and the
service that serves it.

`Restart=no` is a decision and not an omission: a Supervisor that came back
would come back with an empty memory and would answer every old identifier
with "unknown", which is true but useless.  A restart policy is not approved
here.

The exact unit files are the work of #19; what is decided here is the set of
properties above and the fact that the files are root-owned.

### The authorization

Two steps, and they answer two different questions:

1. **The group is the door.**  Only a member of `pgroups-clients` may
   connect at all, because the socket's mode and its group say so.  The
   directory that holds the socket is root-owned, so a member of the group
   cannot replace the socket.
2. **The uid is the identity.**  The Supervisor reads the peer's uid from
   `SO_PEERCRED` and checks it against the root-owned policy file.  A peer
   that is not allowed gets a refusal and a closed connection, and it learns
   nothing about anything else.

The group alone would be too coarse: every member of it would be every other
member's caller.  The uid alone would be too fine: it would mean a policy
file with an entry per user.  The two together are a coarse door and a fine
identity, and the policy file is the fine part.

### The protocol

A frame is a 4-byte big-endian length and a UTF-8 JSON object, and the
length is bounded BEFORE the body is read.  A frame above the bound is
refused and the connection is closed; the Supervisor never reads a length it
cannot hold.

The request is a closed set of fields, and a field that is not in the set is
a refusal - not an ignored field.  A request that carries `ExecStart`,
`User`, `Delegate`, a cgroup path, a uid, a gid, a capability set,
`no_new_privs`, a namespace argument or a descriptor is refused with
`bad_request`, and refusing it is what keeps the door narrow.

| field | meaning | the limit |
| --- | --- | --- |
| `op` | `submit`, `status`, `stop` or `wait` | one of the four |
| `invocation_id` | 32 lowercase hex characters (128 bits), chosen by the CALLER | exactly 32 characters, `[0-9a-f]` |
| `argv` | the argument VECTOR, never a string | 1..256 entries, 4096 bytes each, no NUL byte |
| `cwd` | an absolute path, or absent | 4096 bytes, must be under an allowed root of the policy |
| `env` | the environment of the workload | 0..64 entries, 4096 bytes each, names from the allowed list of the policy |
| `deadline_seconds` | the lifetime of the workload | greater than zero, at most the maximum lifetime of the policy |
| `profile` | the name of a trusted profile | one of the profiles of the policy; the default profile is not a sandbox |

The answer carries the state of the invocation and nothing else:

| field | meaning |
| --- | --- |
| `ok` | whether the operation itself succeeded |
| `state` | `refused`, `launching`, `running`, `ended`, `stopped` or `unknown` |
| `pid` | the host pid of the workload, when there is one |
| `exit_status` | the status of the workload, and ONLY for the state `ended` |
| `reason` | why the request was refused, from a closed set of reasons |
| `error` | why the operation failed, from a closed set of errors |

The states are the ones of ADR 0002 and the rules about them are there.  Two
of them are worth naming here: a workload the Supervisor STOPPED has no exit
status, and an `unknown` is never read as a `running` and never as a
`stopped`.

### The identity of the invocation

The identifier is chosen by the CALLER, and that is the whole answer to the
ambiguity of a lost answer: a request whose answer was lost is not sent
again - it is ASKED about, with the same identifier.

**The record is registered BEFORE the workload is started.**  The
registration is ONE step that reserves the identifier, and it happens
before the fork, before the cgroup and before the child: a submit that
arrives while the same identifier is registered is refused with
`duplicate_invocation`.  It is never a second workload, and it is never a
second registration that overwrites the first one.  A caller that submits
the same identifier twice learns that the identifier is taken, and it does
not learn anything about the invocation that holds it.

The record of an invocation holds: the identifier, the uid that owns it, the
state, the host pid and its start time, the exit status (only for the state
`ended`), the reason (only for the state `refused`), the deadline and the
time of the end.  It does NOT hold the argv and it does NOT hold the
environment: the answers do not need them, and a record that does not hold
them cannot leak them.

The identifier is also the AUTHORIZATION of the later operations: an
invocation belongs to the uid that submitted it, and a `status`, a `stop`
and a `wait` for an identifier that belongs to somebody else are answered
exactly like an identifier that does not exist.  One caller therefore cannot
learn whether another caller's identifier exists, and it cannot signal it,
stop it or migrate it.

**The retention is bounded and it is long enough to be useful.**  A record
of a finished invocation is kept for a window that is at least the maximum
lifetime of a workload plus a margin, so that a caller that lost an answer
can ALWAYS reconnect within the lifetime of its own workload and get a
definitive answer about it - `running`, `ended` or `stopped`.  After
the window the record is pruned and the answer is `unknown`, which is
truthful: the record is gone, and what is gone is not known.

The registry is in memory.  It is not written to disk, and the Supervisor
does not restart itself, so an identifier of a Supervisor that died is
unknown - and the workload of a Supervisor that died is dead with it, under
the `KillMode=control-group` of the unit (measured in #14).

### The lifecycle of a request

| operation | what it does | what it answers |
| --- | --- | --- |
| `submit` | starts a workload under the fixed identity | `running` with the host pid, or `refused` with a reason |
| `status` | asks for the state of one invocation | one of the six states, and never a guess |
| `stop` | stops one invocation | the state after the stop, and `unknown` if the emptiness could not be confirmed |
| `wait` | waits for the end of one invocation, bounded by the deadline | `ended` with a status, or `stopped`, or `unknown` |

The deadline is enforced by the Supervisor and not by the caller: when it
passes, the Supervisor performs the same stop that a `stop` request
performs, and the invocation ends as `stopped` with no exit status.
Cancelling a request from the caller's side is the same stop.

### The connection and the invocation are two lifecycles

The connection is the TRANSPORT and the invocation is the UNIT OF WORK, and
the two do not end together.  A disconnect ends the connection and nothing
else: the record of the invocation survives it, and the workload survives
it.

| the disconnect happens while | what the Supervisor does | what the record says afterwards |
| --- | --- | --- |
| the invocation is `launching` | the launch goes on: the registration already happened, and a launch that is not finished is not undone by a broken pipe | `launching` and then `running` or `refused` |
| the invocation is `running` | nothing: the workload keeps running to its deadline, and the owner may reconnect and stop it earlier | `running` until the deadline, then `stopped` |
| the invocation is finishing | nothing: the end of the workload is recorded whatever the transport did | `ended` with the status, or `stopped` |

The workload of a disconnected caller is still the Supervisor's: it is
stopped at the deadline, exactly like the workload of a caller that is
still there, and its record is pruned by the retention window.  The bounds
are the ones of the policy - the maximum lifetime, the maximum number of
concurrent workloads and a maximum number of live invocations per uid - so
a caller that opens invocations and disappears leaves behind work that is
bounded in time and in number.  A caller that wants its workload to die
with it says so: it stops the invocation before it goes away.

**The rule that was here before this revision was wrong.**  It stopped the
workload on the disconnect and FORGOT the invocation, and it broke the very
contract it was meant to serve: the record that resolves an ambiguous
submit was destroyed by the disconnect that made the submit ambiguous, and
the caller could not tell a workload that ran and was stopped from one that
never ran.  A disconnect does not destroy a record any more.  It is the
reason this ADR was revised, and the reason the revision is a change of the
CONTRACT and not of the wording.

### The failure outcomes

Every one of them is truthful and closed:

| the failure | the answer | what was started |
| --- | --- | --- |
| the caller is not allowed | `not_authorized`, the connection is closed | nothing |
| the request carries an unknown field, or breaks a limit | `bad_request` with the limit that broke | nothing |
| the host cannot do it | `unsupported_host` with the missing prerequisite | nothing |
| the limit of concurrent workloads is reached | `too_many_workloads` | nothing |
| the identifier is already registered | `duplicate_invocation` | nothing: the first invocation owns the identifier and keeps it |
| a step of the launch failed | `refused` with the step that failed | nothing that survived: the child is killed and reaped and the cgroup is removed |
| the answer was lost | the caller asks about the identifier, and the answer is definitive within the retention window | the state is whatever it is, and `unknown` only after the window |
| the Supervisor died | the connection is closed | the workload died with it, under `KillMode=control-group` |
| the emptiness of the cgroup could not be confirmed | `unknown` | the workload MAY still be running |

An ambiguous submission is NOT retried blindly.  The identifier is the
client's, and the only way to resolve the ambiguity is to ask about that
identifier, never to send the request again: a second request with a new
identifier is a SECOND workload, and the caller has to know that.

### The checks of the recovery contract

These are the checks the revision above has to satisfy, and they are the
contract that #19 has to PROVE with adversarial tests on a real host:

| the check | the invariant it pins |
| --- | --- |
| the identifier is registered atomically, before the fork | a submit that is in flight and a later query of the same identifier find ONE record |
| a submit with an identifier that is already registered is refused | `duplicate_invocation`, and never a second workload |
| the record survives a disconnect and the caller recovers the result after reconnecting | the answer of a lost submit is `running`, `ended` or `stopped`, and not `unknown` |
| a disconnect during `launching`, during `running` and during the completion | one defined behaviour per phase, and no phase that loses the record |
| the retention is bounded and the records are cleaned up safely | a record is pruned after the window, and the answer is `unknown` afterwards |
| the record is authorized by the uid of its owner | a reconnecting caller may reach its own invocation and nobody else's |
| the resources stay bounded | the maximum lifetime, the maximum number of concurrent workloads and the maximum number of live invocations per uid |

### What the root side never does

- it never execs the caller's argv as root: the exec happens in the child,
  after the credential drop, and the drop is irreversible;
- it never opens a caller-supplied path as root: the working directory is
  checked as a STRING (normalized, absolute, under an allowed root) and the
  `chdir` happens in the child, after the drop, as the workload identity;
- it never interprets a caller string: there is no shell, no glob and no
  expansion, and the argv is passed to `execve` as one vector;
- it never takes a unit property, a cgroup path, an identity, a capability
  set or a profile argument from the request: the workload identity, the name
  of the cgroup and the profile are the Supervisor's own configuration;
- it never accepts a descriptor: the protocol has no descriptor field, so
  the only descriptor in play is the socket, and the child gets none of the
  Supervisor's descriptors (the hygiene is measured in #14);
- it never runs untrusted code before the placement is verified and the
  credentials are dropped (the launch protocol is measured in #14);
- it never keeps a persistent registry and never restarts itself.

### The configuration

One root-owned file, `/etc/pgroups/supervisor.conf`, mode 0644 and owned by
root, holds: the allowed uids, the allowed working-directory roots, the
allowed environment names, the allowed profiles, the maximum lifetime of a
workload, the maximum number of concurrent workloads and the identity the
workload runs as.  None of these is a request field, and none of them is
readable-and-writable by a caller: the file is the trusted configuration of
the boundary, and it is the reason the boundary is auditable at all.

## The invariants, and where each one is met

| The invariant of #15 | Where this ADR meets it |
| --- | --- |
| the caller is unprivileged and potentially malicious | the threat model above; every request field is hostile |
| the argv may select a program, but never runs with root credentials | the child drops the credentials before the `execve`, and the drop is verified |
| the caller cannot select the unit, the properties, the cgroup path, the identity, the groups, the capabilities, `no_new_privs` or the cleanup | the request is a closed set of fields; a field outside it is a refusal; the rest is the root-owned policy |
| the root component accepts no shell command string | the argv is a vector; a string that is not a vector is not a field |
| the environment, the cwd, the executable and the stdio have explicit policies | the policy file names the allowed environment names and the allowed cwd roots; the stdio is fixed by the Supervisor and not by the request |
| root must not resolve caller-controlled paths on the caller's behalf | the cwd is a string check at the root side and a `chdir` at the workload side |
| no caller-supplied writable descriptor refers to a cgroup file or to the control channel | the protocol passes no descriptor at all |
| the requests are bounded in size and in lifetime, and have a unique identity | the frame bound, the field bounds, the maximum lifetime and the caller's 128-bit identifier |
| no persistent registry and no restart policy | the registry is in memory, `Restart=no`, and a dead Supervisor answers `unknown` |
| the connection and the invocation are two lifecycles | a disconnect ends the transport and not the invocation: the record survives it, and the owner may reconnect and stop the workload |
| the identifier is registered before the launch, and only once | a submit with a registered identifier is refused with `duplicate_invocation`, and a lost answer is resolved by asking about the identifier |
| one caller cannot inspect, signal, cancel or migrate another caller's workload | the ownership of the identifier, and the refusal that does not distinguish "not yours" from "not there" |
| the outcomes are truthful and closed | the table of the failure outcomes |
| an ambiguous submission is not blindly retried | the identifier is the caller's and the ambiguity is resolved by asking about it |
| the Supervisor's own files are root-owned and not writable by a workload | the unit file, the policy file and the executable are root-owned; the workload runs as another uid |
| the design preserves the ownership and the cleanup invariants of #14 | the delegated subtree, the root-owned cgroup files, the one-write stop and the `KillMode=control-group` cleanup are the ones #14 measured |

## The rejected candidates, in one line each

- **transient systemd units with polkit** - the caller would own the unit
  policy, and `ExecStart=` is arbitrary root execution;
- **polkit rules that constrain the properties** - polkit authorizes an
  action, and it cannot say which property may have which value;
- **sudoers** - the rule must express a property of an argument vector in a
  language whose matching is looser than the property;
- **a setuid launcher** - a setuid-root program that execs a caller's argv
  IS the arbitrary root execution;
- **a D-Bus method on the system bus** - a global bus and a policy file are
  a bigger surface than one socket with one protocol, and the D-Bus policy
  cannot express the property either;
- **`systemd-run --user --scope`** - the user manager and the workload share
  the uid, so there is no boundary at all;
- **a shell string** - no parsing, no interpolation, no shell;
- **a persistent registry, a database or a restart policy** - no evidence
  requires one, and both make an ambiguous outcome permanent.

## GO / NO-GO

**GO** for candidate 2: a fixed root-owned systemd unit with a UNIX domain
socket, a closed request format, the peer's uid from `SO_PEERCRED` as the
identity, a root-owned policy file for everything else, in-memory state and no
restart policy.

**NO-GO** for candidates 1, 3, 4 and 5, for the reasons above.

**NO-GO** for building any of it in this issue: #15 is a design issue, and
the endpoint, the unit files and the tests are the work of #19.  This ADR is
the contract that #19 has to implement, to measure and to answer differently
if the measurements say so.

## What is NOT proven here

- Nothing here was MEASURED.  The rejections of polkit, sudoers and the
  setuid helper are argued from the documented semantics of those
  mechanisms, and not from an experiment on this host, and they are marked as
  arguments.
- The refusal of an unknown request field, the refusal of a request from an
  unauthorized uid, the bounded frame, the refusal of a duplicate
  identifier, the survival of the record across a disconnect and the
  recovery of the result after a reconnect are CONTRACT and not
  observations: #19 has to write the adversarial tests that prove them,
  and the checks of the recovery contract are listed above.
- The stop of the Supervisor and the emptiness of the cgroup are measured
  (#7 and #14); the DURATION of that stop is not measured anywhere, and ADR
  0002 promises that measurement.
- The compatibility of this boundary with the two consumers is answered in
  ADR 0002 and in `docs/compatibility-matrix.md`: neither consumer may use
  it yet.
