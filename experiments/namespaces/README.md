# The optional namespace and security layers: an experiment

This directory is an EXPERIMENT, not a package and not a part of
`process-kit`.  The contract of the package says that it knows nothing
about cgroups, namespaces or service managers, and that stays true:
nothing in `src/process_kit` knows this directory exists, and nothing here
imports the package.

The question is the one of issue #8 of this repository: **which Linux
isolation layers can be enabled independently around an already-owned
workload, without imposing a rootfs/container image model or breaking
host-side lifecycle accounting?**  The baseline is the root-owned cgroup
boundary of #14 (`experiments/host_root`), and the credential drop, the
removal of the supplementary groups and capabilities, the descriptor
hygiene and `no_new_privs` are MANDATORY properties of every profile - not
optional layers.  They are measured by #14 and are not repeated here.

The short answer this experiment gives is measured, not argued:

- every layer the issue names - user, mount, PID, network, IPC, UTS - is an
  INDEPENDENT option on this host: a profile enters exactly the layers it
  names and no others, and the measurement is the INODE of each namespace
  before and after, not a claim of the code;
- on an UNPRIVILEGED host the other namespaces exist only INSIDE a user
  namespace: `unshare(CLONE_NEWNS)` alone is refused with `EPERM`, and the
  same call after `CLONE_NEWUSER` succeeds.  That is a property of this
  host and this privilege model: it is NOT a proof that the root Supervisor
  of #14 needs a user namespace, and this experiment does not claim it;
- the PID namespace gives the workload pid 1 and a procfs of its own, and
  the HOST pid and the namespace-local pid are DIFFERENT numbers: a host
  kill by the local pid would reach ANOTHER process (on this host, the
  process that has that pid - `systemd` was what the local pid 1 named);
- an empty network namespace is NOT an enforced deny policy by itself, and
  the experiment measures both halves: egress is refused for want of a
  route, and the process may NOT join the host's network namespace
  (`setns` is refused with `EPERM`);
- seccomp is an independent layer as well: an allow filter, a deny filter,
  and a profile that CANNOT be installed - which fails CLOSED;
- the LSM label is carried into the namespace unchanged, and the
  experiment records it instead of claiming an isolation it does not have.

Everything below was MEASURED on the host of the next section.  Every
MEASUREMENT comes out of a scenario that prints one line of JSON, and every
scenario is read by a test that says what the measurement means.

## The host it was measured on

- Linux `7.2.10-200.fc44.x86_64`, x86_64, glibc 2.43, SELinux ENFORCING
  (`unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023`), AppArmor absent.
- The process runs as uid `1000` (unprivileged), with unprivileged user
  namespaces ENABLED.  Everything else is entered inside a user namespace.
- A subordinate id range is available for this user
  (`/etc/subuid`, `/etc/subgid`: `524288:65536`), with `newuidmap` and
  `newgidmap` installed - so a RANGE of uids can be mapped, not only one.
- `bwrap` is installed, and it is the Bubblewrap that `agent-isolation`
  uses today - the comparison is against it.

The same suite runs anywhere: on a host without unprivileged user
namespaces the tests SKIP with the reason "unshare was refused (...)" and
the count of the tests that ran is the count of the host.  A host that CAN
do it and does not is a FAILURE, and never a skip.

## How to run it

```bash
uv run pytest experiments/namespaces          # local proofs (host-dependent scenarios may skip/not-test)
uv run python experiments/namespaces/scenarios.py host
uv run python experiments/namespaces/scenarios.py integration   # requires root + delegated systemd cgroup v2 + bwrap
```

Required CI mode (no silent skip for missing prerequisites/consumer):

```bash
NAMESPACE_EXPERIMENT_REQUIRED=1 AGENT_ISOLATION_REPO=/path/to/agent-isolation uv run pytest experiments/namespaces
```

The scenarios are:

| Scenario | What it measures |
| --- | --- |
| `host` | what the host is, and what each layer needs from it |
| `user` | the mapping, the range mapping, and the setgroups order |
| `mount` | the root made private, a bind mount, a symlink, a fresh procfs |
| `pid` | the child as pid 1, `NSpid`, the procfs, and the host pid |
| `net` | the empty namespace, the loopback, egress, and joining the host |
| `ipc` | a System V segment, and the host's listing unchanged by it |
| `uts` | the hostname of the namespace |
| `seccomp` | allow, deny, and a profile the kernel cannot install |
| `lsm` | the LSM label the workload carries |
| `bwrap` | what Bubblewrap gives with `--unshare-all` and with a subset, its filesystem guarantees (ro-bind, propagation, symlink), and what it creates when NO namespace is asked for |
| `profiles` | the named profiles, and no layer enabled that was not asked |
| `pid-paths` | the host pid lookup and the stop path across the PID namespace |
| `supervisor-death` | the chain supervisor -> bwrap -> workload -> descendant when the SUPERVISOR is SIGKILLed, with and without a PID namespace |

## The matrix

For each layer: the prerequisite, the privilege model, the setup order,
what is observable, and the cleanup.  "Independent option" means the layer
changed the inode of exactly its namespace, and no other, in a profile
that named it.

| Layer | Prerequisite | Privilege model | Setup order | Observable | Cleanup | Independent? |
| --- | --- | --- | --- | --- | --- | --- |
| **user** | unprivileged userns enabled; a range needs subuid/subgid + `newuidmap` | uid 0 inside, the caller mapped; no capability over the host | FIRST - it is what lets the others be created | `/proc/self/uid_map`, the identity, the setgroups refusal | the mapping dies with the process | YES |
| **mount** | a user namespace here | the caller's mounts, private root | AFTER user, BEFORE any mount: `mount --make-rprivate /` | `/proc/self/mountinfo` propagation, the bind, the procfs | the namespace dies; nothing reaches the host | YES |
| **pid** | a user namespace here | the child is pid 1 | unshare before the FORK | `NSpid`, `/proc/<pid>/status`, a fresh procfs | the namespace dies when its last process does | YES (via `pid_for_children`) |
| **net** | a user namespace here | a new, empty netns | AFTER user | `if_nameindex`, egress, `setns` to the host | the namespace dies | YES |
| **ipc** | a user namespace here | a new IPC namespace | AFTER user | `/proc/sysvipc/shm`, a segment local to it | the namespace dies | YES |
| **uts** | a user namespace here | a new UTS namespace | AFTER user | `gethostname(2)` | the namespace dies | YES |
| **seccomp** | none extra | `no_new_privs=1` then the filter | LAST, after the namespaces | `Seccomp` in the status, the effect on a syscall | the filter dies with the process | YES |

The setup order is enforced by a PROTOCOL and not by a sleep: the child
unshares the user namespace, says so, and WAITS for the parent to write
the maps before it enters anything else.  Seccomp needs no namespace at
all - it is a filter on the process - so it is measured without one.

### The baseline is mandatory, and it is not a layer

`no_new_privs=1` is set for EVERY profile after the layers are entered,
including the empty one: it is the baseline of #14, and a profile that
turned it off would be a profile that is not the one this experiment
claims to measure.  The test reads `NoNewPrivs` back out of the status of
every profile.

### The mapping, and why the order is a prerequisite

The uid and gid maps are written by the PARENT, and `setgroups` has to be
written to `deny` BEFORE the gid map: the kernel refuses the gid map of an
unprivileged writer while `setgroups` is still allowed.  This is measured
and not assumed - the `user` scenario tries the writes in the wrong order
and records the kernel's `EPERM`.

The mapping is also read from the OTHER side: a file the workload makes as
uid 0 inside the namespace is owned on the HOST by the uid 0 is mapped to -
the caller's own - and not by 0.  A mapping that only looks right in
`/proc/self/uid_map` can still hand a consumer a file it does not own, so
the `user` scenario checks the owner the host sees, and the ACL beside it:
an entry granted to a uid INSIDE the namespace is read on the host, and a
uid that is not mapped is not shown as a host user (a single-id mapping
maps only uid 0, so the entry for uid 1 is not there).

## What the experiment found

### 1. Every layer is an independent option

A profile names the layers it wants, and the measurement is the INODE of
every namespace of the process before and after.  In the `profiles`
scenario each named profile changed exactly its own namespaces: the
`baseline` changed NONE, `user+uts` changed `user` and `uts` and nothing
else, and `all-six` changed all six.  A layer enabled behind the caller's
back would show up as a second changed inode, and a layer that was asked
and did not happen as a changed inode that is missing - and the test
refuses both.

### 2. On this host the other namespaces need a user namespace

Measured, BOTH ways: `unshare(CLONE_NEWNS)`, `CLONE_NEWPID`, `CLONE_NEWNET`,
`CLONE_NEWIPC` and `CLONE_NEWUTS` are each REFUSED with `EPERM` when they are
tried DIRECTLY, and each SUCCEEDS right after `CLONE_NEWUSER`.  The two
answers are kept apart in the record (`layers` and `layers_direct`), so a
host that can create them directly is not described as one that needs a
user namespace.  This is a fact about an UNPRIVILEGED host.  A root
Supervisor (the model of #14) does not need a user namespace to create
them, and this experiment does NOT claim it does: the question of whether
the selected backend needs one is answered by the backend decision of #6,
and here the answer is only "on this host, for this privilege model, yes".

### 3. The PID namespace: two numbers, and the host uses its own

The child is pid 1 inside the namespace and its parent is pid 0 - the
process outside the namespace is not visible in it.  `NSpid` is the CHAIN
of pids, the host one first and the local one last.  Measured on this
host: the workload's host pid was e.g. `1602558`, its local pid `1`, and a
host kill by the LOCAL pid `1` would have reached `systemd`.  So the
namespace-local pid is NEVER passed to a host kill or to a systemd API,
and the stop path was measured by killing the workload with its HOST pid -
the runner (its parent) reaped it.

The `pid` namespace is entered for the CHILDREN of the process that
unshared it: the process itself keeps its `pid` namespace and only
`pid_for_children` changes.  A check of `pid` alone would call a real PID
namespace "not entered", and the experiment checks `pid_for_children`.

### 4. The network namespace is empty, and the boundary is what makes it a policy

A new network namespace has the loopback and nothing else, and egress is
refused with `ENETUNREACH` because there is no route.  The loopback is
brought UP on purpose (`IFF_UP` is set on top of its flags, and the flags
are read back), so that "the interface exists" and "the interface is up"
are not confused: an interface that exists and is down is not a network
the workload could use.  Even with the loopback up, egress is refused, and
that is NOT a policy by itself - the experiment says so: the second half of
the measurement is that the process may NOT join the host's network
namespace (`setns` refused with `EPERM`).  An empty namespace that could be
left is not a boundary.

### 5. The mount namespace: the root is private, the bind works, the read-only does not

The root of the namespace is SHARED with the host when the namespace is
made (`shared:1` on this host), and `mount --make-rprivate /` makes it
private - which is the FIRST thing a mount namespace does, or a mount made
in it propagates back to the host.  A bind mount succeeds in a user
namespace, and a symlink in it resolves against the tree the mount is made
from.  The REMOUNT to read-only is REFUSED with `EPERM` on this kernel in
a user namespace, and that is recorded as its own fact: the bind that
worked is not reported as a failed one.

### 6. Seccomp: allow, deny, and fail closed

An allow filter is installed and permits the mount (which fails for a
reason of its own - a path that does not exist).  A deny filter is
installed and refuses the mount with `EPERM`.  A profile the kernel cannot
install is REFUSED with `EINVAL` - the experiment fails CLOSED and does not
silently skip a profile that was asked for.

The deny filter names syscall NUMBERS, and they are x86_64 numbers: on
another architecture the same program would deny the wrong calls.  So the
seccomp scenario is refused on an architecture the numbers are not written
for, instead of being measured wrongly - a guard and not a portable filter.
The filter also checks `seccomp_data.arch` before the number: a process of
another ABI (a 32-bit binary on an x86-64 kernel) has other numbers, and it
is killed rather than filtered by numbers that do not name its calls.

### 7. The LSM label is carried, not changed

The workload carries the SELinux label it inherited
(`unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023`, ENFORCING on this
host), and a namespace does not change it.  The label is read INSIDE a
profile for EVERY layer, beside the layer that was asked for: a host whose
policy refuses a namespace operation is then read with the label it
happened under, and an LSM refusal is not silently reported as an ordinary
permission failure.  The experiment records the label instead of claiming
an isolation it does not have: a policy that needs a different label needs
a policy change, and that is outside a namespace.

### 8. Bubblewrap's filesystem guarantees are measured, not assumed

`agent-isolation` uses Bubblewrap, and the issue asks that its guarantees
not be weakened by an individual-layer approach.  So the `bwrap` scenario
measures them inside a sandbox that asks for a SUBSET of namespaces: the
`/usr` bind is read-only (its options carry `ro`, and a write to it fails
with `EROFS` - any other errno is not a proof of read-only), the root of
the sandbox does not propagate to the host, and the symlink bwrap made
resolves.  The namespaces the run did NOT ask for keep the HOST's inode,
which is compared - a subset is "the host's inode unchanged", not "absent
from the listing".

### 9. Bubblewrap makes a mount namespace and a user namespace by itself

The backend's own limitations are MEASURED, not assumed.  A `bwrap` run that
asks for NO namespace still changes the mount namespace (bwrap has to make
one to build the sandbox) and, on this unprivileged host, the user namespace.
The other four namespaces keep the host's inode.  A profile therefore cannot
promise the ABSENCE of a namespace the backend creates on its own: the
effective capabilities have to carry what is really there (invariant I2), and
`For a capability a backend cannot turn off, the honest answer is
"limitation" and not "measured off"`.

### 10. The workload does not always die with its supervisor

The supervisor here is the process that STARTS bwrap, and it is the one that
is SIGKILLed - not bwrap.  The chain is
`supervisor -> bwrap(--die-with-parent) -> workload -> descendant`, and the
workload writes a marker, forks a descendant, and sleeps.

- **bwrap dies with the supervisor.**  `--die-with-parent` is the kernel's
  `PR_SET_PDEATHSIG`-style guarantee, and the measured record shows bwrap is
  gone after the supervisor is killed (exit `-9`) in both modes.
- **With a PID namespace, nothing survives.**  bwrap is the init of the
  namespace, and the death of an init sends `SIGKILL` to every process of its
  namespace: the workload and the descendant are gone too.
- **Without a PID namespace, a descendant can survive.**  bwrap and the
  workload leader die, but a descendant that reparented away from the leader
  is not covered by `--die-with-parent`.  This is a real limit, recorded and
  not hidden: `--die-with-parent` covers the CHAIN OF PARENTS, and a process
  that left that chain is not in it.  It is exactly why cgroup ownership (I4)
  is still the answer for the WHOLE workload, and why "the supervisor died"
  is not "the workload is gone" (I8).

## Per capability: what was checked, how, and what it gave

Every row of the next table is a MEASUREMENT of the `host` and the layer
scenarios on the host above; the errno is the kernel's, kept as a number in
the record.  A capability that the host gives has no errno; one it refuses
has the errno of the refusal, and a probe that CRASHED is a failure and not a
refusal.

| Capability | Checked | How | Result | Errno on refusal | Prerequisite | What the backend adds implicitly | What it does NOT prove |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **user** | namespace created, uid/gid mapped, ownership translated | child unshares `CLONE_NEWUSER`, parent writes `setgroups`/`uid_map`/`gid_map`, host reads the owner of a file made as uid 0 | measured | `EPERM` (direct, this host) | unprivileged userns enabled; a range needs subuid/subgid + `newuidmap` | nothing | that the root Supervisor needs one (that is #6) |
| **mount** | private root, bind, read-only, symlink, no host propagation | `mount --make-rprivate /`, bind, `MS_REMOUNT|MS_RDONLY`, write probe, host-side mountinfo | measured | `EPERM` (RO remount in a userns) | a mount namespace (needs a userns here) | bwrap ALWAYS makes one | that a mount is read-only unless the write says `EROFS` |
| **PID** | child is pid 1, `pid_for_children` changed, own procfs, host lookup | fork inside the namespace, read `NSpid`, mount a fresh procfs, read `/proc/<hostpid>/status` | measured | - (entered) | a PID namespace | none | that the root Supervisor's host PID consumers all use the host pid |
| **network** | new netns, no route, loopback, cannot rejoin host | `if_nameindex`, UDP connect, loopback connect, `setns` to an OPEN host fd | measured | `ENETUNREACH` (egress), `EPERM` (`setns`) | a network namespace | none | that an empty netns is a deny policy: it is not, without the boundary |
| **IPC** | a System V segment is local | `shmget` inside, `/proc/sysvipc/shm` on the host unchanged | measured | - (entered) | an IPC namespace | none | anything about a shared segment handed across the boundary |
| **UTS** | hostname is local | `sethostname` inside, `gethostname` before/after | measured | - (entered) | a UTS namespace | none | that the hostname is a security boundary |
| **seccomp** | filter installed, syscall blocked, control succeeds | install a filter, call `unshare(CLONE_NEWUSER)`, compare with a NO-filter control in a child | measured | `EPERM` (denied), `EINVAL` (uninstallable) | `no_new_privs`; x86_64 for the deny numbers | none | that the filter is a policy: it is a PoC |

Bubblewrap limitations, beside the independent options:

| Capability | Independent option | Bubblewrap limitation | Result |
| --- | --- | --- | --- |
| User | measured | creates a user namespace on an unprivileged host even when not asked | limitation |
| Mount | measured | bwrap ALWAYS creates a mount namespace | limitation |
| PID | measured (`pid_for_children`) | host/local PID separation; init death kills the namespace | measured |
| Network | measured | an empty netns is not a deny policy; the boundary is the `setns` refusal | measured |
| IPC | measured | backend support only | measured |
| UTS | measured | backend support only | measured |
| Seccomp | measured | ABI (x86_64 numbers) and the syscall policy | measured |

## The invariants

These are mandatory conditions of any future decision, and each one is tied to
a test (the name is the proof) or to the experiment it comes from:

- **I1. Ownership.** The cgroup is the source of truth about workload
  ownership. A namespace does not replace it and is not a process-accounting
  mechanism.  *Proof:* the ownership itself is #14 (`experiments/host_root`);
  here `test_the_workload_dies_with_its_supervisor` shows a namespace does NOT
  keep a reparented descendant owned without a PID namespace.
- **I2. Explicit isolation.** The backend does not turn on unrequested
  isolation layers without the caller knowing. Where a backend inevitably adds
  one, the effective capabilities carry it.  *Proof:*
  `test_a_named_profile_enables_exactly_its_layers`,
  `test_the_baseline_profile_enables_nothing`, and
  `test_bubblewrap_can_be_asked_for_a_subset` (the `no_namespace_asked` record
  measures the mount and user namespaces bwrap adds on its own).
- **I3. Host PID.** Every host-side operation uses the host PID. A
  namespace-local PID is never passed to a host-side kill or systemd API.
  *Proof:* `test_the_host_pid_is_the_one_the_host_side_uses` (the NSpid chain
  names the host pid first, the local one last; the local pid names a
  different process; the identity is `(pid, start time)`).
- **I4. Complete cleanup.** The exit of the leader, of the supervisor or of the
  PID-namespace init is not proof that the whole workload is gone. The source
  of truth is the cgroup membership and `cgroup.events`.  *Proof:* the cgroup
  side is #14; `test_the_workload_dies_with_its_supervisor` measures that a
  supervisor's death and a namespace init's death are different events.
- **I5. Mount containment.** Mount propagation cannot unexpectedly reach the
  host, and Bubblewrap's existing filesystem guarantees are not weakened.
  *Proof:* `test_the_mount_namespace_makes_the_root_private_and_mounts` and
  `test_the_sandbox_matches_what_agent_isolation_really_builds`.
- **I6. Credentials.** The mandatory baseline of #14 holds whatever optional
  layer is chosen: a separate unprivileged workload UID/GID, supplementary
  groups removed, capabilities cleared, FD hygiene and `no_new_privs`.
  *Proof:* `test_every_profile_sets_no_new_privs` and
  `test_no_new_privs_does_not_by_itself_forbid_a_namespace`; the rest is
  measured by #14.
- **I7. Network.** An absent interface or route is not a full network policy:
  namespace switching and inherited sockets are part of the boundary.
  *Proof:* `test_the_network_namespace_is_empty_and_egress_is_refused` (a new
  connection fails while an INHERITED host connection still works, and the
  host namespace cannot be rejoined).
- **I8. LSM.** SELinux/AppArmor are neither disabled nor replaced by namespace
  isolation; the host's real behaviour is recorded, and an LSM denial is not
  reported as a capability one.  *Proof:*
  `test_the_lsm_label_is_reported_and_carried_into_a_profile`.
- **I9. No production coupling.** The experiment changes nothing in
  `process-kit`, its consumer contracts or its production defaults.  *Proof:*
  the package's own suite, and the fact that nothing in `src/process_kit`
  imports this directory.

## The architectural conclusion

The question of the PR is which isolation layers can be enabled
independently, and what a backend imposes.  The measured answer:

- **Independently measurable:** user, mount, PID, network, IPC, UTS and
  seccomp are each an independent option - a profile enters exactly what it
  names, and the inode comparison proves it.  On this unprivileged host the
  non-user namespaces need a user namespace first; that is a fact of THIS
  privilege model, not of the root Supervisor (#6 decides that, and this host
  cannot measure it - see the limits below).
- **Imposed by Bubblewrap:** a mount namespace ALWAYS, and a user namespace on
  an unprivileged host.  A profile can neither ask them off nor be promised
  they are off - they are backend limitations (I2), measured in
  `no_namespace_asked`.
- **Needs a separate backend:** seccomp (libseccomp, a filter and not a
  namespace), and cgroup ownership (the whole-workload boundary of #14, which
  no namespace replaces - I1, I4).
- **Already provided by #14:** the credential drop, the supplementary group
  and capability removal, the FD hygiene, `no_new_privs`, and the cgroup
  ownership and termination of the whole workload.  They are the baseline and
  not layers here.

### Readiness, per capability

- **PID namespace - conditionally ready.** Host-side identity is sound
  (`NSpid` host-first, `(pid, start time)` as the reuse-safe identity, host
  kill by the host pid).  It is NOT ready as a default until every consumer
  that stores a pid is inventoried: `agent-isolation` deliberately runs
  WITHOUT `--unshare-pid` today because the `heavy` slot holder record names a
  host pid, and that contract is real.
- **Network namespace - not a policy yet.** A new connection is refused and
  the host namespace cannot be rejoined, but an INHERITED connection keeps
  working: an empty netns is not a policy about descriptors the workload was
  handed.  A real policy needs an fd-hygiene rule above it (I7).
- **Mount namespace - ready, with a measured limitation.** Parity with the
  real `agent-isolation` argv holds for visibility, read-only (`EROFS`), bind
  ordering, symlinks and propagation; the read-only *remount* is refused in a
  user namespace, which a non-root backend must account for (I5).
- **Seccomp - mechanism ready, PRODUCTION PROFILE NOT READY.** A filter
  installs, blocks a chosen syscall, fails closed when uninstallable, and an
  ordinary workflow (fork/exec/signal/wait/file I/O/exit) runs under an allow
  filter while a `clone` denial breaks it.  But the required syscall set of a
  real agent workflow is not determined here, and the versioning/maintenance
  owner of a policy is a decision this PR does not make.
- **LSM - partially measured.**  SELinux is enforcing and the label is carried
  unchanged into every profile; an errno alone does not attribute a denial to
  the LSM (no AVC was available to confirm one).  AppArmor is ABSENT on this
  host: that is a limitation, not evidence of compatibility.

### Decisions an ADR must make before production

- Whether the root Supervisor needs a user namespace at all - it is NOT
  answered here, because this environment has no root.
- Whether a PID namespace is in the default profile, and the inventory of
  every host-PID consumer if it is.
- How an fd-hygiene rule makes the network namespace an actual policy.
- Who owns and versions the seccomp policy, and what its syscall set is.
- How LSM interaction is verified on a host with a confined domain (and with
  AppArmor, where it exists).

NO default profile is decided here: a default is only defined after the
individual capabilities are measured, and this table is the measurement, not
the decision.

## The named profiles

None of them is a DEFAULT.  The issue says that no named profile is defined
until the individual capabilities are measured, and this table is the
measurement and not the decision:

| Profile | Layers |
| --- | --- |
| `baseline` | none (the host's own namespaces) |
| `user` | user |
| `user+uts` | user, uts |
| `user+ipc` | user, ipc |
| `user+pid` | user, pid |
| `user+net` | user, net |
| `user+mount` | user, mount |
| `all-six` | user, mount, pid, net, ipc, uts |

## What this experiment does NOT prove

- **It is not a security boundary between two workloads.**  A namespace is
  an isolation of a VIEW, and the kernel is the boundary: a workload that
  finds a kernel bug is not stopped by a namespace.
- **It does not measure the privilege model of a ROOT Supervisor.**  This
  host is unprivileged, and the claim "the other namespaces need a user
  namespace" is a claim about THIS host.  The root-Supervisor model of #14
  (root service, `Delegate=yes`, separate workload UID) is NOT measured here:
  this environment has no root and no systemd service boundary, so the
  namespace creation as root, the capabilities needed at each step, and the
  setns/descriptor reach of the workload under that model remain OPEN.  What
  IS measured is the one part of the baseline that needs no root:
  `no_new_privs` does not by itself forbid a namespace
  (`test_no_new_privs_does_not_by_itself_forbid_a_namespace`).
- **The baseline of #14 is not repeated.**  The credential drop, the
  capability removal, the descriptor hygiene and `no_new_privs` are
  measured by `experiments/host_root`, and this experiment assumes them.
- **The filesystem is not a namespace guarantee.**  A mount namespace
  changes what a process SEES, not what it may write: a bind that is not
  read-only is writable, and on this kernel the read-only remount is
  refused in a user namespace.
- **The list of layers is the list of the issue**, and a layer it does not
  name (time, cgroup) is not measured here.
- **The seccomp filter is x86_64 only.**  Its deny filter names x86_64
  syscall numbers, and the scenario is refused on another architecture
  rather than measured wrongly.  The workflow probe is ordinary, not the
  real agent's, and the production syscall set is not determined.
- **AppArmor is not measured here**: it is absent on this host, and that is
  a limitation of the measurement, not a proof of compatibility.  Under
  SELinux the domain is unconfined, so no LSM denial was observed to
  attribute.
- **One host, one kernel, one privilege model.**  The numbers are the
  numbers of that host.

## The files

| file | what it is |
| --- | --- |
| `layers.py` | the layers, the host detection, the profile, the spawn handshake, seccomp |
| `runner.py` | the program inside a profile: it measures what it sees and writes one report |
| `scenarios.py` | the scenarios, one line of JSON each |
| `parity.py` | parity with the real `agent-isolation` Bubblewrap argv, read from the consumer |
| `test_experiment.py` | the tests that read the records and say what they mean |
