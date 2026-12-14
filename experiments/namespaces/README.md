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
- the PID namespace gives the workload pid 1 and a procfs of its own; every
  host-side observation and stop uses the HOST pid plus the stable
  `(pid,starttime)` identity, and the stop is sent through a pidfd;
- an empty network namespace is NOT an enforced deny policy by itself, and
  the experiment measures both halves: egress is refused for want of a
  route, and the process may NOT join the host's network namespace
  (`setns` is refused with `EPERM`);
- seccomp is built with libseccomp: an allow filter, a deny filter, and
  profiles that cannot be installed (including an unresolved mandatory
  syscall name) - which fail CLOSED;
- the LSM label is recorded before and inside the profile; it may change
  under a user namespace transition (AppArmor did on the CI host), and the
  experiment reports the observed label instead of assuming either outcome.

## Completion status

This PR is a measurement base for #8. It does not complete #8 and it is not a
completed production ADR. These acceptance gaps remain:

- the real root Supervisor integration remains `not-tested` until it runs on
  a privileged disposable host;
- the measurements on an unprivileged Fedora host do not establish whether
  the root Supervisor needs a user namespace.

Two of the gaps of #8 are closed here, as measurements and not as claims:

- **the real syscall policy of the agent workflow** (`docs/syscall-policy.md`)
  - the syscalls the pinned consumer's real workflow needs were measured
  with ptrace, the required ones were separated from the optional and the
  dangerous ones, and the workflow runs end to end under the resulting
  allow-list policy inside the consumer's own sandbox;
- **the host PID producers and consumers of `agent-isolation`**
  (`docs/pid-inventory.md`) - every PID callsite of the pinned checkout is
  classified, the classification is CHECKED against the code with the AST
  (the class of a callsite is DERIVED from what the code does with the pid,
  not read back from the table), and the paths that are not ready for a PID
  namespace are named.

**Issue #35 is NOT closed by this PR.**  Its acceptance criteria ask that
the `kill(pid)` fallback of the bound wrapper is GONE, and the pinned
consumer still has it (`systemd.BOUND_SCRIPT` falls back to
`os.kill(pid, signum)` when the child's process group is not there yet).
Naming the fallback, listing it in the inventory and testing that it is
there is not removing it, so **issue #35 stays open**: closing it needs a
change in `agent-isolation` itself - the fallback may only go after the
order of the process group and the pidfd has been proven safe - and then a
moved pinned SHA and repeated measurements.

No production default, consumer behavior or security policy is changed or
declared ready here. Statements below marked as measured come from a scenario
that prints one line of JSON and from a test that says what the measurement
means. `not-tested` remains `not-tested`.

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

The same suite runs anywhere: namespace-dependent tests skip with the
kernel's refusal when the host forbids unprivileged user namespaces. Seccomp
does not skip merely because user namespaces are disabled: its allow/deny
control uses `getpgid(0)`. A host that CAN perform a requested measurement
and returns the wrong behaviour is a FAILURE, never a skip.

## How to run it

```bash
uv run pytest experiments/namespaces          # local proofs (host-dependent scenarios may skip/not-test)
uv run python experiments/namespaces/scenarios.py host
sudo bash experiments/host_root/install.sh poc-workload
sudo systemd-run --wait --pipe --property=Delegate=yes --property=KillMode=control-group \
  uv run python -I experiments/namespaces/scenarios.py integration
```

Required experiment mode (no silent skip for missing host prerequisites):

```bash
NAMESPACE_EXPERIMENT_REQUIRED=1 uv run pytest experiments/namespaces
```

Consumer parity has its own mandatory gate, so the ordinary namespace suite
does not have to require every privileged or host-specific measurement:

```bash
NAMESPACE_PARITY_REQUIRED=1 \
AGENT_ISOLATION_REPO=/path/to/agent-isolation \
AGENT_ISOLATION_REF=61773d3fa53cb4159c1016f9064cc9757e1dd7f4 \
uv run pytest \
  experiments/namespaces/test_experiment.py::test_the_sandbox_matches_what_agent_isolation_really_builds
```

`AGENT_ISOLATION_REPO` must be a git checkout at the pinned ref
(`61773d3fa53cb4159c1016f9064cc9757e1dd7f4`, the same pin as
`docs/compatibility-matrix.md`; override with `AGENT_ISOLATION_REF`). In
parity-required mode an absent consumer, wrong ref, missing Bubblewrap, or
failed measurement is a **failure**, never a skip. The report records the
actual `repo_head`, the requested `pinned_ref`, the consumer argv, and the
observed filesystem/namespace result. CI checks out the consumer explicitly;
it never uses a nearby working branch.

The privileged integration is deliberately absent from
`.github/workflows/ci.yml`. A self-hosted runner label does not prove that a
host is disposable, and this check executes checked-out code as root. Run it
only on a disposable VM provisioned outside the workflow, with no credentials
needed after the run:

```bash
git clone https://github.com/gazon1/agent-isolation.git /tmp/agent-isolation
git -C /tmp/agent-isolation checkout 61773d3fa53cb4159c1016f9064cc9757e1dd7f4
sudo env NAMESPACE_EXPERIMENT_REQUIRED=1 \
  AGENT_ISOLATION_REPO=/tmp/agent-isolation \
  systemd-run --wait --pipe --property=Delegate=yes --property=KillMode=control-group \
  uv run python -I experiments/namespaces/scenarios.py integration
```

Without that disposable host the privileged result remains `not-tested`; the
ordinary PR gate never presents it as a green measurement.

The four result states are not interchangeable: `supported` means the
measurement happened and the public contract held; `unsupported` means a
confirmed platform refusal with the kernel errno; `failed` means the
measurement broke or the contract was violated; `not-tested` means the
measurement did not happen.  Required mode turns a missing prerequisite or
consumer into `failed`. The manual integration command must check both the
measured state and the scenario's contract findings, not only the exit code.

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
| `bwrap-parent-death` | bwrap parent death and PID-namespace init death with a synthetic parent; not systemd/cgroup lifecycle |
| `parity` | the pinned `agent-isolation` Bubblewrap argv and its filesystem/namespace contract |
| `syscall-policy` | the real agent workflow under the measured allow-list policy, and the refusals it makes |
| `syscall-surface` | which syscalls the workflow NEEDS, and which it only happens to make |
| `pid-inventory` | every PID producer and consumer of the pinned consumer, checked against the code |
| `integration` | Bubblewrap payload under the real `host_root` Supervisor; privileged disposable-VM evidence |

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
the caller's own - and not by 0. A mapping that only looks right in
`/proc/self/uid_map` can still hand a consumer a file it does not own, so the
`user` scenario checks the owner the host sees. ACL translation is not a
consumer contract in this PR and is not claimed.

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
user namespace. This is a fact about an UNPRIVILEGED host. The experiment
does NOT measure whether a root Supervisor (the model of #14) needs a user
namespace; that remains for the backend decision of #6 and a privileged host.
Here the answer is only "on this host, for this privilege model, yes".

### 3. The PID namespace: two numbers, and the host uses its own

The child is pid 1 inside the namespace and its parent is pid 0 - the
process outside the namespace is not visible in it.  `NSpid` is the CHAIN
of pids, the host one first and the local one last.  The namespace-local
pid is NEVER passed to a host kill, a pidfd, `/proc` identity lookup or a
systemd API.  The stop path opens a pidfd for the HOST pid, checks the same
`(pid,starttime)` before signalling, observes that identity disappear, and
then reaps the runner.  A numeric coincidence between a local pid and a
host pid is neither expected nor used as evidence.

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

An allow filter is installed and permits the same syscall the deny control
is measured against. The control is `getpgid(0)`, which does not depend on
user-namespace permission. A deny filter is installed and refuses that same
syscall with `EPERM`; any other errno is not accepted as a deny proof.
libseccomp resolves
syscall NAMES for the current architecture, so there is no hand-kept
syscall-number table.  Every rule in a requested profile is mandatory: an
unknown name fails compilation, an empty resolved deny set fails, a missing
`no_new_privs` or `seccomp_load` failure returns `installed=false`, and a
normal launch of the runner fails closed instead of continuing with a
weaker filter.  The libseccomp context is released on every success and
error path.

The workflow probe confirms its exec with the program that was exec'd: the
readiness travels on its own descriptor and is written by the program AFTER
the exec, so a filter that refuses `execve` cannot produce a confirmation.
The refusal travels on a second descriptor and carries the errno of the
refusal, and the child is signalled only after a confirmed readiness.

### 7. The LSM label is recorded, not assumed

The host label and the label inside every measured profile are read
separately. On the Fedora host the SELinux label was unchanged; on the
Ubuntu CI host AppArmor moved the user-namespace workload to
`unprivileged_userns (enforce)`. Both are measurements, not a promise that
namespaces preserve or change the label. No controlled operation in this PR
is proven to be blocked by that LSM, so `lsm-enforcement` is `not-tested`.
Labels and errno do not establish enforcement. The experiment does not read
`/etc/shadow` or host audit logs and does not change host policy.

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

### 9. Bubblewrap makes mount always; unprivileged setup needs user

The backend's own limitations are MEASURED, not assumed.  A `bwrap` run that
asks for NO namespace still changes the mount namespace (bwrap has to make
one to build the sandbox) and, on this unprivileged host, the user namespace.
The other four namespaces keep the host's inode.  A profile therefore cannot
promise the ABSENCE of a namespace the backend creates on its own: the
effective capabilities have to carry what is really there (invariant I8), and
`For a capability a backend cannot turn off, the honest answer is
"limitation" and not "measured off"`.

### 10. Bubblewrap parent death is not systemd/cgroup lifecycle

The killed process in `bwrap-parent-death` is a synthetic Python parent that
starts Bubblewrap. It is not a systemd service and not the `host_root`
Supervisor. The chain is `synthetic parent -> bwrap(--die-with-parent) ->
workload -> descendant`; readiness is confirmed before the parent dies.

- **bwrap dies with its parent.** The measured record shows bwrap is gone
  after the synthetic parent is SIGKILLed in both modes.
- **With a PID namespace, nothing survives.**  bwrap is the init of the
  namespace, and the death of an init sends `SIGKILL` to every process of its
  namespace: the workload and the descendant are gone too.
- **Without a PID namespace, a descendant can survive.**  bwrap and the
  workload leader die, but a descendant that reparented away from the leader
  is not covered by `--die-with-parent`.  This is a real limit, recorded and
  not hidden: `--die-with-parent` covers the CHAIN OF PARENTS, and a process
  that left that chain is not in it. This is why cgroup ownership remains the
  lifecycle boundary for the WHOLE workload.

Systemd service death, delegated cgroup v2 ownership, whole-workload
`cgroup.kill`, emptiness and removal are evidenced by the existing
`experiments/host_root` tests and the privileged `integration` scenario. The
synthetic parent-death scenario is never used as evidence for those cgroup
properties.

### 11. An unobserved state is not a proof

The measurement contracts of this experiment are about EVIDENCE, and the
rules are the same everywhere:

- **A process that was not observed to be gone is not gone.**  The
  disappearance of a process is read from `/proc`: a pid that names no
  process, or a pid that was reused, is a proof; an unreadable `/proc` is an
  UNKNOWN state and the bounded wait goes on; an identity without a stable
  start time proves nothing at all.  A zombie is a process that terminated
  but was not reaped, and it is not a reaped child.
- **A handshake is bounded.**  The PID child of a profile reports its
  readiness through a pipe with a deadline and a bounded message size; a
  child that hangs, closes the pipe without a message, or sends nonsense is
  a failure, and the child of THAT launch is stopped through its verified
  identity and reaped, or the failure carries the evidence that it was not.
- **An exec is confirmed by the program that was exec'd.**  The workflow
  probe passes a readiness descriptor INTO the exec'd program and reads the
  confirmation from it; a filter that refuses `execve` cannot produce a
  confirmation, and the refusal travels with its errno.
- **A descriptor that could not be read is a failed measurement.**  The
  inventory of the descriptors separates the race of the inventory (a
  descriptor that disappeared between the listing and the read) from a real
  error, and an incomplete inventory is never a `supported` result.
- **A cleanup failure is not hidden by a successful measurement.**  Both
  reasons are kept: the reason of the scenario and the reason of the
  cleanup, and a scenario that could not clean up after itself is `failed`.

## Per capability: what was checked, how, and what it gave

Every row of the next table is a MEASUREMENT of the `host` and the layer
scenarios on the host above; the errno is the kernel's, kept as a number in
the record.  A capability that the host gives has no errno; one it refuses
has the errno of the refusal, and a probe that CRASHED is a failure and not a
refusal.

| Capability | Checked | How | Result | Errno on refusal | Prerequisite | What the backend adds implicitly | What it does NOT prove |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **user** | namespace created, uid/gid mapped, ownership translated | child unshares `CLONE_NEWUSER`, parent writes `setgroups`/`uid_map`/`gid_map`, host reads the owner of a file made as uid 0 | measured | `EPERM` (direct, this host) | unprivileged userns enabled; a range needs subuid/subgid + `newuidmap` | conditional for bwrap, recorded per launch | that the root Supervisor needs one (that is #6) |
| **mount** | private root, bind, read-only, symlink, no host propagation | `mount --make-rprivate /`, bind, `MS_REMOUNT|MS_RDONLY`, write probe, host-side mountinfo | measured | `EPERM` (RO remount in a userns) | a mount namespace (needs a userns here) | bwrap ALWAYS makes one | that a mount is read-only unless the write says `EROFS` |
| **PID** | child is pid 1, `pid_for_children` changed, own procfs, host lookup and pidfd stop | fork inside the namespace, read `NSpid`, mount a fresh procfs, identify by host pid + starttime, stop through pidfd | measured | - (entered) | a PID namespace | none | that the root Supervisor's host PID consumers all use the host pid |
| **network** | new netns, no route, loopback, cannot rejoin host | `if_nameindex`, UDP connect, loopback connect, `setns` to an OPEN host fd | measured | routed egress is refused; `EPERM` (`setns`) | a network namespace | none | that an empty netns is a deny policy: it is not, without the boundary |
| **IPC** | a System V segment is local | `shmget` inside, `/proc/sysvipc/shm` on the host unchanged | measured | - (entered) | an IPC namespace | none | anything about a shared segment handed across the boundary |
| **UTS** | hostname is local | `sethostname` inside, `gethostname` before/after | measured | - (entered) | a UTS namespace | none | that the hostname is a security boundary |
| **seccomp** | filter installed, `getpgid(0)` allowed then blocked, unresolved rule fails closed | libseccomp compiles names and installs the filter; the same namespace-independent syscall is compared with and without it | measured | `EPERM` (denied); compile/install error for an invalid or unresolved profile | libseccomp and `no_new_privs` | none | that the filter is a production policy |

Bubblewrap limitations, beside the independent options:

| Capability | Independent option | Bubblewrap limitation | Result |
| --- | --- | --- | --- |
| User | measured | may create a user namespace when its privilege model needs one; reported as conditional effective, not unconditionally implicit | limitation |
| Mount | measured | bwrap ALWAYS creates a mount namespace | limitation |
| PID | measured (`pid_for_children`) | host/local PID separation; init death kills the namespace | measured |
| Network | measured | an empty netns is not a deny policy; the boundary is the `setns` refusal | measured |
| IPC | measured | backend support only | measured |
| UTS | measured | backend support only | measured |
| Seccomp | measured | libseccomp architecture resolution and the requested syscall policy | measured |

## The invariants

The table names evidence paths, not completion status. A missing privileged
run or an untested policy remains `not-tested`; the presence of a test or
scenario name is not evidence that it succeeded.

| ID | Contract | Evidence path |
| --- | --- | --- |
| I1 | lifecycle belongs to systemd/cgroup v2 | `experiments/host_root`; privileged `integration` membership/cleanup checks |
| I2 | cgroup, not PID namespace, is the lifecycle boundary | `experiments/host_root`; `bwrap-parent-death` documents only the namespace limit |
| I3 | host-side PID is always a host PID | `test_the_host_pid_is_the_one_the_host_side_uses` |
| I4 | identity survives PID reuse | `process_identity.signal_verified`; identity/pidfd unit tests |
| I5 | Bubblewrap is the only namespace/filesystem backend | `bwrap`, `parity`, and privileged `integration` scenarios |
| I6 | user namespace is explicit for unprivileged Bubblewrap | host capability answers and Bubblewrap effective namespace records; no privileged fallback exists |
| I7 | mount namespace is implicit in Bubblewrap | `test_bubblewrap_can_be_asked_for_a_subset` compares effective inodes |
| I8 | requested and effective namespaces differ | `compare_namespaces` in profiles, Bubblewrap, parity and integration records |
| I9 | network namespace does not close inherited sockets | `test_the_network_namespace_is_empty_and_egress_is_refused` |
| I10 | FD hygiene exposes only an allowlist | privileged `integration` payload FD check; host-root #14 baseline |
| I11 | read-only means a real write refused with `EROFS` | direct mount test, Bubblewrap filesystem probe and consumer parity |
| I12 | seccomp is independent of user namespaces | `getpgid(0)` allow/deny control and unchanged namespace inodes |
| I13 | seccomp policy failure is fail-closed | invalid/unresolvable profile records and runner refusal |
| I14 | LSM enforcement is not inferred from labels or errno | `lsm-enforcement` is `not-tested` |
| I15 | cleanup touches only owned resources | sentinel IPC test, pidfd tests, scratch/session cleanup |
| I16 | four result states stay distinct | `results.py`, serialized-state test and profile states |
| I17 | consumer parity is actually checked | pinned CI checkout plus `NAMESPACE_PARITY_REQUIRED=1` |
| I18 | existing #14 baseline is not weakened | `experiments/host_root`; integration credential/capability/group/NNP/FD checks |
| I19 | an unobserved state is not a proof | `process_identity.wait_gone` classification; the unreadable/reused/zombie regressions |
| I20 | a bounded handshake leaves no owned process behind | `runner._pid_child` readiness deadline, owned-child stop and reap |
| I21 | an incomplete measurement is never a success | the FD inventory rules of `integration` and `parity`; the `fd_inventory` record |
| I22 | the syscall policy is measured, not argued | the `syscall-policy` and `syscall-surface` scenarios; `docs/syscall-policy.md` |
| I23 | every PID callsite of the consumer is classified, and the classification is checked | the `pid-inventory` scenario; `docs/pid-inventory.md` |
| I24 | an incomplete measurement is never a measurement | the bounded tracer of `syscall_surface.py`; the timeout, cleanup, ptrace-error and incomplete-trace regressions |
| I25 | the classification is derived, not read back | `pid_inventory._derived_class`; the wrong-class, unknown-callsite and stale-row regressions |

## The working architectural split

The question of the PR is which isolation layers can be enabled
independently, and what a backend imposes.  The measured answer:

- **Independently measurable:** user, mount, PID, network, IPC, UTS and
  seccomp are each an independent option - a profile enters exactly what it
  names, and the inode comparison proves it.  On this unprivileged host the
  non-user namespaces need a user namespace first; that is a fact of THIS
  privilege model, not of the root Supervisor (#6 decides that, and this host
  cannot measure it - see the limits below).
- **Imposed by Bubblewrap:** a mount namespace ALWAYS. A user namespace is
  not an unconditional backend feature: it is observed per launch and is
  recorded separately from requested and always-implicit capabilities. A
  profile is never promised that either namespace is absent (I7/I8).
- **Lifecycle is not a namespace:** cgroup v2 ownership and the whole-workload
  stop stay with the root Supervisor of #14. No namespace replaces them.
- **Already provided by #14:** the credential drop, the supplementary group
  and capability removal, the FD hygiene, `no_new_privs`, and the cgroup
  ownership and termination of the whole workload.  They are the baseline and
  not layers here.

### The working split, not a production decision

The split below is the architectural conclusion used to organize the
evidence. It is not a completed ADR, a production default or a
production-ready security policy.

| Guarantee | Mechanism | What it guarantees | What it does not guarantee |
| --- | --- | --- | --- |
| lifecycle, whole-tree stop, death cleanup | systemd + cgroup v2 Supervisor of #14 | one owner of the workload cgroup, `KillMode=control-group`, cgroup emptiness, bounded stop and reap | filesystem/network isolation or syscall policy |
| filesystem view, user/mount/PID/net/IPC/UTS namespaces | Bubblewrap | the namespace and bind/tmpfs construction the consumer really uses | the outer lifecycle boundary, credential baseline, or a deny-all network policy |
| optional per-launch syscall policy | libseccomp | syscall-name resolution for the running architecture, compilation and fail-closed installation | a complete policy by itself, filesystem/network policy, or lifecycle ownership |
| service-wide syscall policy | systemd `SystemCallFilter=`, `SystemCallArchitectures=` | a kernel-enforced seccomp filter for the whole unit | a different policy for each subprocess inside one service |
| service-wide namespace denial | systemd `RestrictNamespaces=` | refusal to create selected namespace types | creation of the requested sandbox namespaces; it is a deny switch, not a sandbox builder |
| service-wide filesystem/network guards | systemd `ProtectSystem=`, `ProtectHome=`, `PrivateTmp=`, `PrivateDevices=`, `PrivateNetwork=`, `RestrictAddressFamilies=` | unit-level restrictions applied by PID 1 | per-command views compatible with the unprivileged `agent-isolation` launch model |

`systemd-analyze security --offline=yes` on the Supervisor unit template on this
host lists the relevant controls, including `RestrictNamespaces=`,
`SystemCallFilter=`, `SystemCallArchitectures=`, `PrivateNetwork=`,
`ProtectHome=`, `ProtectSystem=`, `NoNewPrivileges=` and the capability
bounding set. The architectural split supported by the evidence is not
“systemd instead of Bubblewrap”:

- systemd is the outer lifecycle and, when a service-wide policy is wanted,
  the outer policy owner;
- Bubblewrap is the inner per-launch sandbox and remains responsible for the
  filesystem view and namespaces;
- libseccomp is used only when a per-launch syscall policy is required and
  systemd's unit-wide `SystemCallFilter=` cannot express it;
- direct `unshare`, namespace handshakes and manual uid/gid mapping remain
  research tools. They are not a production backend.

This experiment does not approve production integration code. It identifies
the boundary future work would still need to prove: translating policy into a
Supervisor argument, passing Bubblewrap arguments, installing libseccomp only
when requested, validating the effective result, and keeping the workload
inside the Supervisor's cgroup. It does not add a second namespace manager.

### Evidence status, per capability

- **PID namespace - mechanism measured; enablement not established.**
  Host-side identity is measured
  (`NSpid` host-first, `(pid, start time)` as the reuse-safe identity, pidfd
  signalling by the host pid). It is not a default: `agent-isolation`
  deliberately runs WITHOUT `--unshare-pid` because the `heavy` slot holder
  record names a host pid. The external PID producer/consumer inventory is
  now CHECKED against the pinned checkout (`docs/pid-inventory.md`), and it
  names the paths that are not ready: the holder record of the external
  `heavy` binary, the ancestor walk it seeds, and the `kill(pid)` fallback
  of the bound wrapper.  That fallback is still IN the pinned consumer, so
  issue #35 stays open.
- **Network namespace - not a policy yet.** A new connection is refused and
  the host namespace cannot be rejoined, but an INHERITED connection keeps
  working: an empty netns is not a policy about descriptors the workload was
  handed. A real policy needs an fd-hygiene rule above it (I9/I10).
- **Mount namespace - backend behavior measured; production policy not
  decided.** Parity with the
  real `agent-isolation` argv holds for visibility, read-only (`EROFS`), bind
  ordering, symlinks and propagation; the read-only *remount* is refused in a
  user namespace, which a non-root backend must account for (I11).
- **Seccomp - installation mechanism measured; production profile not
  defined.** A filter
  installs, blocks a chosen syscall, fails closed when uninstallable, and an
  ordinary workflow (fork/exec/signal/wait/file I/O/exit) runs under an allow
  filter while a `clone` denial breaks it.  The required syscall set of the
  real agent workflow IS determined here - measured with ptrace and checked
  by denying one syscall at a time (`docs/syscall-policy.md`) - but the
  versioning/maintenance owner of a production policy is a decision this PR
  does not make.
  The measurement itself is BOUNDED and COMPLETE-OR-NOT: every wait of the
  walk has one monotonic deadline, an interrupted wait is retried, a
  timeout kills and reaps every tracee the tracer owns within its own
  budget, and a trace that timed out, that failed or that left a tracee
  behind is NOT a surface - it is a measurement that did not happen, and
  it never becomes an allow list.
- **LSM - metadata only.** Active LSM names, availability/mode and process
  labels are recorded. `lsm-enforcement` remains `not-tested`; this PR has no
  controlled action proven to be blocked by an LSM.

### Remaining measured limits

- The real root Supervisor + Bubblewrap integration is not measured on the
  local non-root host. It remains `not-tested` until run on a disposable
  privileged VM; the ordinary CI does not pretend otherwise.
- The PID namespace is not a default. The process identity path is measured;
  every external consumer that stores a PID is outside this proof.
- The PID inventory's classification is derived INSIDE ONE SCOPE: a pid
  that crosses a function boundary is not followed, and the inventory does
  not prove that no namespace-local pid can reach a host API anywhere in
  the consumer - it proves that every callsite it can see is classified,
  that the class follows from the code, and that the callsites it cannot
  decide are named as unsupported.
- An inherited socket remains usable inside a new network namespace. FD
  hygiene is therefore part of network policy, not an optional extra.
- The seccomp mechanism is measured, but the real agent syscall policy and
  its version owner are not defined by this experiment.
- LSM enforcement is not measured. Only metadata and labels are recorded.
- Consumer parity is mandatory in its own CI step, but this local run only
  verifies it when `AGENT_ISOLATION_REPO` points at the pinned checkout.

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

- **It does not complete issue #8.** The missing acceptance evidence is the
  privileged root-Supervisor integration and the root-Supervisor user
  namespace model.  The external host PID producer/consumer inventory and
  the real agent syscall policy are measured here; what they do not
  establish is the ENABLEMENT of a PID namespace and the OWNERSHIP of a
  production policy.
- **It is not a security boundary between two workloads.**  A namespace is
  an isolation of a VIEW, and the kernel is the boundary: a workload that
  finds a kernel bug is not stopped by a namespace.
- **The ordinary local suite does not measure the privilege model of a ROOT
  Supervisor.**  This host is unprivileged, and the claim "the other
  namespaces need a user namespace" is a claim about THIS host.  The
  root-Supervisor model of #14 (root service, `Delegate=yes`, separate
  workload UID) must be measured on a disposable VM provisioned outside the
  ordinary CI; the result remains honestly `not-tested` rather than green.
  The local baseline-only measurement is
  `no_new_privs` (`test_no_new_privs_does_not_by_itself_forbid_a_namespace`).
- **The baseline of #14 is not repeated.**  The credential drop, the
  capability removal, the descriptor hygiene and `no_new_privs` are
  measured by `experiments/host_root`, and this experiment assumes them.
- **The filesystem is not a namespace guarantee.**  A mount namespace
  changes what a process SEES, not what it may write: a bind that is not
  read-only is writable, and on this kernel the read-only remount is
  refused in a user namespace.
- **The list of layers is the list of the issue**, and a layer it does not
  name (time, cgroup) is not measured here.
- **The seccomp policy is not a production profile.**  libseccomp resolves
  syscall names for the host architecture and every requested rule is
  mandatory, and the required syscall set of the real agent workflow is
  measured - but the policy belongs to the experiment, and nobody's
  production launch is filtered by it.  The workload inside the sandbox is
  the SHAPE of an agent's work (a file, a fork, a wait, and answers that
  are checked), not the real agent's whole job.
- **AppArmor is host-dependent**: it is absent on the local Fedora host and
  present on the Ubuntu CI host, where it changed the label of a user
  namespace workload.  The label is recorded in both cases; no general
  compatibility conclusion is drawn.
- **One host, one kernel, one privilege model.**  The numbers are the
  numbers of that host.

## The files

| file | what it is |
| --- | --- |
| `host.py` | host capability detection and the single `Answer` classification |
| `linux.py` | direct kernel operations: mounts, procfs, loopback, IPC, bounded temp cleanup |
| `layers.py` | the namespace profile, requested/effective comparison, spawn handshake and reap |
| `results.py` | the one `supported`/`unsupported`/`failed`/`not-tested` classifier |
| `runner.py` | the program inside a profile: it measures what it sees and writes one report |
| `scenarios.py` | the scenarios, one line of JSON each |
| `process_identity.py` | the one host identity, pidfd signal and bounded disappearance helper |
| `integration.py` | the root Supervisor + Bubblewrap lifecycle probe |
| `parity.py` | parity with the real `agent-isolation` Bubblewrap argv, read from the consumer |
| `agent_workflow.py` | the real consumer sandbox with a workload that checks its own answers |
| `syscall_surface.py` | the syscall surface of a workflow, taken out of the kernel with ptrace |
| `syscall_policy.py` | the measured allow-list policy of the workflow, and its measurement |
| `pid_inventory.py` | the AST scan that checks the PID inventory against the consumer |
| `test_experiment.py` | the tests that read the records and say what they mean |
