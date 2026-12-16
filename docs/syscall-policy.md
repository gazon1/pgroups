# The syscall policy of the agent workflow

This is the policy of issue #31: the syscalls a REAL agent workflow needs,
measured, and the policy that allows exactly those.

NO PRODUCTION DEFAULT IS CHANGED BY THIS.  The policy below is an artifact
of the experiment in `experiments/namespaces/`: it is measured, it is
versioned, and the consumer keeps its own default until its owner adopts
one.  Nothing here turns a seccomp filter on for anybody.

## The policy

THE POLICY IS AN ALLOW LIST.  The default action is `EPERM`, so a syscall
the policy does not name is refused, and the list below is the whole of what
is allowed.  A deny list would have to know every syscall the agent must
not make; an allow list only has to know the ones it does.

The engine is **libseccomp**, and the names are names: libseccomp resolves
them for the running architecture, so there is no syscall-number table here
that can drift from the kernel's.

| | |
| --- | --- |
| version | `2026-12-14.1` |
| default action | `SCMP_ACT_ERRNO(EPERM)` |
| engine | libseccomp |
| measured on | fedora-44 (kernel 7.2, glibc 2.43, python 3.14), ubuntu-24.04 (python 3.12) |

## The required syscalls

Every name here was MEASURED to be needed: the workflow was run again with
that one syscall denied, and the workflow did not complete - or completed
with a WRONG answer.  The workload checks its own answers (its pid, its
uid, the file it reads back, the status of the child it waits for), because
a denied syscall does not always stop the work: it sometimes makes it
wrong, and a workflow that does not check its answers cannot tell a broken
syscall from a working one.

| group | syscalls |
| --- | --- |
| the interpreter starts and maps itself | `arch_prctl`, `mmap`, `mprotect`, `close`, `fcntl`, `fstat`, `newfstatat`, `openat`, `pread64`, `read`, `getdents64` |
| the work: the name of the process and of the user, and the file it reads back | `getpid`, `getuid`, `write` |
| the child it spawns, waits for and reaps | `clone`, `execve`, `exit_group`, `futex`, `wait4` |

The whole list, in the order the policy names it: `arch_prctl`, `clone`,
`close`, `execve`, `exit_group`, `fcntl`, `fstat`, `futex`, `getdents64`,
`getpid`, `getuid`, `mmap`, `mprotect`, `newfstatat`, `openat`, `pread64`,
`read`, `wait4`, `write`.

## The optional syscalls

These were MEASURED too: the workflow makes them and does NOT need them -
it completes with correct answers when each of them is denied on its own.
They are not in the policy, and the policy refuses them.  They are named
here so that the reading of the surface is not mistaken for the policy.

`access`, `brk`, `getrandom`, `gettid`, `ioctl`, `lseek`, `munmap`, `open`,
`prlimit64`, `readlink`, `rseq`, `rt_sigaction`, `rt_sigprocmask`,
`sched_getaffinity`, `set_robust_list`, `set_tid_address`.

The set is per host.  Fedora 44 (python 3.14) makes all sixteen of them;
Ubuntu 24.04 (python 3.12) makes thirteen - it makes no `rt_sigprocmask`,
no `sched_getaffinity` and no `open`.  The whole measured surface of the
Fedora host is these sixteen plus the nineteen required ones: 35 syscalls,
of which 19 are allowed and 16 are refused without breaking the workflow.

## The forbidden syscalls

These are the syscalls the workflow must never make.  They are not in the
allow list, and the deny-by-default of the allow list is what refuses them:
the list below is the NAMES of the refusals the experiment proves, not a
second mechanism.

`bpf`, `chroot`, `delete_module`, `init_module`, `kexec_load`, `keyctl`,
`mount`, `open_by_handle_at`, `perf_event_open`, `personality`,
`pivot_root`, `process_vm_readv`, `process_vm_writev`, `ptrace`, `reboot`,
`setns`, `setuid`, `sethostname`, `swapoff`, `swapon`, `umount2`,
`unshare`, `userfaultfd`.

## The expected deny behaviour

A refused syscall gets `EPERM` - and only `EPERM`.  Any other errno is not
accepted as a proof of the policy: a call the kernel refused anyway (a
`chroot` without privileges is `EPERM` with or without the policy) proves
nothing about the policy, and the record keeps the two apart:

- `baseline_errno` - what the SAME call gives without the policy;
- `errno` - what it gives under the policy;
- `the_policy_refused_it` - the errno changed to `EPERM`;
- `the_kernel_refused_it_anyway` - it was `EPERM` already.

On the measured host the policy refuses `uname`, `gethostname`, `sysinfo`,
`ptrace`, `socket`, `personality`, `getrlimit` and `setuid`, and the kernel
refuses `chroot`, `mount` and `unshare` anyway.  A policy that made the
refusals look stronger than they are would be a policy that hides the
kernel's own answer.

## Fail closed

Three ways a launch must not happen, and all three are measured:

1. **a name the architecture cannot resolve** - the policy does not
   compile, there is no filter, and there is no workload;
2. **a filter the kernel refuses** - the command is never started;
3. **a policy that does not allow the exec of the command** - the command
   is never started.

The filter is installed BEFORE the exec of the command, so the command is
under the policy from its first instruction, and a policy without `execve`
stops the launch instead of letting it start unguarded.

## The mechanism

The application mechanism is **Bubblewrap's `--seccomp FD`**: the filter is
exported by libseccomp as a BPF program and handed to `bwrap`, which
installs it for the sandboxed command.  That is how a launcher would
install it, and it is what the measurement uses - the workload runs inside
the sandbox the pinned `agent-isolation` really builds (its own
`namespace_argv`, read out of the pinned checkout), with the filter handed
to `bwrap`.

The surface is measured with ptrace (`experiments/namespaces/syscall_surface.py`),
which follows the forks and asks the kernel what syscall the stopped task
is in (`PTRACE_GET_SYSCALL_INFO`, the syscall ENTRY, so a syscall is
counted exactly once).
The sandbox builds itself with syscalls of its own (`mount`, `unshare`,
`pivot_root`), and those happen BEFORE the filter is installed: the policy
applies to the command, so the surface of the policy is what the command
did after its exec, and what its descendants did.

## The measurement is complete, or it is not

A surface that was not taken is not a surface.  The tracer walks the whole
process tree of the workload, and every wait of that walk is BOUNDED by one
monotonic deadline: an interrupted wait is retried, a wait that cannot be
interrupted is never made, and a walk that reaches the deadline ends there.

The following are NOT measurements, and none of them may become the basis
of an allow list:

- a walk that timed out;
- a tracer whose ptrace operation failed - an error is not the absence of a
  syscall;
- a tracee that was not killed and reaped in the cleanup;
- a workload that left no marker, or a marker that names a process the
  tracer never saw;
- a process tree that was not walked completely.

Each of them is reported with its reason, and the state is `failed` (the
host CAN trace and the walk failed) or `not-tested` (the host does not let
the experiment trace its own child at all).  The two are not the same
failure, and neither of them is `supported`.  A policy that was built from
a partial trace would name the syscalls the workload happened to make
before it stopped, which is exactly the list that must not exist.

The cleanup of a timed-out walk has its OWN budget: the tracer kills every
tracee it owns, waits for them to end and reaps them, and a cleanup that
did not finish is reported as a failure of the cleanup - it never hides the
reason of the timeout that caused it.

## Ownership, versioning and compatibility

- **The owner of the policy is the owner of the workflow.**  A policy that
  belongs to nobody is a policy that is not updated when the workflow
  changes.  The measurement here belongs to the experiment; a production
  policy belongs to the team that owns the agent's launch, and this
  experiment does not take that ownership over.
- **The version changes when the MEASUREMENT changes.**  The version
  (`2026-12-14.1`) says which measurement the names came from.  A workflow
  that needs a syscall the policy does not name is a NEW VERSION, not an
  extra rule: the rule set is re-measured, and the version says so.
- **Compatibility is measured, not assumed.**  The same required set was
  measured on Fedora 44 (python 3.14) and on Ubuntu 24.04 (python 3.12),
  and the optional set differs between them.  A host whose measurement
  differs is a host the policy has to be re-measured on - the `syscall-surface`
  scenario says so instead of the policy quietly growing.
- **The policy is a least-privilege floor, not a complete boundary.**  A
  syscall policy says nothing about the filesystem, the network or the
  lifecycle; those are the other layers (see
  `experiments/namespaces/README.md`).

## What this does not claim

- It does not enable a seccomp filter for anybody's production launch.
- It does not claim that the policy is complete for every agent: it is the
  policy of THIS workflow, measured on THESE hosts.
- It does not claim that a syscall policy replaces the cgroup ownership of
  #14 or the filesystem and network boundaries.
- It does not measure the sudo transition, the agent's own systemd manager
  or the scope: those need a host provisioned with root and an `agent`
  account, and they remain `not-tested`.
