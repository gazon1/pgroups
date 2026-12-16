"""The syscall policy of the real agent workflow.

THE POLICY IS AN ALLOW LIST.  Everything the workflow does not need is
refused with `EPERM`, and the names below are the ones the pinned
`agent-isolation` workflow was MEASURED to need - not a list of what a
syscall policy usually contains.

THE MEASUREMENT IS THE POINT.  `docs/syscall-policy.md` says how each group
was measured, and `syscall_surface.py` takes the surface out of the kernel
with ptrace; a syscall that the workflow does not use is not in the policy,
so the policy protects the workflow from the syscalls it never needed.

THE POLICY FAILS CLOSED.  A name libseccomp cannot resolve for the running
architecture is an error and not a rule that may be skipped: a filter that
quietly dropped a rule would protect less than it says it protects, and a
launch under such a filter is a launch without the policy.

NO PRODUCTION DEFAULT IS CHANGED HERE.  The policy is an artifact of this
experiment; the consumer keeps its own default until its owner adopts one.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import seccomp as seccomp_module

#: The version of the policy.  It changes when the MEASUREMENT changes: a
#: workflow that needs a syscall the policy does not name is a new version,
#: and the version is what says which measurement the names came from.
POLICY_VERSION = "2026-12-14.1"

#: The hosts the policy was measured on.  A host that needs a syscall the
#: policy does not name is a host the policy has to be re-measured on, and
#: the scenario says so instead of quietly allowing more.
MEASURED_ON = (
    "fedora-44 (kernel 7.2, glibc 2.43, python 3.14)",
    "ubuntu-24.04 (python 3.12)",
)

#: THE ALLOW LIST: the syscalls the workflow was MEASURED to need.  Every
#: name here was measured to be NEEDED: the workflow does not complete - or
#: completes with a WRONG answer - when the name is denied.  The names are
#: grouped by what they are for, and the groups are the reading of the list,
#: not the measurement.
REQUIRED: tuple[str, ...] = (
    # The interpreter: it starts, it maps itself, it reads its own files.
    "arch_prctl",
    "close",
    "fcntl",
    "fstat",
    "getdents64",
    "mmap",
    "mprotect",
    "newfstatat",
    "openat",
    "pread64",
    "read",
    "write",
    # The work: the name of the process and of the user, and the file it
    # reads back (the answers are CHECKED, so a denied syscall shows up as a
    # wrong answer and not only as a crash).
    "getpid",
    "getuid",
    # The child it spawns, waits for and reaps.
    "clone",
    "execve",
    "exit_group",
    "futex",
    "wait4",
)

#: THE FORBIDDEN LIST: the syscalls the workflow must never make.  They are
#: not in the allow list, and the policy refuses them with `EPERM` - the
#: deny-by-default of the allow list is what refuses them, and this list is
#: the NAMES of the refusals the experiment proves.
DANGEROUS: tuple[str, ...] = (
    "bpf",
    "chroot",
    "delete_module",
    "init_module",
    "kexec_load",
    "keyctl",
    "mount",
    "open_by_handle_at",
    "perf_event_open",
    "personality",
    "pivot_root",
    "process_vm_readv",
    "process_vm_writev",
    "ptrace",
    "reboot",
    "setns",
    "setuid",
    "sethostname",
    "swapoff",
    "swapon",
    "umount2",
    "unshare",
    "userfaultfd",
)

#: The optional syscalls: MEASURED to be made by the workflow and NOT
#: needed by it - the workflow completes with correct answers when each of
#: them is denied on its own.  They are named here so the reading of the
#: surface is not mistaken for the policy: a syscall that is not in the
#: policy is refused, and these are the ones that are refused today and do
#: not break the workflow.
#:
#: The set is per host.  Fedora 44 (python 3.14) makes all sixteen of them;
#: Ubuntu 24.04 (python 3.12) makes thirteen of them - it makes no
#: `rt_sigprocmask`, no `sched_getaffinity` and no `open`.  A host that makes
#: a syscall the policy does not name is a host whose measurement differs,
#: and `classify` says so instead of the policy quietly growing.
OPTIONAL: tuple[str, ...] = (
    "access",
    "brk",
    "getrandom",
    "gettid",
    "ioctl",
    "lseek",
    "munmap",
    "open",
    "prlimit64",
    "readlink",
    "rseq",
    "rt_sigaction",
    "rt_sigprocmask",
    "sched_getaffinity",
    "set_robust_list",
    "set_tid_address",
)


class PolicyError(Exception):
    """The policy could not be built, and the workload must not launch."""


def compile_filter(names: tuple[str, ...]):
    """Compile the allow list into a libseccomp context.

    Every name is mandatory: an unresolved name fails the compilation, and a
    caller that gets an exception has NO filter - and no workload.
    """

    try:
        return seccomp_module.compile_allow_filter(tuple(names))
    except (seccomp_module.SeccompError, seccomp_module.SeccompUnavailable) as exc:
        raise PolicyError(str(exc)) from exc


def filter_file(names: tuple[str, ...], path: str | Path) -> str:
    """Write the compiled policy to `path` as the BPF program Bubblewrap reads."""

    lib, ctx = compile_filter(names)
    try:
        return seccomp_module.export_bpf(lib, ctx, str(path))
    finally:
        seccomp_module.release(lib, ctx)


def denied_by_policy(surface: dict[str, int]) -> list[str]:
    """The syscalls the workflow made that the policy refuses.

    The policy is an allow list, so a syscall the workflow made and the
    policy does not name is REFUSED.  The measurement says which of those
    refusals the workflow survives (the optional ones) and which it does
    not (the required ones).
    """

    return sorted(set(surface) - set(REQUIRED))


def unused_in_policy(surface: dict[str, int]) -> list[str]:
    """The syscalls the policy names and the workflow did not use."""

    return sorted(set(REQUIRED) - set(surface))


def policy_record() -> dict[str, Any]:
    return {
        "version": POLICY_VERSION,
        "measured_on": list(MEASURED_ON),
        "required": list(REQUIRED),
        "optional": list(OPTIONAL),
        "dangerous": list(DANGEROUS),
        "default_action": "EPERM",
        "engine": "libseccomp",
    }


# ------------------------------------------------------------------------
# THE MEASUREMENT
# ------------------------------------------------------------------------


def _sandbox_with_filter(
    repo,
    scratch,
    command: list[str],
    names: tuple[str, ...],
) -> tuple[dict[str, Any], str]:
    """Run `command` inside the consumer's sandbox under the policy.

    The filter is handed to Bubblewrap with `--seccomp FD`, which is how a
    launcher would install it: the filter is in place BEFORE the exec of the
    command, so the command is under the policy from its first instruction.
    """

    import agent_workflow

    path = str(scratch.directory / "policy.bpf")
    filter_file(names, path)
    argv, contract = agent_workflow.sandbox_argv(repo, scratch, command)
    index = argv.index("--")
    descriptor = os.open(path, os.O_RDONLY)
    try:
        done = agent_workflow.run(
            [*argv[:index], "--seccomp", str(descriptor), *argv[index:]],
            pass_fds=(descriptor,),
        )
    finally:
        os.close(descriptor)
    return done, contract


def measure(repo) -> dict[str, Any]:
    """Everything the policy claims, measured on this host."""

    import agent_workflow

    scratch = agent_workflow.Scratch()
    record: dict[str, Any] = {"policy": policy_record()}
    cleanup = ""
    try:
        argv, contract = agent_workflow.sandbox_argv(
            repo, scratch, agent_workflow.workload_command(scratch)
        )
        record["consumer_argv"] = contract["argv"]
        record["consumer_mechanism"] = contract.get("mechanism")

        surface = agent_workflow.measure_surface(argv, scratch)
        record["surface"] = surface
        names = surface.get("names", {}) if surface.get("measured") else {}
        record["denied_by_policy"] = denied_by_policy(names)
        record["unused_in_policy"] = unused_in_policy(names)

        # THE WORKFLOW UNDER THE POLICY.
        done, _ = _sandbox_with_filter(
            repo, scratch, agent_workflow.workload_command(scratch), REQUIRED
        )
        answer = agent_workflow.workload_result(done)
        record["under_the_policy"] = {
            "returncode": done.get("returncode"),
            "problems": (answer or {}).get("problems"),
            "answer": (answer or {}).get("answer"),
            "stderr": done.get("stderr", "")[-400:],
        }

        # THE REFUSALS: the same calls with and without the policy.
        record["refusals"] = _refusals(repo, scratch)

        # THE FAIL CLOSED PATHS.
        record["fail_closed"] = _fail_closed(repo, scratch)
        state, reason = _verdict(record)
        record["state"] = state
        record["measured"] = state == "supported"
        if reason:
            record["reason"] = reason
    finally:
        cleanup = scratch.close()
    if cleanup:
        record["cleanup_error"] = cleanup
    return record


def _refusals(repo, scratch) -> dict[str, Any]:
    """What the policy does to the calls an agent has no business making."""

    import agent_workflow

    baseline_run = agent_workflow.run(
        agent_workflow.sandbox_argv(repo, scratch, agent_workflow.probe_command(scratch))[0]
    )
    baseline = _probe_result(baseline_run)
    filtered_run, _ = _sandbox_with_filter(
        repo, scratch, agent_workflow.probe_command(scratch), REQUIRED
    )
    filtered = _probe_result(filtered_run)
    refusals: dict[str, Any] = {}
    for name, answer in filtered.items():
        before = baseline.get(name, {})
        errno = answer.get("errno")
        refusals[name] = {
            "for": agent_workflow.PROBE_CALLS.get(name, ""),
            "baseline_errno": before.get("errno_name"),
            "baseline_rc": before.get("rc"),
            "errno": answer.get("errno_name"),
            "rc": answer.get("rc"),
            # A refusal the policy made is a refusal the baseline did NOT
            # make: the errno changed.  A call the kernel refused anyway
            # proves nothing about the policy, and the record says so.
            "the_policy_refused_it": errno == 1 and before.get("errno") != 1,
            "the_kernel_refused_it_anyway": errno == 1 and before.get("errno") == 1,
        }
    return refusals


def _probe_result(done: dict[str, Any]) -> dict[str, Any]:
    text = (done.get("stdout") or "").strip()
    if not text:
        return {}
    try:
        value = json.loads(text.splitlines()[-1])
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def _fail_closed(repo, scratch) -> dict[str, Any]:
    """The three ways a launch must NOT happen.

    - a name the architecture cannot resolve: the policy does not compile,
      and there is no filter to install;
    - a filter the kernel refuses: the command is never started;
    - a policy that does not allow the exec of the command: the command is
      never started.
    """

    import agent_workflow

    result: dict[str, Any] = {}
    unresolved = "this_syscall_does_not_exist_for_the_experiment"
    try:
        filter_file((*REQUIRED, unresolved), str(scratch.directory / "unresolved.bpf"))
    except PolicyError as exc:
        result["an_unresolved_name"] = {"refused": True, "reason": str(exc)}
    else:
        result["an_unresolved_name"] = {"refused": False, "reason": "the policy compiled"}

    broken = scratch.directory / "broken.bpf"
    broken.write_bytes(b"this is not a filter")
    marker = scratch.marker
    if marker.exists():
        marker.unlink()
    argv, _ = agent_workflow.sandbox_argv(repo, scratch, agent_workflow.workload_command(scratch))
    index = argv.index("--")
    descriptor = os.open(str(broken), os.O_RDONLY)
    try:
        done = agent_workflow.run(
            [*argv[:index], "--seccomp", str(descriptor), *argv[index:]], pass_fds=(descriptor,)
        )
    finally:
        os.close(descriptor)
    result["a_filter_the_kernel_refuses"] = {
        "returncode": done.get("returncode"),
        "the_command_ran": marker.exists(),
        "stderr": done.get("stderr", "")[-200:],
    }

    if marker.exists():
        marker.unlink()
    done, _ = _sandbox_with_filter(
        repo,
        scratch,
        agent_workflow.workload_command(scratch),
        tuple(n for n in REQUIRED if n != "execve"),
    )
    result["a_policy_without_the_exec"] = {
        "returncode": done.get("returncode"),
        "the_command_ran": marker.exists(),
        "stderr": done.get("stderr", "")[-200:],
    }
    return result


def _verdict(record: dict[str, Any]) -> tuple[str, str]:
    """What the measurement says, as the one state of the scenario.

    Every clause is a fact the measurement has to carry: the surface was
    taken, the workflow completed under the policy, the forbidden calls were
    refused WITH `EPERM`, and the three ways a launch must not happen did
    not launch anything.  A clause that is not met is a failure - not an
    unsupported host and not a success.
    """

    problems: list[str] = []
    surface = record.get("surface") or {}
    measured = bool(surface.get("measured"))
    if measured:
        names = set(surface.get("names") or {})
        unused = sorted(set(REQUIRED) - names)
        if unused:
            problems.append(f"the policy names syscalls the workflow did not make: {unused}")
        unknown = sorted(names - set(REQUIRED) - set(OPTIONAL))
        if unknown:
            problems.append(f"the workflow made syscalls the policy does not classify: {unknown}")
    under = record.get("under_the_policy") or {}
    if under.get("returncode") != 0 or under.get("problems"):
        problems.append("the workflow did not complete under the policy")
    refusals = record.get("refusals") or {}
    refused = [name for name, answer in refusals.items() if answer.get("the_policy_refused_it")]
    if not refused:
        problems.append("no forbidden call was refused by the policy")
    for name in refused:
        if refusals[name].get("errno") != "EPERM":
            problems.append(f"the refusal of {name} was not EPERM")
    closed = record.get("fail_closed") or {}
    if not (closed.get("an_unresolved_name") or {}).get("refused"):
        problems.append("an unresolved syscall name did not fail the compilation")
    if (closed.get("a_filter_the_kernel_refuses") or {}).get("the_command_ran"):
        problems.append("a filter the kernel refuses still launched the command")
    if (closed.get("a_policy_without_the_exec") or {}).get("the_command_ran"):
        problems.append("a policy without the exec still launched the command")
    if not measured:
        # THE MEASUREMENT DID NOT HAPPEN.  A host that does not let this
        # process trace its own child cannot have its surface measured:
        # that is a measurement that did NOT happen, and not a failure of
        # the policy.  A trace that ran and did not finish is a different
        # thing: the host CAN trace, the walk failed, and the failure is a
        # failure - never a surface nobody measured.
        kind = surface.get("kind")
        reason = surface.get("reason") or "the syscall surface could not be measured"
        if kind == "unavailable":
            return "not-tested", reason
        return "failed", reason
    if problems:
        return "failed", "; ".join(problems)
    return "supported", ""


def classify(repo) -> dict[str, Any]:
    """Which syscalls the workflow NEEDS, and which it only happens to make.

    Every measured syscall is denied on its own, and the workflow is run
    again: a syscall the workflow does not need is one whose refusal the
    workflow survives - and one the policy does not have to allow.
    """

    import agent_workflow

    scratch = agent_workflow.Scratch()
    record: dict[str, Any] = {"policy": policy_record()}
    try:
        argv, _ = agent_workflow.sandbox_argv(
            repo, scratch, agent_workflow.workload_command(scratch)
        )
        surface = agent_workflow.measure_surface(argv, scratch)
        record["surface"] = surface
        names = surface.get("names", {}) if surface.get("measured") else {}
        required: list[str] = []
        optional: list[str] = []
        if surface.get("measured"):
            for name in sorted(names):
                done, _ = _sandbox_with_filter(
                    repo,
                    scratch,
                    agent_workflow.workload_command(scratch),
                    tuple(n for n in names if n != name),
                )
                answer = agent_workflow.workload_result(done)
                survived = (
                    done.get("returncode") == 0
                    and answer is not None
                    and not answer.get("problems")
                )
                (optional if survived else required).append(name)
        record["required"] = required
        record["optional"] = optional
        if not record["surface"].get("measured"):
            record["measured"] = False
            record["reason"] = record["surface"].get("reason") or (
                "the syscall surface could not be measured"
            )
            # A surface that was not measured does NOT become a policy: the
            # lists stay empty, and the state says why.
            record["state"] = (
                "not-tested" if record["surface"].get("kind") == "unavailable" else "failed"
            )
        else:
            record["state"] = "supported"
            record["measured"] = True
    finally:
        cleanup = scratch.close()
        if cleanup:
            record["cleanup_error"] = cleanup
    return record
