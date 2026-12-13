"""PID consumer inventory for the workload lifecycle.

Every consumer of a process identifier in the proposed Supervisor model is
listed here with the kind of PID it is allowed to receive.  The invariant
the experiment defends:

    host-side APIs receive ONLY the host PID (or a process identity that
    resolves to one).  A namespace-local PID is NEVER passed to a host-side
    API.

`host`  - the PID as seen by the host kernel (from /proc, cgroup.procs,
          fork(2) return value on the host, systemd).
`local` - the PID as seen inside the PID namespace (what the workload
          calls getpid()).

Producers:
    fork on the host              -> host pid (and, if a pidns is active,
                                     the same fork returns a different number
                                     inside it)
    cgroup v2 cgroup.procs        -> host pids only
    /proc/<pid>                   -> host pids only
    systemd unit status           -> host pids only
    pid_for_children (after unshare CLONE_NEWPID) -> local numbering for
                                     children; the unsharing process keeps
                                     its host pid
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Consumer:
    name: str
    pid_kind: str  # "host" or "local"
    api: str
    notes: str


CONSUMERS: list[Consumer] = [
    Consumer("process launch / registration", "host", "fork()/clone() return value on supervisor side",
             "The supervisor records the host pid returned by fork. The workload's "
             "getpid() inside a pidns is a different number and is never stored."),
    Consumer("process inspection / diagnostics", "host", "/proc/<pid>, ps, /proc/<pid>/status",
             "All diagnostic reads are by host pid. A namespace-local pid is not "
             "a valid argument here."),
    Consumer("stop / kill", "host", "kill(2), cgroup.kill, systemd stop",
             "Host-side kill by a namespace-local pid was MEASURED to reach another "
             "process (possibly pid 1 / systemd). Local pids must never be passed."),
    Consumer("wait for completion", "host", "waitpid(2), waitid(2)",
             "The supervisor waits on the host pid it forked. A pidns init exit "
             "is NOT workload completion; cgroup emptiness is."),
    Consumer("cleanup / reaping", "host", "waitpid + cgroup.procs check",
             "Reaping uses the host pid; leftover detection uses cgroup membership, "
             "not pidns state."),
    Consumer("logs / diagnostic artifacts", "host", "recorded host pid + namespace-local pid as LABEL only",
             "The local pid may be recorded as diagnostic text, but is never used "
             "as an identifier for any operation."),
    Consumer("systemd interaction", "host", "systemd unit / cgroup control",
             "systemd knows only host pids."),
    Consumer("cgroup v2 membership", "host", "cgroup.procs read/write",
             "cgroup v2 speaks host pids exclusively."),
]

INVARIANTS: list[str] = [
    "A namespace-local PID is never an argument to a host-side API.",
    "Completion of the pidns init (or the leader) is not completion of the workload.",
    "Cgroup membership/events are the source of truth for ownership, completion and cleanup.",
    "PID reuse is handled by identity (start time / cgroup membership), not by the number alone.",
]


def host_only_consumers() -> list[Consumer]:
    return [c for c in CONSUMERS if c.pid_kind == "host"]


def any_local_consumers() -> list[Consumer]:
    # Consumers that are allowed to *receive* a local pid: none for host-side
    # APIs.  Local pids are only ever observed, never acted on.
    return [c for c in CONSUMERS if c.pid_kind == "local"]
