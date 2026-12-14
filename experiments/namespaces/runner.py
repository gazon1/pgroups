"""The program that runs INSIDE a profile, and reports what it sees.

It is started by `layers.spawn()` after the namespaces are entered, and it
is handed a spec: the profile, the setup actions to perform, and the
seccomp profile to install.  It writes ONE JSON report, and the report is
the measurement: the test reads it and says what it means.

The report is taken from TWO sides of every layer - before and after the
setup - because the inode of a namespace is the identity of it: a layer is
ON when its inode changed, and OFF when it did not.  A layer that a
backend enabled behind the caller's back would show up as a changed inode
in a profile that did not ask for it, and that is exactly the failure the
issue asks to rule out.

The runner is not part of `process-kit` and imports nothing of it.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import json
import os
import signal
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import layers
import linux
import process_identity


def _status() -> dict[str, str]:
    """The fields of /proc/self/status that the baseline and the layers touch."""

    wanted = {
        "NSpid",
        "Uid",
        "Gid",
        "Groups",
        "CapInh",
        "CapPrm",
        "CapEff",
        "CapBnd",
        "CapAmb",
        "NoNewPrivs",
        "Seccomp",
        "Seccomp_filters",
    }
    found: dict[str, str] = {}
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            key, _, value = line.partition(":")
            if key in wanted:
                found[key] = value.strip()
    except OSError as exc:
        found["error"] = str(exc)
    return found


def _identity() -> dict:
    def mapping(path: str) -> list[str]:
        try:
            return [" ".join(line.split()) for line in Path(path).read_text().splitlines()]
        except OSError as exc:
            return [f"<unreadable: {exc}>"]

    return {
        "uid": [*os.getresuid(), os.stat("/proc/self").st_uid],
        "gid": [*os.getresgid(), os.stat("/proc/self").st_gid],
        "groups": os.getgroups(),
        "uid_map": mapping("/proc/self/uid_map"),
        "gid_map": mapping("/proc/self/gid_map"),
    }


def _hostname() -> str:
    try:
        return socket.gethostname()
    except OSError as exc:
        return f"<unreadable: {exc}>"


def _fd_namespace(fd: int) -> dict:
    """What namespace a descriptor really is, read from the kernel.

    The identity is the inode of `/proc/self/fd/<fd>`: a descriptor that was
    not inherited, or that points at something else, is a fact about the fd
    and not about `setns` - and a `setns` refusal is only a measurement of
    the boundary when the descriptor is really the host's namespace.
    """

    try:
        target = os.readlink(f"/proc/self/fd/{fd}")
    except OSError as exc:
        return {"readable": False, "errno": exc.errno, "error": exc.strerror}
    return {"readable": True, "target": target}


def _setns_fd_probe(fd: int) -> dict:
    """Whether this process may JOIN the namespace of a descriptor it was given.

    The descriptor was opened by the parent, which may read it, so the only
    thing measured here is the `setns()` itself - the kernel's answer to a
    process that tries to enter a namespace it does not own.  What the
    descriptor IS is recorded beside the answer: a refusal of a descriptor
    that is not the host's namespace would prove nothing about the boundary.
    """

    identity = _fd_namespace(fd)
    if not identity["readable"]:
        return {
            "joined": False,
            "opened": False,
            "setns_attempted": False,
            "fd": identity,
        }
    try:
        os.setns(fd, 0)
        return {"joined": True, "opened": True, "setns_attempted": True, "fd": identity}
    except OSError as exc:
        return {
            "joined": False,
            "opened": True,
            "setns_attempted": True,
            "fd": identity,
            "errno": exc.errno,
            "error": exc.strerror,
        }


def _setup_mount_private() -> dict:
    """Make the root of the mount namespace private, and report the change.

    The propagation of the root BEFORE this is the measurement: a shared
    root propagates a mount back to the host, and the issue asks for the
    minimal propagation to be proven and not assumed.  A mount table that
    cannot be read is an ERROR of this measurement: the rows are never
    empty because nothing was read.
    """

    before = [row for row in linux.mountinfo() if row["mount_point"] == "/"]
    try:
        linux.make_root_private()
    except OSError as exc:
        return {"ok": False, "errno": exc.errno, "error": exc.strerror, "before": before}
    after = [row for row in linux.mountinfo() if row["mount_point"] == "/"]
    return {"ok": True, "before": before, "after": after}


def _refused(report: dict, spec: dict, error: OSError) -> int:
    """Write the report of a run that could not read what it had to measure.

    The reason of the refusal is a record and not a silent gap, and the
    errno of the failure is kept: a measurement that could not read the
    mount table is not a measurement, and the run stops instead of
    reporting an absence that nobody observed.
    """

    report["refused"] = f"the mount table could not be read: {error}"
    report["mountinfo_error"] = {"errno": error.errno, "error": error.strerror}
    layers.write_report(spec["report"], report)
    return 1


def _setup_mount_proc(target: str) -> dict:
    """Mount a fresh procfs at a path, in this mount namespace.

    The procfs is mounted from INSIDE the PID namespace of this process (if
    there is one): the entries it shows are the processes of that
    namespace, and that is what makes it a measurement of the PID layer.
    """

    Path(target).mkdir(parents=True, exist_ok=True)
    try:
        linux.mount("proc", target, "proc", 0)
    except OSError as exc:
        return {"ok": False, "errno": exc.errno, "error": exc.strerror}
    try:
        entries = sorted(os.listdir(target))
    except OSError as exc:
        return {"ok": True, "entries_error": str(exc)}
    return {"ok": True, "entries": [entry for entry in entries if entry.isdigit()]}


def _setup_bind(source: str, target: str, readonly: bool) -> dict:
    """A bind mount, optionally remounted read-only, and what it shows.

    The bind and the read-only remount are measured SEPARATELY: on this
    kernel the bind succeeds in a user namespace and the REMOUNT to
    read-only is refused with EPERM.  A bind that worked and a read-only
    that did not are two different facts, and reporting the pair as "the
    bind failed" would hide the one that worked.
    """

    Path(target).mkdir(parents=True, exist_ok=True)
    result: dict = {"readonly_requested": readonly}
    try:
        linux.mount(source, target, None, linux.MS_BIND)
        result["bind"] = "ok"
    except OSError as exc:
        result.update({"bind": "refused", "bind_errno": exc.errno, "bind_error": exc.strerror})
        return result
    if readonly:
        try:
            linux.mount(None, target, None, linux.MS_BIND | linux.MS_REMOUNT | linux.MS_RDONLY)
            result["readonly"] = "ok"
        except OSError as exc:
            result.update(
                {"readonly": "refused", "readonly_errno": exc.errno, "readonly_error": exc.strerror}
            )
    probe = Path(target) / "probe"
    try:
        probe.write_text("x")
        result["writable"] = True
        probe.unlink()
    except OSError as exc:
        # The ERRNO matters: a write that failed with EROFS is a read-only
        # mount, and a write that failed with EACCES or EIO is not proof of
        # one.  The test requires EROFS when the remount succeeded.
        result["writable"] = False
        result["write_errno"] = exc.errno
        result["write_error"] = exc.strerror
    result["visible"] = sorted(os.listdir(target))
    result["symlink_source"] = _symlink_probe(source, target)
    return result


def _symlink_probe(source: str, target: str) -> dict:
    """Whether a symlink inside the bind is followed the way the host does.

    The issue asks that the symlink handling of Bubblewrap not be weakened:
    a symlink in a bind-mounted tree is resolved against the tree the mount
    is made from, and the probe records the resolution instead of assuming
    it.
    """

    link = Path(source) / "link"
    try:
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to("one")
    except OSError as exc:
        return {"created": False, "error": str(exc)}
    seen = Path(target) / "link"
    outside = Path(source).parent / "outside"
    outside.mkdir(exist_ok=True)
    sentinel = outside / "sentinel"
    sentinel.write_text("outside")
    escape = Path(source) / "escape"
    try:
        if escape.is_symlink() or escape.exists():
            escape.unlink()
        escape.symlink_to("../outside/sentinel")
    except OSError as exc:
        return {
            "created": True,
            "target": os.readlink(seen) if seen.is_symlink() else None,
            "escape_error": str(exc),
        }
    escaped = Path(target) / "escape"
    return {
        "created": True,
        "target": os.readlink(seen) if seen.is_symlink() else None,
        "resolves_to": str(seen.resolve()) if seen.exists() else None,
        "escape_resolves_to": str(escaped.resolve()) if escaped.exists() else None,
        "escaped_bind": escaped.exists(),
    }


def _setup_hostname(name: str) -> dict:
    before = _hostname()
    try:
        linux.sethostname(name)
    except OSError as exc:
        return {"ok": False, "errno": exc.errno, "error": exc.strerror, "before": before}
    return {"ok": True, "before": before, "after": _hostname()}


def _setup_lo_up() -> dict:
    result = linux.set_lo_up()
    # The flags are one fact and the traffic is another: the loopback is
    # probed after it was asked to come up, and the probe is a real connect
    # to a listener on 127.0.0.1 - not the IFF_UP bit.
    result["loopback_after"] = linux.loopback_probe()
    return result


def _setup_shm(host_key: int | None = None) -> dict:
    visible = None
    if host_key is not None:
        try:
            linux.shmget(host_key, 4096, 0)
        except OSError as exc:
            visible = {"visible": False, "errno": exc.errno, "error": exc.strerror}
        else:
            visible = {"visible": True}
    try:
        identifier = linux.shmget()
    except OSError as exc:
        return {"ok": False, "errno": exc.errno, "error": exc.strerror}
    lines = linux.sysvipc("shm")
    ids = []
    for line in lines:
        parts = line.split()
        if len(parts) >= 2:
            try:
                ids.append(int(parts[1]))
            except ValueError:
                continue
    return {
        "ok": True,
        "id": identifier,
        "sysvipc": lines,
        "ids": ids,
        "host_key_probe": visible,
    }


def _setup_inherited_connection(fd: int, address: list) -> dict:
    """Whether an ALREADY-OPEN host connection still works inside the namespace.

    This is the second half of the network boundary, and it is not the same
    question as "can a new connection be made".  A socket descriptor that was
    opened on the host BEFORE the namespace was entered is inherited across
    it, and a network namespace does not close it: the route is checked when
    a packet is sent, and the socket already has its peer.  So the two facts
    are measured apart:

    1. the INHERITED connection still carries data (send a byte, read it back
       on the host side) - the namespace did NOT cut an established socket;
    2. a NEW connection to the same host listener is refused - the namespace
       has no route to it.

    A workload that is handed a descriptor has the access the descriptor
    gives it, and an empty network namespace is not a policy about that.  The
    descriptor is closed here whatever happens.
    """

    import socket

    result: dict = {"address": address}
    try:
        sock = socket.socket(fileno=fd)
    except OSError as exc:
        os.close(fd)
        return {**result, "inherited_usable": False, "errno": exc.errno, "error": exc.strerror}
    try:
        sock.settimeout(10)
        try:
            sock.sendall(b"x")
            result["inherited_send"] = "ok"
            result["inherited_echo"] = sock.recv(1).decode(errors="replace")
        except OSError as exc:
            result["inherited_send"] = f"refused {exc.errno}: {exc.strerror}"
        # A NEW connection to the same host-side listener, from this namespace.
        fresh = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            fresh.settimeout(10)
            fresh.connect(tuple(address))
            result["new_connection"] = "connected"
        except OSError as exc:
            result["new_connection"] = f"refused {exc.errno}: {exc.strerror}"
            result["new_errno"] = exc.errno
        finally:
            fresh.close()
    finally:
        sock.close()
    return result


def _setns_probe(path: str) -> dict:
    """Whether this process may JOIN the namespace at a path.

    This is the difference between an EMPTY namespace and an ENFORCED deny
    policy: if the process can join the host's network namespace, an empty
    one it created is not a boundary.

    The two failures are kept APART: a descriptor that could not be OPENED
    says nothing about the boundary (a `/proc` this process may not read is
    not a kernel refusal), and only a `setns()` that was really called and
    really refused is a measurement of it.
    """

    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError as exc:
        return {
            "joined": False,
            "opened": False,
            "setns_attempted": False,
            "errno": exc.errno,
            "error": exc.strerror,
        }
    try:
        os.setns(fd, 0)
        return {"joined": True, "opened": True, "setns_attempted": True}
    except OSError as exc:
        return {
            "joined": False,
            "opened": True,
            "setns_attempted": True,
            "errno": exc.errno,
            "error": exc.strerror,
        }
    finally:
        os.close(fd)


# The readiness of the PID child is BOUNDED in size and in time: a child that
# writes without end, or never writes at all, is a hang and not a report.
_PID_CHILD_MAX_MESSAGE = 64 * 1024
_PID_CHILD_READY_TIMEOUT = 30.0
_PID_CHILD_REQUIRED = ("nspid", "pid_in_namespace", "state", "proc")


def _write_all(fd: int, payload: bytes) -> None:
    """Write every byte of a message to a pipe."""

    view = memoryview(payload)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def _read_child_ready(read_fd: int, timeout: float) -> dict:
    """Read ONE bounded readiness message from the child, with a deadline.

    The outcomes are kept apart, because they mean different things: a
    message, an EOF without a message, a message that is not JSON, a
    message that is not a readiness, a timeout and a read error are six
    different failures and one success.
    """

    import select

    deadline = time.monotonic() + timeout
    buffer = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            if buffer:
                return {
                    "outcome": "incomplete",
                    "bytes": len(buffer),
                    "payload": bytes(buffer),
                    "detail": f"the child sent {len(buffer)} bytes and no complete readiness",
                }
            return {
                "outcome": "timeout",
                "bytes": len(buffer),
                "detail": f"the child sent no readiness within {timeout:.1f}s",
            }
        try:
            ready, _, _ = select.select([read_fd], [], [], remaining)
        except OSError as exc:
            return {"outcome": "read_error", "errno": exc.errno, "error": str(exc)}
        if not ready:
            continue
        try:
            chunk = os.read(read_fd, 4096)
        except OSError as exc:
            return {"outcome": "read_error", "errno": exc.errno, "error": str(exc)}
        if not chunk:
            # EOF: the child is gone, and what it left behind is what it
            # wrote - a message that never arrived is not a report.
            if not buffer:
                return {
                    "outcome": "eof",
                    "detail": "the child closed the pipe without sending a readiness",
                }
            return {"outcome": "message", "bytes": len(buffer), "payload": bytes(buffer)}
        buffer.extend(chunk)
        if len(buffer) > _PID_CHILD_MAX_MESSAGE:
            return {
                "outcome": "too_large",
                "bytes": len(buffer),
                "detail": f"the readiness exceeded {_PID_CHILD_MAX_MESSAGE} bytes",
            }


def _decode_child_ready(payload: bytes) -> dict:
    """Whether the bytes the child sent are a readiness, and what is missing."""

    try:
        report = json.loads(payload)
    except ValueError as exc:
        return {"outcome": "invalid_json", "error": str(exc), "bytes": len(payload)}
    if not isinstance(report, dict):
        return {
            "outcome": "invalid_message",
            "detail": "the readiness was not a JSON object",
            "bytes": len(payload),
        }
    missing = [name for name in _PID_CHILD_REQUIRED if name not in report]
    if missing:
        return {
            "outcome": "invalid_message",
            "detail": f"the readiness lacks the fields {missing}",
            "bytes": len(payload),
        }
    return {"outcome": "ok", "report": report}


def _stop_owned_child(pid: int) -> dict:
    """Stop the child THIS launch created, and prove that it is gone.

    Only the pid this call forked is signalled, and only through its
    verified identity: a pid number alone is not a proof that the process
    behind it is still the one we started.
    """

    identity = process_identity.snapshot(pid)
    outcome = process_identity.signal_verified(identity, signal.SIGKILL)
    reaped = layers.reap_status(pid, timeout=5.0)
    return {"identity": identity, "signal": outcome, "reap": reaped}


def _pid_child(proc_target: str, linger: bool = False) -> dict:
    """Fork the first process of the PID namespace, and ask it what it sees.

    A PID namespace is entered for the CHILDREN of the process that
    unshared it: this process itself is still in the namespace it was
    started in, and only a fork puts a process in the new one.

    A child that LINGERS is the workload the stop paths are measured on: it
    stays alive until the host stops it.  It RELEASES the descriptors it
    inherited first - a child that holds the stdout of the runner open keeps
    the experiment reading a pipe that never ends, and the run would hang
    on a process that is waiting to be killed.
    """

    read_fd, write_fd = os.pipe()
    try:
        pid = os.fork()
    except OSError:
        os.close(read_fd)
        os.close(write_fd)
        raise
    if pid == 0:  # pragma: no cover - the child never returns
        os.close(read_fd)
        try:
            report = _pid_child_work(proc_target)
        except BaseException:
            os._exit(71)
        try:
            _write_all(write_fd, json.dumps(report).encode())
        except OSError:
            os._exit(72)
        os.close(write_fd)
        if linger:
            # The descriptors of the runner are released: this process is a
            # workload now, and it may not hold the pipes of the experiment.
            devnull = os.open(os.devnull, os.O_RDWR)
            for fd in (0, 1, 2):
                os.dup2(devnull, fd)
            if devnull > 2:
                os.close(devnull)
            # The host signals this exact process through a pidfd.  Waiting for
            # that explicit stop is the control protocol; no timeout fallback
            # is allowed to keep a leaked workload alive after its harness.
            while True:
                signal.pause()
        os._exit(0)
    os.close(write_fd)
    try:
        outcome = _read_child_ready(read_fd, _PID_CHILD_READY_TIMEOUT)
    finally:
        os.close(read_fd)
    if outcome["outcome"] == "message":
        outcome = _decode_child_ready(outcome["payload"])
    if outcome["outcome"] != "ok":
        # The handshake failed: the child of THIS launch is stopped and
        # reaped, and the failure is reported together with the evidence of
        # that cleanup.  A child that is not stopped is a leaked workload.
        cleanup = _stop_owned_child(pid)
        # The child is gone when it was REAPED (or was already gone): a reap
        # that timed out leaves a live child, and that is not proven.
        proven = cleanup["reap"]["state"] in ("REAPED", "GONE")
        return {
            "state": "failed",
            "ready": False,
            "handshake": outcome,
            "cleanup": cleanup,
            # The cleanup is only PROVEN when the reap was observed; an
            # unproven cleanup is a workload that may still be running, and
            # it is reported as such.
            "cleanup_proven": proven,
            "error": outcome.get("detail") or outcome.get("error") or outcome["outcome"],
            "host_pid": pid,
            "host_identity": cleanup["identity"],
        }
    report = outcome["report"]
    report["ready"] = True
    report["handshake"] = {"outcome": "ok"}
    # `pid` is the fork return in the RUNNER, so it is a host PID. The
    # child-reported `pid_in_namespace` is never copied into a host field.
    report["host_pid"] = pid
    report["host_identity"] = _host_identity(pid)
    if not linger:
        # The child that does not linger exits as soon as it has reported, so
        # it is reaped HERE: a child that is not reaped is a corpse of the
        # runner, and the runner leaves no corpse behind.
        report["reap"] = layers.reap_status(pid, timeout=10.0)
    return report


def _pid_child_work(proc_target: str) -> dict:
    """What the child of the PID namespace sees.  This runs in the child.

    The pid of THIS process is the one of the namespace, not the host's:
    the host pid of the workload is the fork's answer in the PARENT, and the
    scenario records it as `child_pid`.  A field named `host_pid` here would
    carry the local number under the host's name.
    """

    report: dict = {}
    status = _status()
    report["nspid"] = status.get("NSpid", "")
    # The workload's OWN no_new_privs, not the runner's: the flag is
    # inherited at the fork, and a test that only read the runner would
    # not see a workload that was forked before the flag was set.
    report["no_new_privs"] = status.get("NoNewPrivs")
    report["pid_in_namespace"] = os.getpid()
    report["ppid_in_namespace"] = os.getppid()
    report["proc"] = _setup_mount_proc(proc_target)
    with open("/proc/self/stat") as handle:
        fields = handle.read().rsplit(")", 1)[1].split()
    report["state"] = fields[0]
    report["pgrp"] = int(fields[2])
    report["session"] = int(fields[3])
    return report


def _host_identity(pid: int) -> dict:
    """Read the stable host identity of a process from /proc."""

    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
        fields = raw.rsplit(")", 1)[1].split()
        return {
            "pid": pid,
            "starttime": fields[19],
            "state": fields[0],
            "ppid": int(fields[1]),
        }
    except (OSError, IndexError, ValueError) as exc:
        return {"pid": pid, "error": str(exc)}


def _probe_getpgid() -> dict:
    """Call the same always-available syscall in control and filtered runs."""

    try:
        process_group = os.getpgid(0)
    except OSError as exc:
        return {
            "succeeded": False,
            "errno": exc.errno,
            "error": exc.strerror,
            "allowed": False,
            "denied": exc.errno == errno.EPERM,
            "conclusive": exc.errno == errno.EPERM,
        }
    return {
        "succeeded": True,
        "errno": None,
        "process_group": process_group,
        "allowed": True,
        "denied": False,
        "conclusive": True,
    }


# The readiness of the workflow child travels on its OWN descriptor, and the
# program that is exec'd writes to it - so a message can only arrive when the
# exec really happened.  The refusal travels on a second descriptor, and it
# carries the errno of the refusal as a STRUCTURED value.
_WORKFLOW_READY_FD = 3
_WORKFLOW_REFUSAL_FD = 4
_WORKFLOW_READY_TIMEOUT = 15.0
_WORKFLOW_TARGET = ["/bin/sh", "-c", "printf R >&3; exec sleep 30"]


def _decode_exec_refusal(payload: bytes) -> dict:
    """The refusal of the exec, as a structured answer."""

    try:
        answer = json.loads(payload)
    except ValueError as exc:
        return {
            "ok": False,
            "state": "invalid_refusal",
            "error": str(exc),
            "bytes": len(payload),
        }
    if not isinstance(answer, dict):
        return {
            "ok": False,
            "state": "invalid_refusal",
            "detail": "the refusal was not a JSON object",
            "bytes": len(payload),
        }
    return {
        "ok": False,
        "state": "refused",
        "errno": answer.get("errno"),
        "error": answer.get("error"),
    }


def _wait_exec_readiness(ready_fd: int, refusal_fd: int, timeout: float) -> dict:
    """Wait for the exec of the child to be confirmed, or to be refused.

    A confirmation is a byte written by the program that was exec'd, so it
    cannot arrive before the exec.  A refusal is a structured message with
    the errno of the refusal.  An EOF on both descriptors means the child
    ended without either - the exec was NOT confirmed - and a timeout is a
    timeout and not a confirmation.
    """

    import select

    deadline = time.monotonic() + timeout
    ready_data = bytearray()
    refusal_data = bytearray()
    ready_open = True
    refusal_open = True
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return {
                "ok": False,
                "state": "timeout",
                "detail": f"the exec was not confirmed within {timeout:.1f}s",
            }
        watch = []
        if ready_open:
            watch.append(ready_fd)
        if refusal_open:
            watch.append(refusal_fd)
        if not watch:
            return {
                "ok": False,
                "state": "not_confirmed",
                "detail": "the child ended without confirming the exec",
            }
        try:
            readable, _, _ = select.select(watch, [], [], remaining)
        except OSError as exc:
            return {"ok": False, "state": "read_error", "errno": exc.errno, "error": str(exc)}
        for fd in readable:
            try:
                chunk = os.read(fd, 4096)
            except OSError as exc:
                return {
                    "ok": False,
                    "state": "read_error",
                    "errno": exc.errno,
                    "error": str(exc),
                }
            if not chunk:
                if fd == ready_fd:
                    ready_open = False
                else:
                    refusal_open = False
                continue
            if fd == ready_fd:
                ready_data.extend(chunk)
            else:
                refusal_data.extend(chunk)
        if refusal_data:
            return _decode_exec_refusal(bytes(refusal_data))
        if ready_data:
            if bytes(ready_data)[:1] != b"R":
                return {
                    "ok": False,
                    "state": "invalid_message",
                    "detail": "the readiness was not the expected byte",
                }
            return {"ok": True, "state": "confirmed"}


def _workflow() -> dict:
    """A small, agent-like workflow, run under whatever filter is installed.

    It is deliberately ordinary - the things every workload does and a
    sandbox must not break: fork and exec a child, send it a signal, wait for
    it, write and read a file, and exit with the child's code.  Each step is
    recorded with its outcome, so a filter that breaks one of them is read
    as "this step failed" and not as "the filter works".

    The exec is CONFIRMED by the program that was exec'd, not by the child
    that asked for it: a filter that refuses the exec cannot produce a
    confirmation, and the refusal carries its errno.
    """

    import signal
    import tempfile

    steps: dict = {}
    ready_read, ready_write = os.pipe()
    refusal_read, refusal_write = os.pipe()
    try:
        pid = os.fork()
    except OSError as exc:
        # A denied fork is the answer the probe exists to detect.
        for fd in (ready_read, ready_write, refusal_read, refusal_write):
            os.close(fd)
        steps["fork"] = f"refused {exc.errno}: {exc.strerror}"
        return steps
    if pid == 0:  # pragma: no cover - the child never returns
        os.close(ready_read)
        os.close(refusal_read)
        try:
            os.dup2(ready_write, _WORKFLOW_READY_FD)
            if ready_write != _WORKFLOW_READY_FD:
                os.close(ready_write)
            os.dup2(refusal_write, _WORKFLOW_REFUSAL_FD)
            if refusal_write != _WORKFLOW_REFUSAL_FD:
                os.close(refusal_write)
            # The readiness travels INTO the program that is exec'd; the
            # refusal descriptor does not, so a successful exec closes it.
            os.set_inheritable(_WORKFLOW_READY_FD, True)
            os.set_inheritable(_WORKFLOW_REFUSAL_FD, False)
        except OSError:
            os._exit(73)
        try:
            os.execv(_WORKFLOW_TARGET[0], _WORKFLOW_TARGET)
        except OSError as exc:
            # The exec was refused: the errno travels to the parent as a
            # structured refusal and not as an ambiguous text.
            with contextlib.suppress(OSError):
                _write_all(
                    _WORKFLOW_REFUSAL_FD,
                    json.dumps(
                        {"exec": "refused", "errno": exc.errno, "error": exc.strerror}
                    ).encode(),
                )
            os._exit(74)
        os._exit(75)
    os.close(ready_write)
    os.close(refusal_write)
    steps["fork"] = "ok"
    try:
        readiness = _wait_exec_readiness(ready_read, refusal_read, _WORKFLOW_READY_TIMEOUT)
    finally:
        os.close(ready_read)
        os.close(refusal_read)
    steps["exec"] = readiness
    if not readiness.get("ok"):
        # The exec was not confirmed: the child is reaped, and it is NOT
        # signalled - a signal would be a signal to a process whose state is
        # not known.
        reaped = layers.reap_status(pid, timeout=5)
        steps["wait"] = reaped["state"]
        steps["error"] = readiness.get("detail") or readiness.get("error") or readiness["state"]
        return steps
    # The exec is confirmed, so the signal is measured against a process that
    # really is the program that was exec'd.
    child_identity = process_identity.snapshot(pid)
    signalled = process_identity.signal_verified(child_identity, signal.SIGTERM)
    steps["signal"] = "ok" if signalled.get("sent") else signalled.get("reason", "refused")
    reaped = layers.reap_status(pid, timeout=5)
    steps["wait"] = reaped["state"]
    steps["child_exit"] = reaped.get("exit_code", reaped.get("signal"))
    if reaped["state"] == "TIMED OUT":
        steps["error"] = "the workflow child did not exit after SIGTERM"
        return steps
    try:
        with tempfile.NamedTemporaryFile("w+", delete=True) as handle:
            handle.write("data")
            handle.flush()
            handle.seek(0)
            steps["file_round_trip"] = handle.read()
        steps["exit"] = "reached"
    except OSError as exc:
        steps.setdefault("error", f"{exc.errno}: {exc.strerror}")
    return steps


def _seccomp(profile: str) -> dict:
    # The CONTROL is the same syscall with NO filter.  getpgid(0) needs no
    # namespace permission, so this comparison remains valid on a host that
    # refuses CLONE_NEWUSER.
    control = _probe_getpgid()
    # libseccomp is the one supported mechanism. There is no fallback to a
    # hand-built BPF program: a filter this path cannot build is reported
    # as not installed, and the caller fails closed (I6).
    engine = "libseccomp"
    import seccomp as seccomp_mod

    result = seccomp_mod.install_or_error(profile)
    if not result.get("installed"):
        return {
            "installed": False,
            "profile": profile,
            "engine": engine,
            "errno": None,
            "error": result.get("error", "seccomp install failed"),
            "control": control,
        }
    probe = _probe_getpgid()
    return {
        "installed": True,
        "profile": profile,
        "engine": engine,
        "probe": probe,
        "control": control,
        # The workflow runs under the filter, and its steps are the
        # measurement of whether the filter is usable and not only installable.
        "workflow": _workflow(),
        "status": _status(),
    }


def main(argv: list[str]) -> int:
    spec = json.loads(Path(argv[0]).read_text())
    setup = spec.get("setup", {})
    report: dict = {
        "pid": os.getpid(),
        "kernel": os.uname().release,
        "ns": layers.ns_inodes(),
        "status": _status(),
        "identity": _identity(),
        "hostname": _hostname(),
        "lsm": linux.lsm_label(),
        "interfaces": linux.interfaces(),
        "egress": linux.egress_probe(),
        "setup": {},
    }
    try:
        # The mount table is a measurement: it is read here, and a table
        # that could not be read is never reported as an empty one.
        report["mountinfo"] = linux.mountinfo()
    except OSError as exc:
        # FAIL CLOSED: the mount table could not be read, and a mount table
        # that could not be read is not an empty one - the propagation of
        # this run is UNKNOWN, and an unknown is not a measurement.  The
        # reason is a record and not a silent gap.
        return _refused(report, spec, exc)

    # The baseline of #14 is mandatory for EVERY profile and not a layer:
    # `no_new_privs` is set after the layers are entered and BEFORE any child
    # is forked, so that every workload of the profile inherits it - the flag
    # is per-process and inherited, not applied retroactively to a child that
    # already exists.  The seccomp install (which needs it as well) sets it
    # too: setting it twice is setting it once.
    handle = layers.libc()
    if handle.prctl(layers.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        # FAIL CLOSED: without the baseline, nothing of the profile is
        # measured - the setup is not run and no workload is created.  The
        # report is written anyway, so that the reason is a record and not a
        # child that dies without a word.
        err = ctypes.get_errno()
        report["no_new_privs"] = {"set": False, "errno": err, "error": os.strerror(err)}
        report["baseline"] = {"no_new_privs": {"required": True, "effective": False}}
        report["refused"] = "no_new_privs could not be set: the profile is not measured"
        layers.write_report(spec["report"], report)
        return 1
    report["no_new_privs"] = {"set": True}
    report["baseline"] = {"no_new_privs": {"required": True, "effective": True}}

    if "mount-private" in setup:
        try:
            report["setup"]["mount-private"] = _setup_mount_private()
        except OSError as exc:
            # The propagation of the root is the measurement of this setup,
            # and it could not be read: the profile is not measured.
            return _refused(report, spec, exc)
    if "bind" in setup:
        source, target, readonly = setup["bind"]
        report["setup"]["bind"] = _setup_bind(source, target, readonly)
    if "hostname" in setup:
        report["setup"]["hostname"] = _setup_hostname(setup["hostname"])
    if "lo-up" in setup:
        report["setup"]["lo-up"] = _setup_lo_up()
    if "shm" in setup:
        report["setup"]["shm"] = _setup_shm(setup.get("shm"))
    if "setns" in setup:
        report["setup"]["setns"] = _setns_probe(setup["setns"])
    if "setns_fd" in setup:
        report["setup"]["setns"] = _setns_fd_probe(setup["setns_fd"])
    if "inherited_connection" in setup:
        fd, address = setup["inherited_connection"]
        report["setup"]["inherited_connection"] = _setup_inherited_connection(fd, address)
    if "pid-child" in setup:
        # The stop paths need a workload that stays alive until the HOST
        # stops it; the layers only need the child's report.  The lingering
        # child is reaped AFTER the report is written, so that the host side
        # can still signal it by its host pid while the report is read.
        child = _pid_child(setup["pid-child"], linger=bool(spec.get("linger")))
        report["setup"]["pid-child"] = child
        if child.get("ready") is False:
            # The child of this launch did not report its readiness, and it
            # was stopped and reaped: the profile is not measured, and the
            # refusal is a record and not a silent gap.
            report["refused"] = f"the PID child did not report its readiness: {child.get('error')}"
            layers.write_report(spec["report"], report)
            return 1
        if child.get("reap", {}).get("state") == "TIMED OUT":
            # The child of this launch was not reaped: it may still be
            # running, and a workload that outlives its launch is not a
            # measurement but a leak.  The profile fails closed.
            report["refused"] = "the PID child was not reaped after its readiness"
            layers.write_report(spec["report"], report)
            return 1
    if spec.get("seccomp"):
        report["seccomp"] = _seccomp(spec["seccomp"])
        if not report["seccomp"].get("installed") and not spec.get("measure_seccomp_refusal"):
            report["refused"] = "seccomp policy could not be installed: fail closed"
            layers.write_report(spec["report"], report)
            return 1

    report["ns_after"] = layers.ns_inodes()
    report["status_after"] = _status()
    try:
        report["mountinfo_after_count"] = len(linux.mountinfo())
    except OSError as exc:
        # The mount table could not be read at the end of the run either:
        # the count of the rows after the run is unknown, and the run is not
        # measured.
        return _refused(report, spec, exc)
    layers.write_report(spec["report"], report)
    if spec.get("linger") and report["setup"].get("pid-child", {}).get("host_pid"):
        # The host has the report now, and it stops the workload by its HOST
        # pid.  This runner waits for the child and reaps it: a child that
        # is not reaped is a corpse of this process.
        child_pid = report["setup"]["pid-child"]["host_pid"]
        reaped = layers.reap_status(child_pid, timeout=30)
        if reaped["state"] == "TIMED OUT":
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
