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

import ctypes
import errno
import json
import os
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import layers
import linux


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
    minimal propagation to be proven and not assumed.
    """

    before = [row for row in linux.mountinfo() if row["mount_point"] == "/"]
    try:
        linux.make_root_private()
    except OSError as exc:
        return {"ok": False, "errno": exc.errno, "error": exc.strerror, "before": before}
    after = [row for row in linux.mountinfo() if row["mount_point"] == "/"]
    return {"ok": True, "before": before, "after": after}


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
        try:
            sock.sendall(b"x")
            result["inherited_send"] = "ok"
            sock.settimeout(2)
            result["inherited_echo"] = sock.recv(1).decode(errors="replace")
        except OSError as exc:
            result["inherited_send"] = f"refused {exc.errno}: {exc.strerror}"
        # A NEW connection to the same host-side listener, from this namespace.
        fresh = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            fresh.settimeout(2)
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
        # The pid of THIS process is the one of the namespace, not the host's:
        # the host pid of the workload is the fork's answer in the PARENT, and
        # the scenario records it as `child_pid`.  A field named `host_pid`
        # here would carry the local number under the host's name.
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
        os.write(write_fd, json.dumps(report).encode())
        os.close(write_fd)
        if linger:
            # The descriptors of the runner are released: this process is a
            # workload now, and it may not hold the pipes of the experiment.
            devnull = os.open(os.devnull, os.O_RDWR)
            for fd in (0, 1, 2):
                os.dup2(devnull, fd)
            if devnull > 2:
                os.close(devnull)
            # The workload waits to be stopped by the host, and it does not
            # wait for ever: a stop that never comes ends here.
            time.sleep(30)
        os._exit(0)
    os.close(write_fd)
    chunks = []
    while True:
        chunk = os.read(read_fd, 4096)
        if not chunk:
            break
        chunks.append(chunk)
    os.close(read_fd)
    try:
        report = json.loads(b"".join(chunks))
    except ValueError:
        report = {"error": b"".join(chunks).decode(errors="replace")}
    # `pid` is the fork return in the RUNNER, so it is a host PID. The
    # child-reported `pid_in_namespace` is never copied into a host field.
    report["host_pid"] = pid
    report["host_identity"] = _host_identity(pid)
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


def _probe_syscall() -> dict:
    """Try the syscall the deny filter blocks, and say exactly what happened.

    The syscall is `unshare(CLONE_NEWUSER)`, and it is chosen because it
    SUCCEEDS on this host when it is permitted: a probe that can only fail
    for a reason of its own (a mount to a path that does not exist) cannot
    tell "allowed" from "denied by something else".  Here a permitted call
    returns 0, a seccomp-denied one raises EPERM, and any other errno is an
    inconclusive measurement - not a success.
    """

    try:
        os.unshare(os.CLONE_NEWUSER)
    except OSError as exc:
        return {
            "succeeded": False,
            "errno": exc.errno,
            "error": exc.strerror,
            "allowed": False,
            "denied": exc.errno == errno.EPERM,
            "conclusive": exc.errno == errno.EPERM,
        }
    return {"succeeded": True, "errno": None, "allowed": True, "denied": False, "conclusive": True}


def _probe_in_child() -> dict:
    """Run the probe in a CHILD, so its namespace never reaches this process.

    The probe really creates a user namespace when it succeeds, and a
    namespace cannot be undone: run in the runner it would change the
    runner's own namespaces (and make the inode comparison of the layers
    read a namespace nobody asked for).  A child inherits the seccomp filter
    across the fork, so a filtered probe is the same filter, measured where
    it may be measured.
    """

    read_fd, write_fd = os.pipe()
    try:
        pid = os.fork()
    except OSError as exc:
        # The filter denied the FORK itself - a real answer about the filter,
        # not a crash of the measurement: the probe could not be run because
        # the filter forbids running anything.
        os.close(read_fd)
        os.close(write_fd)
        return {
            "succeeded": False,
            "errno": exc.errno,
            "error": exc.strerror,
            "fork_denied": True,
            "conclusive": False,
        }
    if pid == 0:  # pragma: no cover - the child never returns
        os.close(read_fd)
        try:
            answer = _probe_syscall()
        finally:
            os.write(write_fd, json.dumps(answer).encode())
            os.close(write_fd)
            os._exit(0)
    os.close(write_fd)
    chunks = []
    while True:
        chunk = os.read(read_fd, 4096)
        if not chunk:
            break
        chunks.append(chunk)
    os.close(read_fd)
    reaped = layers.reap_status(pid, timeout=5)
    if reaped["state"] == "TIMED OUT":
        return {"error": "the syscall probe child did not exit after its report"}
    try:
        return json.loads(b"".join(chunks))
    except ValueError:
        return {"error": b"".join(chunks).decode(errors="replace")}


def _workflow() -> dict:
    """A small, agent-like workflow, run under whatever filter is installed.

    It is deliberately ordinary - the things every workload does and a
    sandbox must not break: fork and exec a child, send it a signal, wait for
    it, write and read a file, and exit with the child's code.  Each step is
    recorded with its outcome, so a filter that breaks one of them is read
    as "this step failed" and not as "the filter works".
    """

    import signal
    import tempfile

    steps: dict = {}
    try:
        read_fd, write_fd = os.pipe()
        try:
            pid = os.fork()
        except OSError as exc:
            # A denied fork is the answer the probe exists to detect.
            os.close(read_fd)
            os.close(write_fd)
            steps["fork"] = f"refused {exc.errno}: {exc.strerror}"
            return steps
        if pid == 0:  # pragma: no cover - the child never returns
            os.close(read_fd)
            os.write(write_fd, b"child")
            os.close(write_fd)
            os.execv("/bin/sh", ["/bin/sh", "-c", "sleep 30"])
        os.close(write_fd)
        steps["fork"] = "ok"
        steps["exec_in_child"] = os.read(read_fd, 16).decode() or "?"
        os.close(read_fd)
        try:
            os.kill(pid, signal.SIGTERM)
            steps["signal"] = "ok"
        except OSError as exc:
            steps["signal"] = f"refused {exc.errno}: {exc.strerror}"
        reaped = layers.reap_status(pid, timeout=5)
        steps["wait"] = reaped["state"]
        steps["child_exit"] = reaped.get("exit_code", reaped.get("signal"))
        if reaped["state"] == "TIMED OUT":
            steps["error"] = "the workflow child did not exit after SIGTERM"
            return steps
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
    # The CONTROL is the same syscall with NO filter: it must really succeed,
    # or "the deny filter blocked it" would be a claim about a call that
    # fails anyway.  The probe then runs again in a child that INHERITED the
    # filter, so the filter is what changed between the two answers.
    control = _probe_in_child()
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
    probe = _probe_in_child()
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
        "mountinfo": linux.mountinfo(),
        "interfaces": linux.interfaces(),
        "egress": linux.egress_probe(),
        "setup": {},
    }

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
        report["setup"]["mount-private"] = _setup_mount_private()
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
    if spec.get("seccomp"):
        report["seccomp"] = _seccomp(spec["seccomp"])
        if not report["seccomp"].get("installed") and not spec.get("measure_seccomp_refusal"):
            report["refused"] = "seccomp policy could not be installed: fail closed"
            layers.write_report(spec["report"], report)
            return 1

    report["ns_after"] = layers.ns_inodes()
    report["status_after"] = _status()
    report["mountinfo_after_count"] = len(linux.mountinfo())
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
