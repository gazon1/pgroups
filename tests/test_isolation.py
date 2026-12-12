"""The isolation backend and the syscall filter, on real processes.

Every case here starts a real sandbox: what the backend promises is about
namespaces that were really entered, mounts that were really made and a
filter that was really installed, and a mock proves none of it.

A case has THREE answers, and they are kept apart on purpose:

- the check passed;
- the HOST cannot do it (no bwrap, no libseccomp, no unprivileged user
  namespaces): the case is SKIPPED with the reason the host gave;
- anything else is a FAILURE of the implementation, and never a skip.

The host is probed with a direct `bwrap` invocation of its own, not with the
command this package builds: a broken builder must not hide behind "this host
cannot do it".
"""

from __future__ import annotations

import errno
import json
import os
import shutil
import socket
import subprocess
import textwrap
import threading
import time
from pathlib import Path
from typing import Any, cast

import pytest

from process_kit import (
    Cancelled,
    CommandSpec,
    OwnedProcessGroup,
    ProcessPolicy,
    StreamMode,
    TimedOut,
    run,
    seccomp,
)
from process_kit.budgets import BUDGETS
from process_kit.isolation import (
    BindMount,
    Bubblewrap,
    IsolationProfile,
    NamespaceSet,
    NotIsolatable,
)

pytestmark = pytest.mark.os

#: Every namespace of a process, in the order the probes print them.
NAMESPACES = ("user", "mnt", "pid", "net", "ipc", "uts")

#: The four namespaces a profile controls. `user` and `mnt` are Bubblewrap's
#: own sandbox baseline and are measured separately.
OPTIONAL = ("pid", "net", "ipc", "uts")

#: What a sandbox needs to run a program at all: the interpreter and its
#: libraries, read-only, plus the little the runtime reads.
BASE_MOUNTS = tuple(
    BindMount(path, path, read_only=True)
    for path in ("/usr", "/lib", "/lib64", "/etc/passwd")
    if Path(path).exists()
)

#: A workload that prints the inode of every namespace it lives in.
NS_PROBE = textwrap.dedent(
    """
    import os
    print(' '.join(n + '=' + os.readlink('/proc/self/ns/' + n) for n in
                   ('user', 'mnt', 'pid', 'net', 'ipc', 'uts')))
    """
).strip()

#: The words Bubblewrap uses when the HOST refuses to make namespaces. Only
#: these turn a failed probe into a skip; any other failure is a failure.
_REFUSAL_WORDS = (
    "permission denied",
    "operation not permitted",
    "no permissions",
    "creating new namespace failed",
    "failed to set up uid",
    "failed to set up gid",
    "setting up uid map",
    "setting up gid map",
)


def _bwrap() -> Bubblewrap:
    if shutil.which("bwrap") is None:
        pytest.skip("bwrap is not on this host")
    try:
        return Bubblewrap()
    except NotIsolatable as error:
        pytest.skip(str(error))


def _require_sandbox() -> None:
    """Skip only when the HOST cannot make namespaces, measured directly.

    The probe is a plain `bwrap` invocation and not the command this package
    builds: a bug in the builder shows up as a failing test, not as a host
    that "cannot do it".
    """
    done = subprocess.run(
        ["bwrap", "--unshare-all", "--ro-bind", "/", "/", "--", "/bin/true"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if done.returncode == 0:
        return
    reason = (done.stderr or done.stdout).strip()
    if any(word in reason.lower() for word in _REFUSAL_WORDS):
        pytest.skip(f"this host cannot create namespaces with bwrap: {reason}")
    pytest.fail(f"bwrap failed for a reason that is not a host refusal: {reason}")


def _python() -> str:
    for candidate in ("/usr/bin/python3", "/usr/bin/python"):
        if Path(candidate).exists():
            return candidate
    pytest.skip("this host has no system python to run inside the sandbox")


@pytest.fixture(scope="module")
def sandbox() -> Bubblewrap:
    bwrap = _bwrap()
    _require_sandbox()
    return bwrap


@pytest.fixture(scope="module")
def python() -> str:
    return _python()


@pytest.fixture(scope="module")
def seccomp_library() -> None:
    if not seccomp.available():
        pytest.skip("libseccomp is not on this host")


def _run(argv: list[str], fds: tuple[int, ...] = ()) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, timeout=60, pass_fds=fds)


def _code(text: str) -> str:
    return textwrap.dedent(text).strip()


def _inside(
    sandbox: Bubblewrap,
    python: str,
    code: str,
    profile: IsolationProfile,
    *,
    fds: tuple[int, ...] = (),
    args: tuple[str, ...] = (),
) -> str:
    """Run `code` inside the sandbox, and return its stripped stdout."""
    argv = sandbox.command(profile, [python, "-c", code, *args])
    done = _run(argv, fds)
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


def _seen(stdout: str) -> dict[str, str]:
    pairs = (item.split("=", 1) for item in stdout.split())
    return {name: inode for name, inode in pairs}


def _host() -> dict[str, str]:
    return {name: os.readlink(f"/proc/self/ns/{name}") for name in NAMESPACES}


def _mountinfo() -> list[str]:
    return Path("/proc/self/mountinfo").read_text().splitlines()


def _processes_with(token: str) -> list[int]:
    """The host pids whose command line carries `token`.

    A zombie has an empty command line, so a dead workload is not found -
    which is the point: the question is whether anything of it still RUNS.
    """
    found: list[int] = []
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit():
            continue
        try:
            cmdline = Path(f"/proc/{entry.name}/cmdline").read_bytes()
        except OSError:
            continue
        if token.encode() in cmdline:
            found.append(int(entry.name))
    return found


def _profile(
    namespaces: NamespaceSet,
    *,
    mounts: tuple[BindMount, ...] = BASE_MOUNTS,
    proc: bool = False,
    dev: bool = False,
    hostname: str | None = None,
    user_namespace: bool = False,
    uid: int | None = None,
    gid: int | None = None,
    seccomp_fd: int | None = None,
) -> IsolationProfile:
    return IsolationProfile(
        namespaces=namespaces,
        mounts=mounts,
        proc=proc,
        dev=dev,
        hostname=hostname,
        user_namespace=user_namespace,
        uid=uid,
        gid=gid,
        seccomp=seccomp_fd,
    )


def _policy(timeout: float = 30.0) -> ProcessPolicy:
    return ProcessPolicy(
        strategy=OwnedProcessGroup(drain_grace=1.0),
        timeout=timeout,
        streams=StreamMode.CAPTURED,
    )


# --- The profile is a capability set, and it is validated -------------------


def test_a_hostname_needs_the_uts_namespace() -> None:
    with pytest.raises(ValueError):
        IsolationProfile(hostname="x")


def test_a_procfs_needs_a_mount_namespace() -> None:
    with pytest.raises(ValueError):
        IsolationProfile(proc=True)


def test_a_dev_needs_a_mount_namespace() -> None:
    with pytest.raises(ValueError):
        IsolationProfile(dev=True)


def test_a_bind_mount_needs_a_mount_namespace() -> None:
    with pytest.raises(ValueError):
        IsolationProfile(mounts=(BindMount("/", "/x"),))


def test_a_pid_namespace_needs_its_own_procfs() -> None:
    # With the host's /proc a workload in a PID namespace reads the HOST's
    # pids: a view that lies is not the isolation that was asked for.
    with pytest.raises(ValueError):
        IsolationProfile(namespaces=NamespaceSet(mount=True, pid=True))


def test_a_uid_needs_a_user_namespace() -> None:
    with pytest.raises(ValueError):
        IsolationProfile(uid=0, gid=0)


def test_a_uid_and_a_gid_are_given_together() -> None:
    with pytest.raises(ValueError):
        IsolationProfile(user_namespace=True, uid=0)


def test_a_uid_is_a_number_a_kernel_id_can_hold() -> None:
    with pytest.raises(ValueError):
        IsolationProfile(user_namespace=True, uid=2**32, gid=0)


def test_a_bind_mount_is_between_absolute_paths() -> None:
    with pytest.raises(ValueError):
        BindMount("relative", "/target")


def test_the_mounts_are_bind_mounts() -> None:
    with pytest.raises(ValueError):
        IsolationProfile(
            namespaces=NamespaceSet(mount=True),
            mounts=cast("Any", ("/usr",)),
        )


def test_the_namespaces_asked_are_named_one_by_one() -> None:
    assert NamespaceSet().asked() == ()
    assert NamespaceSet(mount=True, pid=True).asked() == ("mount", "pid")


# --- The backend builds the command from the profile -----------------------


def test_an_empty_profile_is_bwrap_with_the_command(sandbox: Bubblewrap) -> None:
    argv = sandbox.command(IsolationProfile(), ["/bin/true"])
    assert argv[0] == sandbox.executable
    assert argv[-2:] == ["--", "/bin/true"]


def test_a_flag_the_binary_does_not_have_is_refused(
    sandbox: Bubblewrap, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A flag this bwrap does not support is a refusal, not a silently
    # dropped capability: the binary's options are what the build is
    # checked against, and a profile that needs one it lacks never starts.
    monkeypatch.setattr(sandbox, "supported_flags", lambda: set())
    with pytest.raises(NotIsolatable):
        sandbox.command(
            IsolationProfile(proc=True, namespaces=NamespaceSet(mount=True)), ["/bin/true"]
        )


def test_a_missing_executable_is_not_an_isolation_backend() -> None:
    with pytest.raises(NotIsolatable):
        Bubblewrap("/does/not/exist/bwrap")


# --- The capability report is measured, and the limits are not one --------


def test_the_capability_report_is_the_binarys_own_answer(sandbox: Bubblewrap) -> None:
    report = sandbox.capabilities()
    assert report.version.startswith("bubblewrap"), report.version
    # The flags are the options the installed binary really prints, and the
    # ones this backend builds with are among them.
    assert {"--unshare-pid", "--unshare-net", "--proc", "--dev", "--ro-bind"} <= report.flags
    assert report.supports("--proc", "--ro-bind")
    assert not report.supports("--no-such-option-of-bwrap")


def test_the_limits_are_reported_apart_from_the_flags(sandbox: Bubblewrap) -> None:
    report = sandbox.capabilities()
    assert report.limits == sandbox.limits()
    assert report.limits
    # A limit is a promise that is not kept, and never an option of the
    # binary: the two halves of the report are not the same kind of fact.
    assert not any(limit.startswith("--") for limit in report.limits)


# --- The backend's own baseline, measured ----------------------------------


def test_bubblewrap_sandboxes_with_its_own_user_and_mount_namespace(
    sandbox: Bubblewrap, python: str
) -> None:
    """The privilege model of the backend, and not something a profile asked.

    On an unprivileged host Bubblewrap must create a user namespace to be
    allowed to create the others, and its sandbox root is always a mount
    namespace. That baseline is reported rather than hidden: the profile's
    `user_namespace` asks for an EXPLICIT one, and it never promises that no
    user namespace is entered. The four optional namespaces are the ones the
    profile controls, and they are the host's here.
    """
    host = _host()
    seen = _seen(_inside(sandbox, python, NS_PROBE, _profile(NamespaceSet(mount=True), proc=True)))
    assert seen["mnt"] != host["mnt"]
    if os.geteuid() != 0:
        # An unprivileged caller cannot make a mount namespace directly, so
        # bwrap makes a user namespace for it. A root caller may not need one,
        # and the backend does not promise one it did not need.
        assert seen["user"] != host["user"], (seen, host)
    for name in OPTIONAL:
        assert seen[name] == host[name], (name, seen, host)


def test_the_caller_keeps_its_id_when_no_mapping_is_asked(sandbox: Bubblewrap, python: str) -> None:
    code = _code(
        """
        import os
        print(os.getuid(), os.getgid())
        """
    )
    out = _inside(sandbox, python, code, _profile(NamespaceSet(mount=True), proc=True))
    assert out == f"{os.getuid()} {os.getgid()}"


@pytest.mark.parametrize(
    ("field", "namespace"),
    [("pid", "pid"), ("network", "net"), ("ipc", "ipc"), ("uts", "uts")],
)
def test_each_optional_namespace_is_independent(
    sandbox: Bubblewrap, python: str, field: str, namespace: str
) -> None:
    """A profile enters exactly the namespaces it names, and no others.

    The measurement is the INODE of every namespace: a layer enabled behind
    the caller's back is a second changed inode, and a layer that was asked
    for and did not happen is a missing one.
    """
    host = _host()
    profile = _profile(
        NamespaceSet(mount=True, **{field: True}),  # type: ignore[arg-type]
        proc=True,
    )
    seen = _seen(_inside(sandbox, python, NS_PROBE, profile))
    assert seen[namespace] != host[namespace], (namespace, seen, host)
    for other in OPTIONAL:
        if other != namespace:
            assert seen[other] == host[other], (other, seen, host)


def test_the_uts_namespace_carries_the_requested_hostname(sandbox: Bubblewrap, python: str) -> None:
    before = socket.gethostname()
    profile = _profile(NamespaceSet(mount=True, uts=True), hostname="proof-ns")
    out = _inside(sandbox, python, "import socket; print(socket.gethostname())", profile)
    assert out == "proof-ns"
    assert socket.gethostname() == before


# --- The PID namespace: two numbers, and the host uses its own -------------


PID_PROBE = _code(
    """
    import json, os
    print(json.dumps({
        'pid': os.getpid(),
        'ppid': os.getppid(),
        'ns': os.readlink('/proc/self/ns/pid'),
        'entries': sorted(int(e) for e in os.listdir('/proc') if e.isdigit()),
        'nspid': [line.strip() for line in open('/proc/self/status')
                  if line.startswith('NSpid')],
    }))
    """
)


def test_the_pid_namespace_has_local_pids_and_its_own_procfs(
    sandbox: Bubblewrap, python: str
) -> None:
    profile = _profile(NamespaceSet(mount=True, pid=True), proc=True)
    argv = sandbox.command(profile, [python, "-c", PID_PROBE])
    child = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        out, err = child.communicate(timeout=60)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
    assert child.returncode == 0, err
    seen = json.loads(out)
    host_pid = child.pid
    # The number inside is the namespace's, and it is not the host's.
    assert seen["pid"] != host_pid, (seen, host_pid)
    assert seen["pid"] > 1, seen
    # bwrap installs a reaper as pid 1, so the workload is not pid 1.
    assert seen["ppid"] == 1, seen
    # The procfs is the namespace's own: a handful of processes, not the
    # host's hundreds, and the host pid is not among them.
    assert 1 in seen["entries"], seen
    assert seen["pid"] in seen["entries"], seen
    assert host_pid not in seen["entries"], seen
    assert len(seen["entries"]) < 10, seen
    # The NSpid chain ends with the local pid, and the host number is not
    # in it at all - the two namespaces do not share a numbering.
    assert seen["nspid"], seen
    assert seen["nspid"][0].split()[-1] == str(seen["pid"]), seen
    # The local number names SOMEBODY ELSE on the host: the proc entry that
    # has that number is not in the namespace of the workload. (The bwrap
    # process itself is gone by now - it was reaped by communicate - so it
    # is not asked about here.)
    try:
        host_view = os.readlink(f"/proc/{seen['pid']}/ns/pid")
    except OSError:
        host_view = None
    assert host_view != seen["ns"], (seen, host_view)


def test_the_host_side_ownership_cleans_up_across_a_pid_namespace(
    sandbox: Bubblewrap, python: str, tmp_path: Path
) -> None:
    """The stop is the host's, and it reaches the workload of the namespace.

    The workload of a PID namespace has a local pid that is not a host pid,
    so it is never what the cleanup signals. What it signals is the bwrap
    process this package owns, and the group it leads - and that has to be
    enough to leave nothing of the workload behind.
    """
    token = f"poc-{os.getpid()}-{time.monotonic_ns()}"
    marker = tmp_path / "ran"
    code = _code(
        """
        import os, pathlib, sys, time
        pathlib.Path(sys.argv[1]).write_text(str(os.getpid()))
        time.sleep(60)
        """
    )
    profile = _profile(
        NamespaceSet(mount=True, pid=True),
        mounts=(*BASE_MOUNTS, BindMount(str(tmp_path), "/work", read_only=False)),
        proc=True,
    )
    argv = sandbox.command(profile, [python, "-c", code, "/work/ran", token])
    started = time.monotonic()
    result = run(CommandSpec(argv[0], argv[1:]), _policy(timeout=2.0))
    elapsed = time.monotonic() - started
    assert isinstance(result.outcome, TimedOut), result
    assert result.left_running is None, result
    assert marker.exists(), "the workload never started"
    # Nothing of the workload survives, and the check is the host's: the
    # token is in its command line, and no host process carries it.
    assert _processes_with(token) == []
    # The answer is bounded: the deadline plus the cleanup's own bound.
    assert elapsed < 2.0 + BUDGETS.cleanup_upper_bound(1.0) + 2.0, elapsed


# --- The mount namespace: what a mount is, and what it is not --------------


def test_a_read_only_bind_cannot_be_written(
    sandbox: Bubblewrap, python: str, tmp_path: Path
) -> None:
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "file").write_text("x")
    profile = _profile(
        NamespaceSet(mount=True), mounts=(*BASE_MOUNTS, BindMount(str(tree), "/tree"))
    )
    code = _code(
        """
        import errno
        try:
            open('/tree/new', 'w')
        except OSError as exc:
            print(errno.errorcode.get(exc.errno))
        """
    )
    # EROFS is the proof of a read-only mount; any other errno is not.
    assert _inside(sandbox, python, code, profile) == "EROFS"


def test_a_read_write_bind_is_writable(sandbox: Bubblewrap, python: str, tmp_path: Path) -> None:
    tree = tmp_path / "tree"
    tree.mkdir()
    profile = _profile(
        NamespaceSet(mount=True),
        mounts=(*BASE_MOUNTS, BindMount(str(tree), "/tree", read_only=False)),
    )
    out = _inside(sandbox, python, "open('/tree/made', 'w').write('x'); print('ok')", profile)
    assert out == "ok"
    assert (tree / "made").read_text() == "x"


def test_a_mount_namespace_with_no_tree_is_read_only(sandbox: Bubblewrap, python: str) -> None:
    """An empty mount tree is the caller's root, READ-ONLY.

    A writable bind of the host's root is never made behind the caller's
    back: a profile that wants a writable mount asks for one.
    """
    code = _code(
        """
        import errno
        print('root' if open('/etc/passwd').read(1) else 'empty')
        try:
            open('/tmp/.poc-write', 'w')
        except OSError as exc:
            print(errno.errorcode.get(exc.errno))
        """
    )
    out = _inside(sandbox, python, code, _profile(NamespaceSet(mount=True), mounts=()))
    assert out.splitlines() == ["root", "EROFS"]


def test_a_mount_inside_does_not_propagate_to_the_host(
    sandbox: Bubblewrap, python: str, tmp_path: Path
) -> None:
    tree = tmp_path / "tree"
    tree.mkdir()
    profile = _profile(
        NamespaceSet(mount=True),
        mounts=(*BASE_MOUNTS, BindMount(str(tree), "/tree", read_only=False)),
        proc=True,
    )
    code = _code(
        """
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        line = [l for l in open('/proc/self/mountinfo') if l.split()[4] == '/'][0]
        fields = line.split()[5].split(',')
        print('shared', [f for f in fields if f.startswith(('shared:', 'master:'))])
        answer = libc.mount(b'tmpfs', b'/tree', b'tmpfs', 0, None)
        print('mounted' if answer == 0 else 'refused:' + str(ctypes.get_errno()))
        """
    )
    out = _inside(sandbox, python, code, profile).splitlines()
    # The root of the sandbox is not shared: a mount in it has nowhere to
    # propagate to.
    assert out[0] == "shared []", out
    # The mount either happened inside or was refused inside - both are
    # answers, and neither may reach the host.
    assert out[1] == "mounted" or out[1].startswith("refused:"), out
    assert not os.path.ismount(tree), "the mount of the sandbox propagated to the host"
    assert not any(str(tree) in line for line in _mountinfo())


def test_a_symlink_resolves_against_the_sandbox_tree(
    sandbox: Bubblewrap, python: str, tmp_path: Path
) -> None:
    tree = tmp_path / "tree"
    (tree / "relative").mkdir(parents=True)
    (tree / "relative" / "file").write_text("inside")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "file").write_text("outside")
    (tree / "escape").symlink_to(outside)
    (tree / "link").symlink_to("relative")
    profile = _profile(
        NamespaceSet(mount=True),
        mounts=(*BASE_MOUNTS, BindMount(str(tree), "/tree")),
    )
    code = _code(
        """
        import errno
        print('relative:', open('/tree/link/file').read())
        try:
            open('/tree/escape/file')
        except OSError as exc:
            print('escape:', errno.errorcode.get(exc.errno))
        """
    )
    out = _inside(sandbox, python, code, profile).splitlines()
    assert out[0] == "relative: inside", out
    # The absolute target exists on the HOST and not in the sandbox: the
    # link is resolved against the tree the process sees.
    assert out[1] == "escape: ENOENT", out


def test_a_fresh_dev_is_mounted(sandbox: Bubblewrap, python: str) -> None:
    host_device = os.stat("/dev").st_dev
    profile = _profile(NamespaceSet(mount=True), dev=True)
    code = _code(
        """
        import os
        print(os.stat('/dev').st_dev)
        print(os.path.exists('/dev/null'))
        """
    )
    out = _inside(sandbox, python, code, profile).splitlines()
    # The filesystem a path lives on, and not the inode: two filesystems
    # may hand out the same inode number.
    assert int(out[0]) != host_device, out
    assert out[1] == "True", out


# --- The network namespace is not a network policy ------------------------


NET_PROBE = _code(
    """
    import errno, json, os, socket
    answer = {'namespace': os.readlink('/proc/self/ns/net')}
    sock = socket.socket()
    sock.settimeout(2)
    try:
        sock.connect(('192.0.2.1', 80))
    except OSError as exc:
        answer['connect'] = errno.errorcode.get(exc.errno)
    else:
        answer['connect'] = 'connected'
    answer['interfaces'] = socket.if_nameindex()
    answer['routes'] = [line for line in open('/proc/net/route').read().splitlines()[1:]
                       if line.strip()]
    print(json.dumps(answer))
    """
)


def test_an_empty_network_namespace_has_no_route(sandbox: Bubblewrap, python: str) -> None:
    """The namespace is empty, and an empty namespace is not a deny policy.

    What is measured is what it IS: one loopback and no route, so egress
    fails for want of a route. The boundary is the next test - the namespace
    cannot be left.
    """
    host = _host()
    out = _inside(
        sandbox,
        python,
        NET_PROBE,
        _profile(NamespaceSet(mount=True, network=True), proc=True),
    )
    seen = json.loads(out)
    assert seen["namespace"] != host["net"], seen
    assert [name for _index, name in seen["interfaces"]] == ["lo"], seen
    assert seen["routes"] == [], seen
    assert seen["connect"] in ("ENETUNREACH", "EHOSTUNREACH", "ENETDOWN"), seen


def test_the_host_network_namespace_cannot_be_rejoined(sandbox: Bubblewrap, python: str) -> None:
    host_net = os.open("/proc/self/ns/net", os.O_RDONLY)
    try:
        code = _code(
            """
            import errno, os, sys
            try:
                os.setns(int(sys.argv[1]), 0)
            except OSError as exc:
                print(errno.errorcode.get(exc.errno))
            else:
                print('joined')
            """
        )
        done = _run(
            sandbox.command(
                _profile(NamespaceSet(mount=True, network=True)),
                [python, "-c", code, str(host_net)],
            ),
            fds=(host_net,),
        )
    finally:
        os.close(host_net)
    assert done.returncode == 0, done.stderr
    # An empty network namespace that can be left is not a boundary: the
    # kernel refuses the join, and the errno is its own.
    assert done.stdout.strip() == "EPERM", done


# --- The user namespace: a mapping, not host root -------------------------


def test_the_explicit_user_namespace_maps_the_caller(
    sandbox: Bubblewrap, python: str, tmp_path: Path
) -> None:
    tree = tmp_path / "tree"
    tree.mkdir()
    profile = _profile(
        NamespaceSet(mount=True),
        user_namespace=True,
        uid=0,
        gid=0,
        mounts=(*BASE_MOUNTS, BindMount(str(tree), "/tree", read_only=False)),
        proc=True,
    )
    code = _code(
        """
        import os
        print(os.getuid(), os.getgid())
        print(open('/proc/self/setgroups').read().strip())
        print(open('/proc/self/uid_map').read().strip())
        print(open('/proc/self/gid_map').read().strip())
        open('/tree/made', 'w').write('x')
        """
    )
    lines = _inside(sandbox, python, code, profile).splitlines()
    assert lines[0] == "0 0", lines
    if os.geteuid() != 0:
        # The kernel refuses an unprivileged gid map while setgroups is
        # still allowed, so the order is a requirement and not a habit.
        assert lines[1] == "deny", lines
    uid_map = lines[2].split()
    gid_map = lines[3].split()
    # The mapping is complete before the workload runs - it just ran and
    # wrote a file - and the inner 0 is the caller's id, not the host root.
    assert int(uid_map[0]) == 0 and int(uid_map[1]) == os.getuid(), lines
    assert int(uid_map[2]) >= 1, lines
    assert int(gid_map[0]) == 0 and int(gid_map[1]) == os.getgid(), lines
    assert int(gid_map[2]) >= 1, lines
    # What the HOST sees of a file the inner uid 0 made.
    made = tree / "made"
    assert made.stat().st_uid == os.getuid()
    assert made.stat().st_gid == os.getgid()


def test_uid_zero_inside_is_not_host_root(sandbox: Bubblewrap, python: str) -> None:
    shadow = Path("/etc/shadow")
    if not shadow.exists():
        pytest.skip("this host has no /etc/shadow")
    try:
        shadow.open("rb").read(1)
    except PermissionError:
        pass
    else:
        pytest.skip("the caller may read /etc/shadow: the check proves nothing here")
    profile = _profile(
        NamespaceSet(mount=True),
        user_namespace=True,
        uid=0,
        gid=0,
        mounts=(*BASE_MOUNTS, BindMount("/etc", "/etc")),
        proc=True,
    )
    code = _code(
        """
        import os
        try:
            open('/etc/shadow', 'rb').read(1)
        except OSError as exc:
            print(os.getuid(), exc.errno)
        else:
            print(os.getuid(), 'readable')
        """
    )
    out = _inside(sandbox, python, code, profile).split()
    assert out[0] == "0", out
    # The inner root has the host rights of the id it is mapped to.
    assert out[1] == str(errno.EACCES), out


# --- Seccomp: installed, or the launch does not happen ---------------------


def test_a_deny_filter_really_denies_the_syscall(
    sandbox: Bubblewrap, python: str, seccomp_library: None
) -> None:
    probe = _code(
        """
        import ctypes, errno
        libc = ctypes.CDLL(None, use_errno=True)
        libc.mount(b'none', b'/mnt', b'tmpfs', 0, None)
        print(errno.errorcode.get(ctypes.get_errno()))
        """
    )
    # Without the filter the mount fails for its own reason (the target
    # does not exist), and with it the failure is EPERM.
    plain = _profile(NamespaceSet(mount=True), proc=True)
    control = _inside(sandbox, python, probe, plain)
    assert control != "EPERM", control

    fd = seccomp.compile_to_fd(seccomp.SeccompProfile(default=seccomp.ALLOW, deny=("mount",)))
    try:
        filtered = _profile(NamespaceSet(mount=True), proc=True, seccomp_fd=fd)
        out = _inside(sandbox, python, probe, filtered, fds=(fd,))
    finally:
        os.close(fd)
    assert out == "EPERM", out


def test_the_filter_is_installed_with_no_new_privs(
    sandbox: Bubblewrap, python: str, seccomp_library: None
) -> None:
    fd = seccomp.compile_to_fd(seccomp.SeccompProfile(default=seccomp.ALLOW))
    try:
        profile = _profile(NamespaceSet(mount=True), proc=True, seccomp_fd=fd)
        code = _code(
            """
            for line in open('/proc/self/status'):
                if line.startswith(('Seccomp:', 'NoNewPrivs:')):
                    print(line.split(':')[0], line.split()[1])
            """
        )
        lines = _inside(sandbox, python, code, profile, fds=(fd,)).splitlines()
    finally:
        os.close(fd)
    # Seccomp 2 is filter mode; NoNewPrivs is what the unprivileged filter
    # is installed under, and it is set before it.
    assert dict(line.split() for line in lines) == {"Seccomp": "2", "NoNewPrivs": "1"}, lines


def test_a_filter_descriptor_that_is_not_open_is_refused(sandbox: Bubblewrap, python: str) -> None:
    # A descriptor that is already closed could only fail inside bwrap: the
    # profile that names it is refused before anything is started.
    closed = os.open(os.devnull, os.O_RDONLY)
    os.close(closed)
    with pytest.raises(NotIsolatable):
        sandbox.command(
            _profile(NamespaceSet(mount=True), seccomp_fd=closed),
            [python, "-c", "pass"],
        )


def test_a_filter_that_is_not_passed_starts_no_workload(
    sandbox: Bubblewrap, python: str, tmp_path: Path, seccomp_library: None
) -> None:
    marker = tmp_path / "ran"
    fd = seccomp.compile_to_fd(seccomp.SeccompProfile(default=seccomp.ALLOW))
    try:
        profile = _profile(NamespaceSet(mount=True), seccomp_fd=fd)
        argv = sandbox.command(profile, [python, "-c", f"open({str(marker)!r}, 'w').write('x')"])
        # The descriptor is the caller's to pass: forgetting it fails the
        # launch, it does not run the workload without the filter.
        result = run(CommandSpec(argv[0], argv[1:]), _policy())
    finally:
        os.close(fd)
    assert result.returncode != 0, result
    assert result.left_running is None, result
    assert not marker.exists(), "the workload ran without the filter it was given"


def test_an_unknown_syscall_name_is_refused(seccomp_library: None) -> None:
    with pytest.raises(seccomp.SeccompUnavailable):
        seccomp.compile_to_fd(seccomp.SeccompProfile(deny=("not_a_real_syscall_xyz",)))


def test_the_default_action_is_validated() -> None:
    with pytest.raises(ValueError):
        seccomp.SeccompProfile(default=42)


def test_a_denied_syscall_is_a_name() -> None:
    with pytest.raises(ValueError):
        seccomp.SeccompProfile(deny=("mount\n",))


def test_a_profile_with_no_denied_syscall_is_an_allow_filter(seccomp_library: None) -> None:
    fd = seccomp.compile_to_fd(seccomp.SeccompProfile(default=seccomp.ALLOW))
    try:
        program = os.read(fd, 1 << 20)
    finally:
        os.close(fd)
    # A classic BPF program is a sequence of 8-byte instructions, and it
    # ends in a return: an allow filter is short but not empty.
    assert len(program) >= 8
    assert len(program) % 8 == 0


def test_the_filter_descriptor_is_seekable(seccomp_library: None) -> None:
    """The export cannot block on a bounded buffer: the file is seekable.

    A pipe holds only its buffer, and libseccomp writes the whole program in
    one go - a large profile would wait for a reader that only starts at
    launch. The descriptor is asked about, and not assumed.
    """
    fd = seccomp.compile_to_fd(seccomp.SeccompProfile(default=seccomp.ALLOW))
    try:
        assert os.lseek(fd, 0, os.SEEK_CUR) == 0
        size = os.lseek(fd, 0, os.SEEK_END)
        os.lseek(fd, 0, os.SEEK_SET)
        assert size >= 8
        assert len(os.read(fd, size)) == size
    finally:
        os.close(fd)


def test_the_descriptor_is_closed_when_the_filter_cannot_be_built(
    seccomp_library: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed export closes what it opened, and says why."""
    library = seccomp._library()

    def refuse(*_args: object) -> int:
        return -errno.EINVAL

    monkeypatch.setattr(library.lib, "seccomp_export_bpf", refuse)
    before = set(os.listdir("/proc/self/fd"))
    with pytest.raises(seccomp.SeccompUnavailable):
        seccomp.compile_to_fd(seccomp.SeccompProfile(default=seccomp.ALLOW))
    # No descriptor of the failed compile survives: the memfd it made is
    # closed on the way out.
    after = set(os.listdir("/proc/self/fd"))
    assert after <= before, (before, after)


def test_a_cancelled_sandbox_leaves_no_workload(
    sandbox: Bubblewrap, python: str, tmp_path: Path
) -> None:
    """The cancel flag is the existing lifecycle's, and it stops the sandbox.

    The workload is inside a PID namespace and its own process group is
    bwrap's; the flag is read by the same wait loop that reads it for a
    plain child, and the cleanup is the same one.
    """
    token = f"poc-cancel-{os.getpid()}-{time.monotonic_ns()}"
    marker = tmp_path / "ran"
    code = _code(
        """
        import pathlib, sys, time
        pathlib.Path(sys.argv[1]).write_text('ran')
        time.sleep(60)
        """
    )
    profile = _profile(
        NamespaceSet(mount=True, pid=True),
        mounts=(*BASE_MOUNTS, BindMount(str(tmp_path), "/work", read_only=False)),
        proc=True,
    )
    argv = sandbox.command(profile, [python, "-c", code, "/work/ran", token])
    flag = threading.Event()
    timer = threading.Timer(0.8, flag.set)
    timer.start()
    try:
        result = run(
            CommandSpec(argv[0], argv[1:]),
            _policy(timeout=30.0),
            cancelled=CancellationFlag(flag),
        )
    finally:
        timer.cancel()
    assert isinstance(result.outcome, Cancelled), result
    assert result.left_running is None, result
    assert marker.exists(), "the workload never started"
    assert _processes_with(token) == []


class CancellationFlag:
    """A `Cancellation` around an event - the protocol is one `is_set()`."""

    def __init__(self, event: threading.Event) -> None:
        self._event = event

    def is_set(self) -> bool:
        return self._event.is_set()


def test_the_workload_dies_with_its_supervisor(
    sandbox: Bubblewrap, python: str, tmp_path: Path
) -> None:
    """`--die-with-parent` is kept, and it is what covers a SIGKILLed supervisor.

    A supervisor that dies without a chance to clean up cannot signal
    anything. What is left is the kernel's own: bwrap dies with its parent,
    and the workload dies with bwrap - measured on a PID namespace too,
    where the workload is bwrap's grandchild and not even in the host's
    process group of a stranger.
    """
    for namespaces, proc in (
        (NamespaceSet(mount=True), False),
        (NamespaceSet(mount=True, pid=True), True),
    ):
        token = f"poc-dwp-{os.getpid()}-{time.monotonic_ns()}"
        name = f"ran-{len(token)}-{int(proc)}"
        marker = tmp_path / name
        code = _code(
            """
            import pathlib, sys, time
            pathlib.Path(sys.argv[1]).write_text('ran')
            time.sleep(60)
            """
        )
        profile = _profile(
            namespaces,
            mounts=(*BASE_MOUNTS, BindMount(str(tmp_path), "/work", read_only=False)),
            proc=proc,
        )
        argv = sandbox.command(profile, [python, "-c", code, f"/work/{name}", token])
        child = subprocess.Popen(argv, start_new_session=True)
        try:
            deadline = time.monotonic() + 10
            while not marker.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert marker.exists(), "the workload never started"
            # The supervisor is killed without a signal it could handle.
            os.kill(child.pid, 9)
            child.wait(timeout=10)
            deadline = time.monotonic() + 5
            while _processes_with(token) and time.monotonic() < deadline:
                time.sleep(0.01)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
        assert _processes_with(token) == [], namespaces


def test_a_seccomp_descriptor_is_closed_by_the_caller_on_success_and_failure(
    sandbox: Bubblewrap, python: str, seccomp_library: None
) -> None:
    """The descriptor is the caller's, and it is closed on both paths.

    The backend only passes it; the `finally` around the run is what closes
    it, and the test is that the descriptor is gone afterwards - after a run
    that succeeded and after one that failed.
    """
    fd = seccomp.compile_to_fd(seccomp.SeccompProfile(default=seccomp.ALLOW))
    try:
        profile = _profile(NamespaceSet(mount=True), seccomp_fd=fd)
        argv = sandbox.command(profile, [python, "-c", "print('filtered')"])
        result = run(CommandSpec(argv[0], argv[1:], pass_fds=(fd,)), _policy())
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == b"filtered"
    finally:
        os.close(fd)
    with pytest.raises(OSError):
        os.fstat(fd)

    fd = seccomp.compile_to_fd(seccomp.SeccompProfile(default=seccomp.ALLOW))
    try:
        profile = _profile(NamespaceSet(mount=True), seccomp_fd=fd)
        # The mount source does not exist: bwrap fails after the launch.
        broken = IsolationProfile(
            namespaces=NamespaceSet(mount=True),
            mounts=(BindMount("/does/not/exist", "/x"),),
            seccomp=fd,
        )
        argv = sandbox.command(broken, [python, "-c", "print('never')"])
        result = run(CommandSpec(argv[0], argv[1:], pass_fds=(fd,)), _policy())
        assert result.returncode != 0, result
    finally:
        os.close(fd)
    with pytest.raises(OSError):
        os.fstat(fd)


def test_a_seccomp_filter_is_installed_through_the_lifecycle(
    sandbox: Bubblewrap, python: str, seccomp_library: None
) -> None:
    probe = _code(
        """
        import ctypes, errno
        libc = ctypes.CDLL(None, use_errno=True)
        libc.mount(b'none', b'/mnt', b'tmpfs', 0, None)
        print(errno.errorcode.get(ctypes.get_errno()))
        """
    )
    fd = seccomp.compile_to_fd(seccomp.SeccompProfile(default=seccomp.ALLOW, deny=("mount",)))
    try:
        profile = _profile(NamespaceSet(mount=True), proc=True, seccomp_fd=fd)
        argv = sandbox.command(profile, [python, "-c", probe])
        result = run(CommandSpec(argv[0], argv[1:], pass_fds=(fd,)), _policy())
    finally:
        os.close(fd)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == b"EPERM"


# --- The LSM is a separate boundary ----------------------------------------


def _label() -> str | None:
    try:
        return Path("/proc/self/attr/current").read_text().strip()
    except OSError:
        return None


def test_the_lsm_label_is_carried_not_changed(sandbox: Bubblewrap, python: str) -> None:
    host = _label()
    profile = _profile(
        NamespaceSet(mount=True, pid=True, network=True, ipc=True, uts=True),
        proc=True,
    )
    code = _code(
        """
        import pathlib
        try:
            print(pathlib.Path('/proc/self/attr/current').read_text().strip())
        except OSError:
            print('none')
        """
    )
    out = _inside(sandbox, python, code, profile)
    assert out == (host if host is not None else "none")


# --- The backend through the lifecycle -------------------------------------


def test_an_isolated_command_runs_through_the_lifecycle(sandbox: Bubblewrap, python: str) -> None:
    profile = _profile(NamespaceSet(mount=True), proc=True)
    argv = sandbox.command(profile, [python, "-c", "print('captured')"])
    result = run(CommandSpec(argv[0], argv[1:]), _policy())
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == b"captured"


def test_a_profile_that_cannot_be_applied_starts_no_workload(
    sandbox: Bubblewrap, python: str, tmp_path: Path
) -> None:
    marker = tmp_path / "ran"
    # A mount whose source does not exist: bwrap refuses at once, and the
    # workload never runs. There is no partial application to hide - the
    # command that would have run is not run at all.
    profile = _profile(NamespaceSet(mount=True), mounts=(BindMount("/does/not/exist", "/x"),))
    argv = sandbox.command(profile, [python, "-c", f"open({str(marker)!r}, 'w').write('x')"])
    result = run(CommandSpec(argv[0], argv[1:]), _policy())
    # bwrap is the child, and it failed: the run ended with its own status,
    # nothing was left running, and the workload never touched the marker.
    assert result.returncode != 0, result
    assert result.left_running is None, result
    assert b"bwrap:" in result.stderr, result.stderr
    assert not marker.exists(), "the workload ran under a profile that was not applied"
