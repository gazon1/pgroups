"""Small Linux interfaces used by the namespace experiment.

This module is deliberately a collection of direct kernel operations, not an
isolation model. Profiles live in `layers.py`, capability detection in
`host.py`, and contract checks in the test suite.
"""

from __future__ import annotations

import ctypes
import os
import socket
import struct
import subprocess
from pathlib import Path

from host import libc

MS_BIND = 4096
MS_REMOUNT = 32
MS_RDONLY = 1
MS_REC = 16384
MS_PRIVATE = 1 << 18

IFF_UP = 0x1
IFF_LOOPBACK = 0x8


def mount(
    source: str | None, target: str, fstype: str | None, flags: int, data: str | None = None
) -> None:
    """mount(2), with the errno raised as an OSError."""

    handle = libc()
    result = handle.mount(
        source.encode() if source else None,
        target.encode(),
        fstype.encode() if fstype else None,
        flags,
        data.encode() if data else None,
    )
    if result != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def make_root_private() -> None:
    """Make the mount namespace's root private, recursively."""

    mount(None, "/", None, MS_REC | MS_PRIVATE)


def mountinfo() -> list[dict]:
    """The mount table of this process, parsed enough to read propagation.

    A mount table that cannot be READ is an error of the measurement and
    not an empty table: the empty list means a table that was read and that
    had no matching row.  The errno of the failure is kept, so that the
    caller can tell a host that refuses the read from an empty table.
    """

    rows: list[dict] = []
    lines = Path("/proc/self/mountinfo").read_text().splitlines()
    for line in lines:
        left, _, right = line.partition(" - ")
        fields = left.split()
        if len(fields) < 6:
            continue
        optional = fields[6:]
        propagation = [
            field
            for field in optional
            if field.split(":")[0] in ("shared", "master", "propagate_from", "unbindable")
        ]
        rows.append(
            {
                "mount_point": fields[4],
                "propagation": propagation,
                "fstype": right.split()[0] if right else "",
                "options": fields[5],
            }
        )
    return rows


def sethostname(name: str) -> None:
    handle = libc()
    if handle.sethostname(name.encode(), len(name)) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


IPC_CREAT = 0o1000
IPC_EXCL = 0o2000
IPC_RMID = 0


def shmget(key: int = 0, size: int = 4096, flags: int = IPC_CREAT | 0o600) -> int:
    """Create a System V shared memory segment in this IPC namespace."""

    handle = libc()
    handle.shmget.argtypes = [ctypes.c_int, ctypes.c_size_t, ctypes.c_int]
    handle.shmget.restype = ctypes.c_int
    identifier = handle.shmget(key, size, flags)
    if identifier < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return identifier


def shm_remove(identifier: int) -> None:
    """Remove a System V shared memory segment in this IPC namespace."""

    handle = libc()
    handle.shmctl.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
    handle.shmctl.restype = ctypes.c_int
    if handle.shmctl(identifier, IPC_RMID, None) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def sysvipc(kind: str = "shm") -> list[str]:
    try:
        lines = Path(f"/proc/sysvipc/{kind}").read_text().splitlines()
    except OSError:
        return []
    return lines[1:] if lines else []


def _lo_flags() -> int:
    import fcntl

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        request = struct.pack("16sH", b"lo", 0) + b"\x00" * 22
        answer = fcntl.ioctl(sock, 0x8913, request)  # SIOCGIFFLAGS
        return struct.unpack("16sH", answer[:18])[1]
    finally:
        sock.close()


def set_lo_up() -> dict:
    """Bring the loopback interface up and report the effective flags."""

    import fcntl

    flags_before = _lo_flags()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        request = struct.pack("16sH", b"lo", flags_before | IFF_UP) + b"\x00" * 22
        try:
            fcntl.ioctl(sock, 0x8914, request)  # SIOCSIFFLAGS
        except OSError as exc:
            return {"before": flags_before, "up": False, "errno": exc.errno, "error": exc.strerror}
        after = _lo_flags()
        return {"before": flags_before, "after": after, "up": bool(after & IFF_UP)}
    finally:
        sock.close()


def egress_probe(address: tuple[str, int] = ("192.0.2.1", 53)) -> dict:
    """Ask the routing table about a documentation-only address."""

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(address)
        return {"connected": True, "address": list(address)}
    except OSError as exc:
        return {
            "connected": False,
            "address": list(address),
            "errno": exc.errno,
            "error": exc.strerror,
        }
    finally:
        sock.close()


def loopback_probe() -> dict:
    """Whether loopback carries traffic, measured with a local listener."""

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        address = server.getsockname()
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            client.settimeout(10)
            client.connect(address)
            return {"connected": True, "address": list(address)}
        except OSError as exc:
            return {
                "connected": False,
                "address": list(address),
                "errno": exc.errno,
                "error": exc.strerror,
            }
        finally:
            client.close()
    finally:
        server.close()


def interfaces() -> list[str]:
    """The network interfaces of THIS process, as the socket layer names them."""

    try:
        return sorted(name for _index, name in socket.if_nameindex())
    except OSError:
        return []


def lsm_label() -> str:
    try:
        return Path("/proc/self/attr/current").read_text().strip()
    except OSError as exc:
        return f"<unreadable: {exc}>"


def remove_tree(path: Path, timeout: float = 10.0) -> str:
    """Remove a temporary tree with a deadline; return an error instead of hiding it."""

    if not path.exists():
        return ""
    try:
        done = subprocess.run(
            ["rm", "-rf", "--", str(path)],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"the temporary tree {path} was not removed: {exc}"
    if done.returncode != 0:
        return f"the temporary tree {path} was not removed: {done.stderr.strip()}"
    return ""
