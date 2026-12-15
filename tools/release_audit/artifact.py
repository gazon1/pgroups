"""The artifact: the wheel, its version and its digest.

THE ARTIFACT IS THE TRUTH: the version is read out of the metadata of the
wheel and the digest is computed out of its bytes. A version that is
written somewhere else is a claim, and a claim is compared with the
artifact and never the other way round.

THE ARTIFACT THAT IS TESTED IS THE ARTIFACT THAT IS REPORTED: both facts
come out of ONE file, and a check that reports the digest of a wheel it
did not test is a lie with a sha256 in it.
"""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
import zlib
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

WHEEL_NAME = re.compile(r"^(?P<name>[^-]+)-(?P<version>[^-]+)-")
# The RECORD of a wheel holds the checksums of the files of ONE build, and
# two builds of one source differ there. It is the one member that is not
# compared.
RECORD = re.compile(r"^.*\.dist-info/RECORD$")

# The file type and permission bits that affect installation. Timestamps and
# compression choices are not part of the installed artifact.
_MODE_MASK = 0o177777


class ArtifactError(Exception):
    """The artifact is not an artifact of this package."""


@contextmanager
def _archive(data: bytes, label: str) -> Generator[zipfile.ZipFile, None, None]:
    """The archive of that wheel, and every failure of it as one error.

    A WHEEL IS A ZIP, AND A DAMAGED ZIP IS AN ARTIFACT ERROR: the archive
    may be damaged as a whole, or one of its members may be compressed in
    a way that Python does not read, or be encrypted, or hold data that
    does not decompress. Every one of those is a fact about the artifact,
    and every one of them is said as an ArtifactError and not as a trace
    of the reader.
    """
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as opened:
            yield opened
    except (zipfile.BadZipFile, zipfile.LargeZipFile) as error:
        raise ArtifactError(f"{label} is not a wheel: {error}") from error
    except NotImplementedError as error:
        raise ArtifactError(f"{label} holds a compressed member that is not supported") from error
    except RuntimeError as error:
        raise ArtifactError(f"{label} holds a member that cannot be read: {error}") from error
    except zlib.error as error:
        raise ArtifactError(f"{label} holds a member whose data is damaged: {error}") from error
    except EOFError as error:
        raise ArtifactError(f"{label} holds a member whose data is truncated: {error}") from error
    except (KeyError, OSError) as error:
        raise ArtifactError(f"{label} holds a member that cannot be read: {error}") from error


@dataclass(frozen=True)
class Artifact:
    """One wheel, and the two facts that are read out of it."""

    path: Path
    name: str
    version: str
    sha256: str

    def describe(self) -> str:
        """The facts of the artifact, in one line."""
        return f"{self.name} {self.version} sha256={self.sha256}"


def wheel_name(package: str, version: str) -> str:
    """The file name of the wheel of that package and version."""
    return f"{package.replace('-', '_')}-{version}-py3-none-any.whl"


def release_url(repository: str, package: str, version: str) -> str:
    """The URL of the released wheel of that package and version."""
    return (
        f"https://github.com/{repository}/releases/download/v{version}/"
        f"{wheel_name(package, version)}"
    )


def describe(path: Path) -> Artifact:
    """The version and the digest of that wheel, read out of the wheel."""
    source = Path(path)
    if not source.is_file():
        raise ArtifactError(f"there is no artifact at {source}")
    try:
        data = source.read_bytes()
    except OSError as error:
        raise ArtifactError(f"the artifact at {source} could not be read: {error}") from error
    name, version = read_metadata(data, str(source))
    return Artifact(
        path=source,
        name=name,
        version=version,
        sha256=hashlib.sha256(data).hexdigest(),
    )


def read_metadata(data: bytes, label: str) -> tuple[str, str]:
    """The name and the version that the metadata of that wheel states."""
    with _archive(data, label) as archive:
        metadata = [name for name in archive.namelist() if name.endswith(".dist-info/METADATA")]
        if len(metadata) != 1:
            raise ArtifactError(f"{label} holds {len(metadata)} metadata files")
        raw = archive.read(metadata[0])
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ArtifactError(f"{label} holds metadata that is not UTF-8: {error}") from error
    name = ""
    version = ""
    for line in text.splitlines():
        if not line.strip():
            break
        key, _, value = line.partition(":")
        if key == "Name":
            name = value.strip()
        elif key == "Version":
            version = value.strip()
    if not name or not version:
        raise ArtifactError(f"{label} does not name itself and its version")
    return name, version


def _member_mode(info: zipfile.ZipInfo) -> str:
    """The installation-relevant file mode of a wheel member.

    A script that is executable and a script that is not executable install
    differently. Timestamps and compression are not part of that fact.
    """
    mode = info.external_attr >> 16
    if mode:
        return format(mode & _MODE_MASK, "o")
    # No Unix mode recorded: keep only the file/dir distinction.
    return "dir" if info.is_dir() else "file"


def code(data: bytes, label: str) -> dict[str, tuple[str, str]]:
    """Every member of that wheel, its install-relevant mode and its content.

    THE INSTALL METADATA IS PART OF THE ARTIFACT: two wheels that carry
    the same code and a different METADATA, a different WHEEL or a
    different entry_points.txt are two artifacts, and the second one
    installs differently. The permissions of a member matter too: an
    executable script and a non-executable one do not install the same.

    A DUPLICATE NAME IS NOT AN ARTIFACT: a ZIP that names the same member
    twice is ambiguous, and it is refused instead of being collapsed into
    one answer.

    ONLY THE RECORD IS LEFT OUT: it holds the checksums of the files of
    one build, and two builds of one source differ there.
    """
    with _archive(data, label) as archive:
        members: dict[str, tuple[str, str]] = {}
        seen: set[str] = set()
        for info in archive.infolist():
            name = info.filename
            if name in seen:
                raise ArtifactError(f"{label} names {name!r} more than once")
            seen.add(name)
            if RECORD.match(name):
                continue
            members[name] = (_member_mode(info), hashlib.sha256(archive.read(name)).hexdigest())
        return members


def differences(
    artifact: Artifact,
    expected_version: str | None = None,
    expected_sha256: str | None = None,
) -> list[str]:
    """What the artifact says and what was expected of it, told apart."""
    found = []
    if expected_version is not None and artifact.version != expected_version:
        found.append(f"the version is {artifact.version} and not {expected_version}")
    if expected_sha256 is not None and artifact.sha256 != expected_sha256:
        found.append(f"the digest is {artifact.sha256} and not {expected_sha256}")
    return found
