"""The manifest: the ONE machine-readable snapshot of the compatibility.

WHAT THE MANIFEST HOLDS: the facts that cannot be discovered at runtime -
the identifiers of the consumers, the immutable commits they are audited
at, the releases they pin, the named suites and the evidence level of each.

WHAT THE MANIFEST DOES NOT HOLD: a hand-copied version, a hand-copied
digest, a hand-copied pin. Those are DERIVED from the metadata of the
package, from the artifact itself and from the metadata of a consumer, and
what is written here is the EXPECTATION of them.

THE MANIFEST IS REFUSED WHEN IT IS WRONG: a commit that is not a commit, a
digest that is not a digest, a suite of an evidence level that does not
exist, a privileged suite that does not say why it does not run. A manifest
that is wrong is a failure and not a shorter snapshot.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from release_audit.artifact import wheel_name

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "compatibility.toml"

# The evidence levels of a check. They are not interchangeable: a static
# inventory proves that a name is there, a parity test proves that a
# consumer answers the same as the library, and a privileged test proves
# something only a disposable host can prove.
EVIDENCE = ("static", "library", "consumer", "host")

# The status of a suite in the manifest: what the check does with it when
# the prerequisites are not there.
STATUSES = ("required", "skipped", "unavailable")

COMMIT = re.compile(r"^[0-9a-f]{40}$")
DIGEST = re.compile(r"^[0-9a-f]{64}$")
REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

# The identifiers of the manifest. They are the names of the CLI, the parts
# of the matrix of a workflow and the names of the suites, and a name that
# is not a name is a value that a workflow cannot carry safely.
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

# The version of a release: the numbers of the version, and nothing else.
VERSION = re.compile(r"^[0-9]+(?:\.[0-9A-Za-z]+)*$")

# The URL of a released artifact: the release of a repository on GitHub,
# and the wheel of that release under it. Another scheme, another host and
# another file are not the release of this snapshot.
RELEASE_URL = re.compile(
    r"^https://github\.com/(?P<repository>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/"
    r"releases/download/v(?P<version>[^/]+)/(?P<file>[^/]+)$"
)


class ManifestError(Exception):
    """The manifest is wrong."""


@dataclass(frozen=True)
class Release:
    """One release: the version, the artifact and the digest of it."""

    version: str
    url: str
    sha256: str


@dataclass(frozen=True)
class Consumer:
    """A consumer, the commit it is audited at and the release it pins."""

    name: str
    repository: str
    commit: str
    default_branch: str
    release: str


@dataclass(frozen=True)
class Suite:
    """A named suite, its paths and the evidence level it carries."""

    name: str
    evidence: str
    paths: tuple[str, ...]
    command: tuple[str, ...]
    consumer: str | None
    status: str
    reason: str

    @property
    def required(self) -> bool:
        """Whether the check must pass, and not merely be reported."""
        return self.status == "required"


@dataclass(frozen=True)
class Manifest:
    """The whole snapshot."""

    package: str
    releases: tuple[Release, ...]
    consumers: tuple[Consumer, ...]
    suites: tuple[Suite, ...]

    def release(self, version: str) -> Release:
        """The release of that version, and a failure when there is none."""
        for release in self.releases:
            if release.version == version:
                return release
        raise ManifestError(f"there is no release named {version}")

    def pin(self, consumer: Consumer) -> Release:
        """The release that consumer pins."""
        return self.release(consumer.release)

    def consumer(self, name: str) -> Consumer:
        """The consumer of that name, and a failure when there is none."""
        for consumer in self.consumers:
            if consumer.name == name:
                return consumer
        raise ManifestError(f"there is no consumer named {name}")

    def suites_of(self, consumer: str) -> tuple[Suite, ...]:
        """The suites that belong to that consumer."""
        return tuple(suite for suite in self.suites if suite.consumer == consumer)


def base_of(url: str) -> str:
    """The place an artifact URL lives in, and the failure when it names none."""
    base = url.split("/releases/")[0]
    if base == url:
        raise ManifestError(f"the artifact URL {url} names no release")
    return base


def _text(section: dict[str, object], key: str, place: str) -> str:
    value = section.get(key)
    if not isinstance(value, str) or not value:
        raise ManifestError(f"{place}: {key} is missing or is not a text")
    return value


def _release(raw: object, package: str) -> Release:
    place = "[[release]]"
    if not isinstance(raw, dict):
        raise ManifestError(f"{place} is not a table")
    release = Release(
        version=_text(raw, "version", place),
        url=_text(raw, "url", place),
        sha256=_text(raw, "sha256", place),
    )
    if not VERSION.fullmatch(release.version):
        raise ManifestError(f"{place}: the version is not a version: {release.version}")
    if not DIGEST.fullmatch(release.sha256):
        raise ManifestError(f"{place}: the digest is not a SHA-256: {release.sha256}")
    url = RELEASE_URL.fullmatch(release.url)
    if url is None:
        raise ManifestError(
            f"{place}: the artifact URL is not the URL of a release of a "
            f"repository on GitHub: {release.url}"
        )
    if url.group("version") != release.version:
        raise ManifestError(f"{place}: the artifact does not carry the version: {release.url}")
    if url.group("file") != wheel_name(package, release.version):
        raise ManifestError(
            f"{place}: the artifact is not the wheel of {package} {release.version}: {release.url}"
        )
    return release


def _consumer(raw: object) -> Consumer:
    place = "[[consumer]]"
    if not isinstance(raw, dict):
        raise ManifestError(f"{place} is not a table")
    consumer = Consumer(
        name=_text(raw, "name", place),
        repository=_text(raw, "repository", place),
        commit=_text(raw, "commit", place),
        default_branch=_text(raw, "default_branch", place),
        release=_text(raw, "release", place),
    )
    if not NAME.fullmatch(consumer.name):
        raise ManifestError(f"{place}: the name is not a name: {consumer.name}")
    if not REPOSITORY.fullmatch(consumer.repository):
        raise ManifestError(
            f"{consumer.name}: the repository is not owner/name: {consumer.repository}"
        )
    if not COMMIT.fullmatch(consumer.commit):
        raise ManifestError(
            f"{consumer.name}: the audited commit is not a commit: {consumer.commit}"
        )
    if not NAME.fullmatch(consumer.default_branch):
        raise ManifestError(f"{consumer.name}: the branch is not a name: {consumer.default_branch}")
    return consumer


def _suite(raw: object, consumers: dict[str, Consumer]) -> Suite:
    place = "[[suite]]"
    if not isinstance(raw, dict):
        raise ManifestError(f"{place} is not a table")
    name = _text(raw, "name", place)
    evidence = _text(raw, "evidence", place)
    if not NAME.fullmatch(name):
        raise ManifestError(f"{place}: the name is not a name: {name}")
    if evidence not in EVIDENCE:
        raise ManifestError(
            f"{name}: the evidence level is not one of {list(EVIDENCE)}: {evidence}"
        )
    paths = raw.get("paths")
    if (
        not isinstance(paths, list)
        or not paths
        or not all(isinstance(path, str) and path for path in paths)
    ):
        raise ManifestError(f"{name}: the suite names no path")
    owner = raw.get("consumer")
    if owner is not None and not isinstance(owner, str):
        raise ManifestError(f"{name}: the consumer is not a name")
    if isinstance(owner, str) and owner not in consumers:
        raise ManifestError(f"{name}: there is no consumer named {owner}")
    status = raw.get("status", "required")
    if status not in STATUSES:
        raise ManifestError(f"{name}: the status is not one of {list(STATUSES)}: {status}")
    reason = raw.get("reason", "")
    if not isinstance(reason, str):
        raise ManifestError(f"{name}: the reason is not a text")
    if status != "required" and not reason:
        raise ManifestError(f"{name}: a suite that does not run says why it does not run")
    command = raw.get("command")
    if command is None:
        command = ["pytest", "-q", *paths]
    if (
        not isinstance(command, list)
        or not command
        or not all(isinstance(part, str) for part in command)
    ):
        raise ManifestError(f"{name}: the command is not a command")
    return Suite(
        name=name,
        evidence=evidence,
        paths=tuple(paths),
        command=tuple(command),
        consumer=owner if isinstance(owner, str) else None,
        status=status,
        reason=reason,
    )


def _table_array(raw: dict[str, object], key: str, place: str) -> list[object]:
    """The top-level array of tables, or a controlled refusal.

    A damaged top-level value is a broken manifest, not a reason to
    iterate over something that is not a table and fall over inside it.
    """
    value = raw.get(key)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(entry, dict) for entry in value):
        raise ManifestError(f"{place} is not an array of tables")
    return value


def load(path: Path | None = None) -> Manifest:
    """The manifest of that file, read with the parser of the standard
    library and held against the rules of this module."""
    source = Path(path) if path is not None else MANIFEST
    try:
        text = source.read_text(encoding="utf-8")
    except FileNotFoundError as error:
        raise ManifestError(f"there is no manifest at {source}") from error
    except UnicodeDecodeError as error:
        raise ManifestError(f"the manifest at {source} is not UTF-8: {error}") from error
    except OSError as error:
        raise ManifestError(f"the manifest at {source} could not be read: {error}") from error
    try:
        raw = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise ManifestError(f"the manifest at {source} is not TOML: {error}") from error
    package = raw.get("package")
    if not isinstance(package, dict):
        raise ManifestError("[package] is missing")
    name = _text(package, "name", "[package]")
    if not NAME.fullmatch(name):
        raise ManifestError(f"[package]: the name is not a name: {name}")
    releases = tuple(_release(entry, name) for entry in _table_array(raw, "release", "[[release]]"))
    if not releases:
        raise ManifestError("the manifest names no release")
    versions = [release.version for release in releases]
    if len(set(versions)) != len(versions):
        raise ManifestError("a release is named twice")
    places = {base_of(release.url) for release in releases}
    if len(places) != 1:
        raise ManifestError("the releases do not live in one place")
    consumers = tuple(_consumer(entry) for entry in _table_array(raw, "consumer", "[[consumer]]"))
    if not consumers:
        raise ManifestError("the manifest names no consumer")
    names = [consumer.name for consumer in consumers]
    if len(set(names)) != len(names):
        raise ManifestError("a consumer is named twice")
    suites = tuple(
        _suite(entry, {consumer.name: consumer for consumer in consumers})
        for entry in _table_array(raw, "suite", "[[suite]]")
    )
    if not suites:
        raise ManifestError("the manifest names no suite")
    suite_names = [suite.name for suite in suites]
    if len(set(suite_names)) != len(suite_names):
        raise ManifestError("a suite is named twice")
    for consumer in consumers:
        if consumer.release not in versions:
            raise ManifestError(f"{consumer.name}: there is no release named {consumer.release}")
    return Manifest(
        package=name,
        releases=releases,
        consumers=consumers,
        suites=suites,
    )
