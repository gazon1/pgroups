"""What a consumer HOLDS: its pin, its suites and the drift of its branch.

THE PIN OF A CONSUMER IS READ OUT OF ITS OWN METADATA: the pyproject of
the consumer and its lock file. The audit never guesses a pin and never
copies one out of a document.

THE METADATA AND THE LOCK ARE ONE DEPENDENCY SNAPSHOT: a consumer that
states a pin in its pyproject and a different one in its lock file states
two dependency snapshots, and the disagreement is reported and not
resolved in favour of one of them. A pyproject without a lock file is a
consumer that does not lock, and that is not a fault.

THE TWO FILES ARE READ AS TOML: a lock file that is not a TOML file is
not a snapshot, and a file that cannot be read is not an empty one. A
file that cannot be parsed is an ERROR and not an absent pin, and the
error says what is wrong with it.

THE BRANCH OF A CONSUMER IS WATCHED, NOT FOLLOWED: the audited commit is
the commit, and the default branch is only the answer to the question
"has the snapshot gone stale?".
"""

from __future__ import annotations

import json
import re
import tomllib
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

REQUIREMENT = re.compile(
    r"^(?P<package>[A-Za-z0-9_.-]+)\s*@\s*(?P<url>\S+?)(?:#sha256=(?P<digest>[0-9a-f]{64}))?$"
)
# The name of a package as it is named in a requirement, without the
# version that may follow it.
MENTION = re.compile(r"^(?P<package>[A-Za-z0-9_.-]+)\s*(?:@|[<>=!~]|\[|$)")
WHEEL_VERSION = re.compile(r"^[^-]+-(?P<version>[^-]+)-")
DIGEST = re.compile(r"^[0-9a-f]{64}$")


class ConsumerError(Exception):
    """The consumer does not hold what the manifest expects."""


@dataclass(frozen=True)
class Pin:
    """The pin of a consumer, as its own metadata states it."""

    package: str
    version: str
    url: str
    sha256: str
    source: str

    def describe(self) -> str:
        """The pin, in one line."""
        return f"{self.package} {self.version} sha256={self.sha256} ({self.source})"


def _pin_from_requirement(text: str, package: str, source: str) -> Pin | None:
    match = REQUIREMENT.match(text.strip())
    if match is None or identity(match.group("package")) != identity(package):
        return None
    url = match.group("url")
    digest = match.group("digest")
    name = WHEEL_VERSION.match(url.rsplit("/", 1)[-1])
    if name is None:
        return None
    return Pin(
        package=package,
        version=name.group("version"),
        url=url,
        sha256=digest or "",
        source=source,
    )


def identity(name: str) -> str:
    """The name of a package as the naming of packages names it.

    THE NAME OF A PACKAGE IS ONE NAME: process-kit and process_kit are
    the same package, and a snapshot that states the one and the other
    states one package and not two.
    """
    return name.strip().lower().replace("_", "-")


def _mentions(text: str, package: str) -> bool:
    """Whether that requirement names that package at all."""
    match = MENTION.match(text.strip())
    if match is None:
        return False
    return identity(match.group("package")) == identity(package)


def _requirements(raw: dict[str, object], root: Path) -> list[tuple[str, str]]:
    """Every requirement a pyproject states, in the places a pin may be.

    Every requirement comes with the place it stands in, because a
    requirement that is not there is not the same thing as a
    requirement that is there and says something else.

    A PYPROJECT THAT IS NOT ONE IS AN ERROR: a table of dependencies
    that is not a list, or a list that holds something that is not a
    requirement, is a broken snapshot and not a snapshot without a pin.
    """
    found: list[tuple[str, str]] = []
    project = raw.get("project")
    if project is not None and not isinstance(project, dict):
        raise ConsumerError(f"the pyproject of {root} states a project that is not a table")
    if isinstance(project, dict):
        found.extend(_dependency_list(project.get("dependencies"), "dependencies", root))
        optional = project.get("optional-dependencies")
        if optional is not None:
            if not isinstance(optional, dict):
                raise ConsumerError(
                    f"the pyproject of {root} states optional dependencies that are not a table"
                )
            for group, items in optional.items():
                found.extend(_dependency_list(items, f"the optional dependencies {group}", root))
    groups = raw.get("dependency-groups")
    if groups is not None:
        if not isinstance(groups, dict):
            raise ConsumerError(
                f"the pyproject of {root} states dependency groups that are not a table"
            )
        for group, items in groups.items():
            found.extend(_dependency_list(items, f"the dependency group {group}", root))
    return found


def _dependency_list(items: object, what: str, root: Path) -> list[tuple[str, str]]:
    """The requirements of that group of the pyproject."""
    if items is None:
        return []
    if not isinstance(items, list):
        raise ConsumerError(f"the pyproject of {root} states {what} that are not a list")
    for item in items:
        if not isinstance(item, str):
            raise ConsumerError(
                f"the pyproject of {root} states {what} that hold something "
                "that is not a requirement"
            )
    return [(what, item) for item in items]


def derive_pin(checkout: Path, package: str) -> Pin | None:
    """The pin the consumer holds, read out of its own metadata.

    Both sources are read when both are there, and they must say the same
    thing: the version, the URL and the digest of one artifact. A consumer
    that states one pin in its pyproject and another in its lock file is a
    consumer whose dependency snapshot is broken, and the audit says so
    instead of picking the one it reads first.

    A CONSUMER THAT LOCKS MUST DECLARE ITS PIN TOO: the metadata and the
    lock file are one dependency snapshot, and a snapshot that holds the
    pin in one of its two halves and not in the other one is a snapshot
    that is broken. The audit says which half is missing the pin and
    which package was looked for, and it never picks the half that is
    there.

    A CONSUMER THAT DOES NOT LOCK IS NOT A FAULT: the pin is read out of
    the pyproject alone, and that is the whole of what such a consumer
    states.

    A FILE THAT CANNOT BE READ IS NOT AN ABSENT PIN: a pyproject or a
    lock file that is broken is a broken snapshot, and the audit says
    what is wrong with it instead of reading nothing out of it.
    """
    root = Path(checkout)
    locked_file = root / "uv.lock"
    declared = _declared_pin(root, package)
    locked = _locked_pin(root, package)
    if not locked_file.is_file():
        # The consumer does not lock: its metadata is its whole snapshot.
        return declared
    if declared is None or locked is None:
        missing = [
            name
            for name, value in (("pyproject.toml", declared), ("uv.lock", locked))
            if value is None
        ]
        where = " and ".join(missing)
        raise ConsumerError(
            f"the dependency snapshot of {root} states no pin of {package} in "
            f"{where}: the metadata and the lock file of a consumer are one "
            "snapshot, and a pin that is in one of them and not in the other "
            "one is a broken snapshot"
        )
    stated = (declared.version, declared.url, declared.sha256)
    written = (locked.version, locked.url, locked.sha256)
    if stated != written:
        raise ConsumerError(
            f"the metadata and the lock of {root} disagree about the pin of "
            f"{package}: {declared.describe()} and {locked.describe()}"
        )
    return Pin(
        package=package,
        version=declared.version,
        url=declared.url,
        sha256=declared.sha256,
        source="pyproject.toml and uv.lock",
    )


def declared_pin(pyproject: Path, package: str) -> Pin | None:
    """The pin out of that pyproject.

    EVERY DECLARATION OF THE PACKAGE IS READ: a pyproject that states
    the package twice says twice what it wants, and a snapshot that
    says two things at once is a broken snapshot. Two declarations of
    the same artifact are one declaration that is written twice, and
    that is not a fault.
    """
    pyproject = Path(pyproject)
    if not pyproject.is_file():
        return None
    raw = _read_toml(pyproject, "the pyproject")
    root = pyproject.parent
    pins: list[tuple[str, Pin]] = []
    plain: list[str] = []
    for where, requirement in _requirements(raw, root):
        pin = _pin_from_requirement(requirement, package, "pyproject.toml")
        if pin is not None:
            pins.append((where, pin))
        elif _mentions(requirement, package):
            plain.append(where)
    if not pins:
        return None
    _, first = pins[0]
    for where, pin in pins[1:]:
        if (pin.version, pin.url, pin.sha256) != (first.version, first.url, first.sha256):
            raise ConsumerError(
                f"the pyproject of {root} states two pins of {package}: "
                f"{first.describe()} and {pin.describe()} in {where}"
            )
    if plain:
        raise ConsumerError(
            f"the pyproject of {root} states {package} in {plain[0]} without an "
            f"artifact and in {pins[0][0]} with one: a dependency snapshot that "
            "states the same package twice and differently is a broken snapshot"
        )
    return Pin(
        package=package,
        version=first.version,
        url=first.url,
        sha256=first.sha256,
        source="pyproject.toml",
    )


def _declared_pin(root: Path, package: str) -> Pin | None:
    """The pin out of the pyproject of that consumer."""
    return declared_pin(Path(root) / "pyproject.toml", package)


def _locked_pin(root: Path, package: str) -> Pin | None:
    """The pin out of the lock file of that consumer."""
    lock = root / "uv.lock"
    if not lock.is_file():
        return None
    raw = _read_toml(lock, "the lock file")
    return _pin_from_lock(raw, package, root)


def _read_toml(path: Path, what: str) -> dict[str, object]:
    """The TOML of that file, and every failure of it as one error.

    A FILE THAT CANNOT BE READ IS NOT AN EMPTY ONE: a lock file that is
    not a TOML file states no pin in the eyes of a reader of the text,
    and it states a broken snapshot in the eyes of the audit.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise ConsumerError(f"{what} of {path.parent} could not be read: {error}") from error
    except UnicodeDecodeError as error:
        raise ConsumerError(f"{what} of {path.parent} is not UTF-8: {error}") from error
    try:
        raw = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise ConsumerError(f"{what} of {path.parent} is not a valid TOML file: {error}") from error
    return raw


def _pin_from_lock(raw: dict[str, object], package: str, root: Path) -> Pin | None:
    """The pin out of a uv.lock, where the package is a block of its own.

    THE BLOCK IS READ AS A TABLE: its name, its version, the url of its
    source and the wheels of that source are checked, and a block that
    states one thing in its source and another thing in its wheels is a
    broken block and not a pin.
    """
    packages = raw.get("package")
    if packages is None:
        return None
    if not isinstance(packages, list):
        raise ConsumerError(f"the lock file of {root} states packages that are not a list")
    blocks = []
    for block in packages:
        if not isinstance(block, dict):
            raise ConsumerError(f"the lock file of {root} holds a package that is not a table")
        name = block.get("name")
        if isinstance(name, str) and identity(name) == identity(package):
            blocks.append(block)
    if not blocks:
        return None
    if len(blocks) > 1:
        raise ConsumerError(f"the lock file of {root} holds {len(blocks)} blocks of {package}")
    block = blocks[0]
    version = block.get("version")
    if not isinstance(version, str) or not version:
        raise _incomplete_block(root, package, "version")
    source = block.get("source")
    url = source.get("url") if isinstance(source, dict) else None
    if not isinstance(url, str) or not url:
        raise _incomplete_block(root, package, "source url")
    wheels = block.get("wheels")
    if not isinstance(wheels, list):
        raise _incomplete_block(root, package, "wheel")
    digests = []
    for wheel in wheels:
        if not isinstance(wheel, dict):
            raise ConsumerError(
                f"the lock file of {root} holds a wheel of {package} that is not a table"
            )
        wheel_url = wheel.get("url")
        if wheel_url != url:
            raise ConsumerError(
                f"the lock file of {root} holds a wheel of {package} whose url "
                f"does not match the source url: {wheel_url!r} != {url!r}"
            )
        digest = wheel.get("hash")
        if not isinstance(digest, str) or not digest.startswith("sha256:"):
            raise ConsumerError(
                f"the lock file of {root} holds a wheel of {package} that states no sha256 digest"
            )
        if not DIGEST.fullmatch(digest[len("sha256:") :]):
            raise ConsumerError(
                f"the lock file of {root} holds a wheel of {package} whose digest is not a sha256"
            )
        digests.append(digest[len("sha256:") :])
    if not digests:
        raise ConsumerError(
            f"the lock file of {root} holds a block of {package} whose source url "
            "is not the url of any of its wheels"
        )
    if len(set(digests)) > 1:
        raise ConsumerError(
            f"the lock file of {root} holds two wheels of {package} with the same url "
            "and with different digests"
        )
    return Pin(
        package=package,
        version=version,
        url=url,
        sha256=digests[0],
        source="uv.lock",
    )


def _incomplete_block(root: Path, package: str, missing: str) -> ConsumerError:
    """The error of a block that does not say everything it must say."""
    return ConsumerError(
        f"the lock file of {root} holds a block of {package} that states no version "
        f"or no wheel: it states no {missing}"
    )


def missing_paths(checkout: Path, paths: tuple[str, ...]) -> list[str]:
    """The paths of a suite that are not in that checkout."""
    root = Path(checkout)
    return [path for path in paths if not (root / path).exists()]


def branch_head(repository: str, branch: str, timeout: float = 10.0) -> str | None:
    """The commit the default branch of that consumer points at, or nothing
    when the server cannot be asked."""
    url = f"https://api.github.com/repos/{repository}/commits/{branch}"
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as answer:
            body = json.loads(answer.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None
    sha = body.get("sha")
    return sha if isinstance(sha, str) else None
