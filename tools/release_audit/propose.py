"""The proposal: the pin update that a reviewed change may carry.

THE PROPOSAL IS A PATCH AND NOT A CHANGE: it is printed, and nothing is
written into the consumer's repository. The audit does not push, does not
open a pull request and does not merge anything, and the default branch
of a consumer is never touched.

THE PIN NAMES THE PUBLISHED ARTIFACT: the URL of the release and the
digest of the bytes that URL serves are one thing, and both are read out
of the release itself. The digest of a local build in a pin of a published
release is a pin that no consumer can install, and the proposal would be
a patch that breaks the consumer it is meant to help.

THE CANDIDATE IS THE VERSION THAT IS PROPOSED: the wheel that was
evaluated names the version, and the published artifact of that version
must carry the same code AND the same install metadata as that wheel, or
the proposal is refused. The metadata of a wheel says what is installed
with it, and a release that says something else installs differently. A
release that is not published yet has no bytes to pin, and a proposal
without them would be a guess.

THE PROPOSAL IS A WHOLE DEPENDENCY SNAPSHOT: the pyproject of a consumer
and its lock file are one snapshot of the dependencies, and a proposal
that moves the pin in the pyproject and leaves the lock file behind is a
proposal that breaks the very next `uv sync --locked`. A consumer that
locks gets a proposal that updates the lock file with the resolver of the
consumer itself, and a proposal whose lock file did not come out is not
published at all.

THE CHECKOUT OF THE CONSUMER IS NOT TOUCHED: the proposal is made in a
copy of it, and the copy is thrown away. The proposal is a patch and not
a change, and the default branch of a consumer is never written to.
"""

from __future__ import annotations

import difflib
import hashlib
import os
import shutil
import subprocess
import tempfile
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

from release_audit import artifact as artifact_module
from release_audit import consumers as consumer_module
from release_audit.consumers import REQUIREMENT, identity
from release_audit.manifest import Manifest

# The seconds the download of the release may take. A download that hangs
# is a download that never answers, and a tool that waits for it forever
# is a tool that says nothing. The release of a repository is a file on a
# host that is not always fast, and a timeout that is too short refuses a
# release that is there.
TIMEOUT = 300.0

# The seconds the resolver of the consumer may take. The lock file of a
# consumer is resolved over the network, and a resolver that hangs is a
# resolver that never answers.
LOCK_TIMEOUT = 900.0

# The resolver of the lock file. It is the tool the consumer itself uses,
# and the audit adds no library of its own to edit a lock file.
UV = "uv"


class ProposalError(Exception):
    """The proposal cannot be made."""


def published(manifest: Manifest, version: str) -> tuple[str, str, bytes]:
    """The published artifact of that version: its URL, its digest and its bytes.

    THE SNAPSHOT NAMES THE RELEASE: a pin names a release of the snapshot,
    and a release the snapshot does not know is a release that no check
    has verified. The bytes that are served are compared with the digest
    of the snapshot, so that the pin of the proposal is the digest of the
    bytes that the URL serves.
    """
    release = manifest.release(version)
    url = release.url
    try:
        with urllib.request.urlopen(url, timeout=TIMEOUT) as response:
            data = response.read()
    except (OSError, urllib.error.URLError) as error:
        raise ProposalError(f"the release {url} is not there: {error}") from error
    try:
        name, found = artifact_module.read_metadata(data, url)
    except artifact_module.ArtifactError as error:
        raise ProposalError(str(error)) from error
    if name != manifest.package or found != version:
        raise ProposalError(f"the release {url} holds {name} {found}")
    digest = hashlib.sha256(data).hexdigest()
    if digest != release.sha256:
        raise ProposalError(
            f"the release {url} serves bytes of another digest: {digest} and not {release.sha256}"
        )
    return url, digest, data


def requirement(manifest: Manifest, version: str, url: str, digest: str) -> str:
    """The requirement of the published artifact."""
    return f"{manifest.package} @ {url}#sha256={digest}"


def _literals(text: str) -> list[tuple[int, int, str]]:
    """Every string literal of that TOML text, and where it stands.

    THE COMMENT IS NOT A STRING: a dependency that is named in a
    comment is a word in a comment, and the rewrite does not touch the
    words of a person.
    """
    found: list[tuple[int, int, str]] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == "#":
            newline = text.find("\n", index)
            index = length if newline < 0 else newline
            continue
        if char in "\"'":
            quote = text[index : index + 3]
            if quote not in ('"""', "'''"):
                quote = char
            end = _end_of_literal(text, index + len(quote), quote)
            found.append((index, end, quote))
            index = end
            continue
        index += 1
    return found


def _end_of_literal(text: str, start: int, quote: str) -> int:
    """Where that string literal ends."""
    index = start
    length = len(text)
    basic = quote.startswith('"')
    while index < length:
        char = text[index]
        if basic and char == "\\":
            index += 2
            continue
        if text.startswith(quote, index):
            return index + len(quote)
        index += 1
    return length


def _value_of(literal: str) -> str | None:
    """The string that literal states, and nothing when it states none."""
    try:
        value = tomllib.loads(f"value = {literal}")["value"]
    except (tomllib.TOMLDecodeError, KeyError, TypeError):
        return None
    return value if isinstance(value, str) else None


def _rewritten(text: str, requirement_text: str, package: str) -> str | None:
    """The pyproject with every pin of that package replaced by that
    requirement, or nothing when the pyproject holds no pin of it.

    THE FORM OF THE STRING IS KEPT: a dependency that is written in
    single quotes is written in single quotes after the rewrite, and
    the rest of the file - the comments, the other dependencies, the
    shape of the file - is not touched at all.
    """
    pieces: list[str] = []
    last = 0
    replaced = 0
    for start, end, quote in _literals(text):
        value = _value_of(text[start:end])
        if value is None:
            continue
        match = REQUIREMENT.match(value.strip())
        if match is None or identity(match.group("package")) != identity(package):
            continue
        pieces.append(text[last:start])
        pieces.append(f"{quote}{requirement_text}{quote}")
        last = end
        replaced += 1
    if not replaced:
        return None
    pieces.append(text[last:])
    return "".join(pieces)


def _diff(old: str, new: str, name: str) -> str:
    """The patch of one file of the consumer."""
    return "".join(
        difflib.unified_diff(
            old.splitlines(keepends=True),
            new.splitlines(keepends=True),
            fromfile=f"a/{name}",
            tofile=f"b/{name}",
        )
    )


def _uv(arguments: list[str], cwd: Path) -> tuple[int, str]:
    """The resolver of the consumer, and what it answers.

    THE COPY IS A TRUSTED DIRECTORY: the copy of a checkout is a
    directory that a tool manager knows nothing about, and a manager
    that refuses to run in a directory it does not trust says nothing
    about the lock file. The environment of the resolver carries the
    copy as a trusted config path, and a manager that knows no such
    variable ignores it.
    """
    environment = dict(os.environ)
    trusted = environment.get("MISE_TRUSTED_CONFIG_PATHS")
    environment["MISE_TRUSTED_CONFIG_PATHS"] = f"{cwd}:{trusted}" if trusted else str(cwd)
    try:
        finished = subprocess.run(
            [UV, *arguments],
            cwd=cwd,
            env=environment,
            capture_output=True,
            text=True,
            timeout=LOCK_TIMEOUT,
            check=False,
        )
    except FileNotFoundError:
        return 127, f"{UV} is not there"
    except subprocess.TimeoutExpired:
        return 124, f"{UV} did not finish in {LOCK_TIMEOUT} seconds"
    return finished.returncode, (finished.stdout + finished.stderr)[-2000:]


def _lock_updated(
    work: Path,
    manifest: Manifest,
    version: str,
    url: str,
    digest: str,
) -> None:
    """The lock file of the consumer, brought into agreement with the pin.

    The lock file is resolved by the resolver of the consumer itself, and
    then it is checked twice: the resolver must say that the lock file is
    up to date, and the lock file must state the artifact that is
    proposed. A resolver that fails, a lock file that is not in agreement
    and a lock file that names another artifact all end the proposal: a
    half updated dependency snapshot is not published.
    """
    code, output = _uv(["lock"], work)
    if code != 0:
        raise ProposalError(
            f"the lock file of the consumer could not be updated ({code}): {output.strip()}"
        )
    code, output = _uv(["lock", "--check"], work)
    if code != 0:
        raise ProposalError(
            f"the lock file of the consumer is not in agreement with its metadata "
            f"({code}): {output.strip()}"
        )
    try:
        pin = consumer_module.derive_pin(work, manifest.package)
    except consumer_module.ConsumerError as error:
        raise ProposalError(str(error)) from error
    if pin is None:
        raise ProposalError(f"the lock file of the consumer states no pin of {manifest.package}")
    if (pin.version, pin.url, pin.sha256) != (version, url, digest):
        raise ProposalError(
            f"the lock file of the consumer states {pin.describe()} and not the proposed artifact"
        )


def propose(
    manifest: Manifest,
    consumer: str,
    wheel: Path,
    checkout: Path | None = None,
) -> str:
    """The patch that moves the pin of that consumer to the candidate."""
    candidate = artifact_module.describe(wheel)
    if candidate.name != manifest.package:
        raise ProposalError(f"the artifact is {candidate.name} and not {manifest.package}")
    url, digest, data = published(manifest, candidate.version)
    published_code = artifact_module.code(data, url)
    candidate_code = artifact_module.code(candidate.path.read_bytes(), str(candidate.path))
    if published_code != candidate_code:
        raise ProposalError(
            f"the published {url} does not carry the code of the candidate {candidate.path}"
        )
    text = requirement(manifest, candidate.version, url, digest)
    if checkout is None:
        return f'# the proposed pin of {consumer}\n- "{text}"\n'
    source = Path(checkout)
    original = source / "pyproject.toml"
    if not original.is_file():
        raise ProposalError(f"there is no pyproject.toml at {original}")
    try:
        consumer_module.derive_pin(source, manifest.package)
    except consumer_module.ConsumerError as error:
        # THE SNAPSHOT OF THE CONSUMER IS READ BEFORE IT IS PROPOSED: a
        # pyproject or a lock file that is broken is not a base for a
        # proposal, and the proposal does not read past it.
        raise ProposalError(f"the dependency snapshot of {source} is broken: {error}") from error
    with tempfile.TemporaryDirectory(prefix="release-audit-") as directory:
        work = Path(directory) / "consumer"
        shutil.copytree(
            source,
            work,
            ignore=shutil.ignore_patterns(".git", ".venv", "__pycache__", ".pytest_cache"),
        )
        pyproject = work / "pyproject.toml"
        before = original.read_text(encoding="utf-8")
        rewritten = _rewritten(before, text, manifest.package)
        if rewritten is None:
            raise ProposalError(f"the pyproject of {consumer} holds no pin of {manifest.package}")
        pyproject.write_text(rewritten, encoding="utf-8")
        try:
            stated = consumer_module.declared_pin(pyproject, manifest.package)
        except consumer_module.ConsumerError as error:
            raise ProposalError(
                f"the pyproject of {consumer} does not state the proposed pin: {error}"
            ) from error
        if stated is None or (stated.version, stated.url, stated.sha256) != (
            candidate.version,
            url,
            digest,
        ):
            raise ProposalError(
                f"the pyproject of {consumer} does not state the proposed pin after the rewrite"
            )
        lock = work / "uv.lock"
        locked_before = lock.read_text(encoding="utf-8") if lock.is_file() else ""
        if lock.is_file():
            _lock_updated(work, manifest, candidate.version, url, digest)
        patch = _diff(before, rewritten, "pyproject.toml")
        if lock.is_file():
            patch += _diff(locked_before, lock.read_text(encoding="utf-8"), "uv.lock")
        return patch
