"""The release audit: the snapshot, the facts it is held against and the
documents it renders.

These tests are the gate of the automation and not the automation: they
say what the audit must refuse, what it must report and what it must
never render as green. Nothing here reaches the network: the freshness
check is given its answer.
"""

from __future__ import annotations

import contextlib
import io
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
import warnings
import zipfile
from pathlib import Path

import pytest

from release_audit import artifact, consumers, propose, render, report
from release_audit.cli import main
from release_audit.manifest import ManifestError, load

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "compatibility.toml"

OLD_PIN = "process-kit @ https://example.org/process_kit-0.3.0-py3-none-any.whl#sha256=" + "a" * 64


def _manifest_text() -> str:
    return MANIFEST.read_text(encoding="utf-8")


def load_text(text: str):
    """The manifest of that text, through a file of it."""
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "compatibility.toml"
        path.write_text(text, encoding="utf-8")
        return load(path)


def _consumer(tmp_path: Path, requirement: str) -> Path:
    checkout = tmp_path / "consumer"
    checkout.mkdir(exist_ok=True)
    body = chr(10).join(
        [
            "[project]",
            'name = "consumer"',
            "dependencies = [",
            f'    "{requirement}",',
            "]",
            "",
        ]
    )
    (checkout / "pyproject.toml").write_text(body, encoding="utf-8")
    return checkout


def _metadata_of(version: str) -> str:
    """The metadata of a wheel of the package."""
    return chr(10).join(["Metadata-Version: 2.1", "Name: process-kit", f"Version: {version}", ""])


def _wheel(tmp_path: Path, version: str = "0.4.0") -> Path:
    """A wheel of the package, made here and not downloaded."""
    path = tmp_path / f"process_kit-{version}-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(f"process_kit-{version}.dist-info/METADATA", _metadata_of(version))
        archive.writestr("process_kit/__init__.py", "")
        archive.writestr(f"process_kit-{version}.dist-info/RECORD", "process_kit/__init__.py,,\n")
    return path


def _published(
    tmp_path: Path,
    version: str = "0.4.0",
    body: str = "",
    metadata: str | None = None,
) -> Path:
    """A release that is published here: the wheel at the URL of a release.

    The published wheel carries the code of the candidate and its
    install metadata, and its RECORD is the one of another build: the
    bytes of the two wheels are not the same bytes, and the artifact
    they hold is one artifact.
    """
    directory = tmp_path / "releases" / "download" / f"v{version}"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"process_kit-{version}-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            f"process_kit-{version}.dist-info/METADATA",
            _metadata_of(version) if metadata is None else metadata,
        )
        archive.writestr("process_kit/__init__.py", body)
        archive.writestr(f"process_kit-{version}.dist-info/RECORD", f"the build of {body!r}\n")
    return path


def _release_manifest(tmp_path: Path, version: str, digest: str) -> str:
    """A manifest whose release is published here and not on the network."""
    url = (
        "https://github.com/gazon1/pgroups/releases/download/"
        f"v{version}/process_kit-{version}-py3-none-any.whl"
    )
    return chr(10).join(
        [
            "[package]",
            'name = "process-kit"',
            "",
            "[[release]]",
            f'version = "{version}"',
            f'url = "{url}"',
            f'sha256 = "{digest}"',
            "",
            "[[consumer]]",
            'name = "chatgpt-use"',
            'repository = "gazon1/chatgpt-use"',
            f'commit = "{"e" * 40}"',
            'default_branch = "main"',
            f'release = "{version}"',
            "",
            "[[suite]]",
            'name = "library"',
            'evidence = "library"',
            'paths = ["tests"]',
            "",
        ]
    )


class _Served:
    """The bytes of a release, served as the release URL serves them."""

    def __init__(self, data: bytes) -> None:
        self.data = data

    def __enter__(self) -> _Served:
        return self

    def __exit__(self, *arguments: object) -> bool:
        return False

    def read(self) -> bytes:
        return self.data


def _serves(monkeypatch, root: Path) -> None:
    """The releases of that directory are served, and nothing else is.

    The tests reach no network: the URL of a release is the URL of a
    release of a repository on GitHub, and the bytes that URL serves are
    the bytes of the directory of the test.
    """

    def urlopen(url, timeout=None):
        text = str(url)
        marker = "/releases/download/"
        if marker not in text:
            raise urllib.error.URLError(f"there is no release at {text}")
        path = root / "releases" / "download" / text.split(marker, 1)[1]
        if not path.is_file():
            raise urllib.error.URLError(f"there is no release at {text}")
        return _Served(path.read_bytes())

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)


@pytest.fixture(autouse=True)
def _the_releases_are_served(monkeypatch, tmp_path: Path) -> None:
    """The releases of this test are served here, and the network is not
    reached at all: the URL of a release is the URL of a release of a
    repository on GitHub, and the bytes it serves are the bytes of the
    directory of the test."""
    _serves(monkeypatch, tmp_path)


def _line_of(said: str, name: str) -> str:
    """The line of the report that speaks of that check."""
    for line in said.splitlines():
        if name in line:
            return line
    raise AssertionError(f"the report says nothing about {name}: {said}")


# The paths of the parity suite of the chatgpt-use consumer, as the
# manifest writes them. A test that needs another suite writes another
# manifest, and it says so here, in one place.
PARITY_PATHS = chr(10).join(
    [
        "paths = [",
        '    "tests/python/test_process_kit.py",',
        '    "tests/python/test_process_lifecycle.py",',
        '    "tests/python/test_process_output.py",',
        "]",
    ]
)


def _manifest_with(tmp_path: Path, paths: str = 'paths = ["tests/test_process_kit.py"]') -> Path:
    """A manifest whose parity suite has other paths, and nothing else."""
    path = tmp_path / "compatibility.toml"
    path.write_text(_manifest_text().replace(PARITY_PATHS, paths), encoding="utf-8")
    return path


def _consumer_of_the_snapshot(tmp_path: Path) -> Path:
    """A consumer that holds the pin the manifest says it holds.

    The pin is the one of the release of the snapshot: the metadata and
    the lock file of the consumer say the same thing, and both say the
    thing the manifest expects.
    """
    release = load(MANIFEST).release("0.3.0")
    requirement = f"process-kit @ {release.url}#sha256={release.sha256}"
    checkout = _consumer(tmp_path, requirement)
    block = chr(10).join(
        [
            "[[package]]",
            'name = "process-kit"',
            f'version = "{release.version}"',
            f'source = {{ url = "{release.url}" }}',
            "wheels = [",
            f'    {{ url = "{release.url}", hash = "sha256:{release.sha256}" }},',
            "]",
            "",
        ]
    )
    (checkout / "uv.lock").write_text(block, encoding="utf-8")
    return checkout


def test_a_manifest_with_a_non_utf8_encoding_is_refused(tmp_path: Path) -> None:
    """A manifest that is not UTF-8 is a broken manifest, not a crash."""
    path = tmp_path / "compatibility.toml"
    path.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(ManifestError, match="not UTF-8") as error:
        load(path)
    assert isinstance(error.value.__cause__, UnicodeDecodeError)


def test_a_manifest_that_cannot_be_read_is_refused(tmp_path: Path) -> None:
    """A manifest that cannot be read is a controlled failure."""
    path = tmp_path / "compatibility.toml"
    path.mkdir()
    with pytest.raises(ManifestError, match="could not be read") as error:
        load(path)
    assert isinstance(error.value.__cause__, OSError)


def _bad_manifest(key: str, value: str) -> str:
    """A manifest whose one top-level collection is broken."""
    release = chr(10).join(
        [
            "[[release]]",
            'version = "0.3.0"',
            'url = "https://github.com/gazon1/pgroups/releases/download/v0.3.0/'
            'process_kit-0.3.0-py3-none-any.whl"',
            'sha256 = "' + "b" * 64 + '"',
            "",
        ]
    )
    consumer = chr(10).join(
        [
            "[[consumer]]",
            'name = "chatgpt-use"',
            'repository = "gazon1/chatgpt-use"',
            'commit = "' + "e" * 40 + '"',
            'default_branch = "main"',
            'release = "0.3.0"',
            "",
        ]
    )
    suite = chr(10).join(
        [
            "[[suite]]",
            'name = "library"',
            'evidence = "library"',
            'paths = ["tests"]',
            "",
        ]
    )
    parts = {"release": release, "consumer": consumer, "suite": suite}
    parts[key] = f"{key} = {value}\n"
    # The broken value is top-level (before any table header).
    return chr(10).join(
        [
            f"{key} = {value}",
            "",
            "[package]",
            'name = "process-kit"',
            "",
            parts["release"] if key != "release" else "",
            parts["consumer"] if key != "consumer" else "",
            parts["suite"] if key != "suite" else "",
        ]
    )


@pytest.mark.parametrize("key", ["release", "consumer", "suite"])
def test_a_top_level_collection_that_is_not_a_table_array_is_refused(key: str) -> None:
    """A top-level collection of the wrong type is refused, not crashed on."""
    with pytest.raises(ManifestError, match="not an array of tables"):
        load_text(_bad_manifest(key, "123"))


@pytest.mark.parametrize("key", ["release", "consumer", "suite"])
def test_a_top_level_collection_with_a_non_table_entry_is_refused(key: str) -> None:
    """A broken entry inside a top-level collection is a manifest error."""
    with pytest.raises(ManifestError, match="not an array of tables"):
        load_text(_bad_manifest(key, "[123]"))


def test_a_broken_top_level_collection_is_a_controlled_cli_failure(tmp_path: Path, capsys) -> None:
    """A malformed manifest is reported as FAIL, not as a traceback."""
    path = tmp_path / "compatibility.toml"
    path.write_text(_bad_manifest("release", "123"), encoding="utf-8")
    code = main(["--manifest", str(path), "check"])
    said = capsys.readouterr().out
    assert code == 1
    assert "FAIL  manifest" in said
    assert "not an array of tables" in said
    assert "Traceback" not in said


def test_the_manifest_is_read_and_held_against_its_rules() -> None:
    """The manifest of the repository is valid and says what it must."""
    manifest = load(MANIFEST)
    assert manifest.package == "process-kit"
    assert {consumer.name for consumer in manifest.consumers} == {
        "chatgpt-use",
        "agent-isolation",
    }
    for consumer in manifest.consumers:
        assert len(consumer.commit) == 40
        assert len(manifest.pin(consumer).sha256) == 64
        assert manifest.pin(consumer).version == consumer.release


def test_a_commit_that_is_not_a_commit_is_refused() -> None:
    """A branch is not an answer, and it is refused at the door."""
    text = _manifest_text().replace(
        'commit = "e38514acc993bdcc014143e979ce3db2d7ff2785"',
        'commit = "main"',
    )
    with pytest.raises(ManifestError, match="not a commit"):
        load_text(text)


def test_a_suite_that_does_not_run_says_why() -> None:
    """A privileged suite without a reason is a failure, not a suite."""
    text = _manifest_text().replace(
        'reason = "the privileged integration needs a disposable host; '
        'see experiments/namespaces/README.md"',
        "",
    )
    with pytest.raises(ManifestError, match="says why it does not run"):
        load_text(text)


def test_an_evidence_level_that_does_not_exist_is_refused() -> None:
    text = _manifest_text().replace('evidence = "consumer"', 'evidence = "guess"')
    with pytest.raises(ManifestError, match="evidence level"):
        load_text(text)


def test_the_version_and_the_digest_come_out_of_the_wheel(tmp_path: Path) -> None:
    """The artifact is the truth about the version and about the digest."""
    path = _wheel(tmp_path)
    built = artifact.describe(path)
    assert built.version == "0.4.0"
    assert built.name == "process-kit"
    assert len(built.sha256) == 64
    assert built.sha256 == artifact.describe(path).sha256


def test_a_digest_that_does_not_match_is_a_failure(tmp_path: Path) -> None:
    """The digest of the manifest and the digest of the wheel are one."""
    path = _wheel(tmp_path)
    built = artifact.describe(path)
    found = artifact.differences(built, "0.4.0", "0" * 64)
    assert found and "digest" in found[0]
    assert artifact.differences(built, "0.4.0", built.sha256) == []


def test_the_pin_of_a_consumer_comes_out_of_its_own_metadata(tmp_path: Path) -> None:
    """The pin is read, and not copied out of a document."""
    checkout = _consumer(tmp_path, OLD_PIN)
    pin = consumers.derive_pin(checkout, "process-kit")
    assert pin is not None
    assert pin.version == "0.3.0"
    assert pin.sha256 == "a" * 64
    assert pin.source == "pyproject.toml"


def test_a_consumer_that_holds_no_pin_is_no_pin(tmp_path: Path) -> None:
    checkout = _consumer(tmp_path, "click>=8")
    assert consumers.derive_pin(checkout, "process-kit") is None


def test_the_pin_can_come_out_of_the_lock_of_a_consumer(tmp_path: Path) -> None:
    """A consumer that locks must declare its pin too.

    The metadata and the lock file of a consumer are one dependency
    snapshot: a pin that is in the lock file and not in the metadata is a
    snapshot that is broken, and the audit says which half is missing it.
    """
    checkout = tmp_path / "consumer"
    checkout.mkdir()
    block = chr(10).join(
        [
            "[[package]]",
            'name = "process-kit"',
            'version = "0.3.0"',
            'source = { url = "https://example.org/process_kit-0.3.0-py3-none-any.whl" }',
            "wheels = [",
            '    { url = "https://example.org/process_kit-0.3.0-py3-none-any.whl", '
            'hash = "sha256:' + "b" * 64 + '" },',
            "]",
            "",
        ]
    )
    (checkout / "uv.lock").write_text(block, encoding="utf-8")
    with pytest.raises(consumers.ConsumerError, match=r"pyproject\.toml"):
        consumers.derive_pin(checkout, "process-kit")


def test_a_consumer_that_names_a_release_the_snapshot_does_not_know_is_refused() -> None:
    """A pin names a release of the snapshot, and a release that is not
    there is a manifest that lies about one of the two."""
    text = _manifest_text().replace('release = "0.3.0"', 'release = "9.9.9"', 1)
    with pytest.raises(ManifestError, match="there is no release named"):
        load_text(text)


def test_a_release_that_is_not_a_digest_is_refused() -> None:
    """A digest that is not a digest is a claim and not a fact."""
    text = _manifest_text().replace(
        'sha256 = "b89255d90edb8e21ecad65ea9c7d886819dc8b56efd5a0e6e3ed2c19402bea9f"',
        'sha256 = "' + "z" * 64 + '"',
        1,
    )
    with pytest.raises(ManifestError, match="not a SHA-256"):
        load_text(text)


def test_releases_that_do_not_live_in_one_place_are_refused() -> None:
    """The releases of one package live in one place, and a manifest that
    says otherwise is refused."""
    text = _manifest_text().replace(
        "https://github.com/gazon1/pgroups/releases/download/v0.4.0",
        "https://github.com/elsewhere/pgroups/releases/download/v0.4.0",
    )
    with pytest.raises(ManifestError, match="do not live in one place"):
        load_text(text)


def test_the_consumers_may_pin_different_releases() -> None:
    """The consumers do not advance together, and the snapshot holds it."""
    text = _manifest_text().replace('release = "0.3.0"', 'release = "0.4.0"', 1)
    manifest = load_text(text)
    assert manifest.consumer("chatgpt-use").release == "0.4.0"
    assert manifest.consumer("agent-isolation").release == "0.3.0"
    assert manifest.pin(manifest.consumer("chatgpt-use")).version == "0.4.0"
    assert manifest.pin(manifest.consumer("agent-isolation")).version == "0.3.0"


def test_a_moved_consumer_ref_is_reported_as_stale(monkeypatch, capsys) -> None:
    """A default branch that moved says that the snapshot is stale."""
    manifest = load(MANIFEST)
    moved = "f" * 40

    import release_audit.cli as cli

    def fake_head(repository, branch, timeout=10.0):
        assert repository in {other.repository for other in manifest.consumers}
        assert branch in {other.default_branch for other in manifest.consumers}
        return moved

    monkeypatch.setattr(cli.consumer_module, "branch_head", fake_head)
    code = main(
        [
            "--manifest",
            str(MANIFEST),
            "check",
            "--freshness",
        ]
    )
    said = capsys.readouterr().out
    assert code == 1
    assert "STALE" in said
    assert moved in said
    assert "needs refreshing" in said


def test_a_missing_suite_is_unavailable_and_not_a_pass(tmp_path: Path, capsys) -> None:
    """A suite that is not there is said so, and is not a green."""
    checkout = tmp_path / "consumer"
    checkout.mkdir()
    (checkout / "pyproject.toml").write_text(
        chr(10).join(["[project]", 'name = "consumer"', "dependencies = []", ""]),
        encoding="utf-8",
    )
    code = main(
        [
            "--manifest",
            str(MANIFEST),
            "check",
            "--consumer",
            f"chatgpt-use={checkout}",
            "--suite",
            "chatgpt-use-parity",
        ]
    )
    said = capsys.readouterr().out
    assert code == 1
    line = _line_of(said, "chatgpt-use-parity")
    assert line.startswith("UNAVAILABLE")
    assert "test_process_kit.py" in said
    assert "PASS" not in line


def test_a_failed_parity_is_a_failure(tmp_path: Path, capsys) -> None:
    """The consumer's own test fails, and the answer is red."""
    checkout = tmp_path / "consumer"
    (checkout / "tests").mkdir(parents=True)
    (checkout / "tests" / "test_process_kit.py").write_text(
        chr(10).join(["def test_it_fails():", "    assert False", ""]), encoding="utf-8"
    )
    manifest_text = _manifest_text().replace(
        chr(10).join(
            [
                "paths = [",
                '    "tests/python/test_process_kit.py",',
                '    "tests/python/test_process_lifecycle.py",',
                '    "tests/python/test_process_output.py",',
                "]",
            ]
        ),
        'paths = ["tests/test_process_kit.py"]',
    )
    with tempfile.TemporaryDirectory() as directory:
        manifest = Path(directory) / "compatibility.toml"
        manifest.write_text(manifest_text, encoding="utf-8")
        code = main(
            [
                "--manifest",
                str(manifest),
                "check",
                "--consumer",
                f"chatgpt-use={checkout}",
                "--suite",
                "chatgpt-use-parity",
                "--run-suites",
            ]
        )
    said = capsys.readouterr().out
    assert code == 1
    assert "FAIL" in said
    assert "the suite failed" in said


def test_a_skipped_privileged_suite_is_reported_with_its_reason(capsys) -> None:
    """The privileged suite is unavailable, with the reason, and never green."""
    code = main(["--manifest", str(MANIFEST), "check", "--suite", "namespaces-host"])
    said = capsys.readouterr().out
    line = _line_of(said, "namespaces-host")
    assert line.startswith("UNAVAILABLE")
    assert "disposable host" in said
    assert "PASS" not in line
    assert code == 0


def test_the_generated_document_is_current() -> None:
    """The document that is checked in is the one that is rendered."""
    manifest = load(MANIFEST)
    expected = render.matrix_text(manifest, render.package_version())
    assert render.MATRIX.read_text(encoding="utf-8") == expected


def test_a_stale_document_is_reported_with_a_diff() -> None:
    """A document that is stale says so, and says what would change."""
    diff = render.diff(
        "# an old document" + chr(10), "# a new document" + chr(10), "docs/release-matrix.md"
    )
    assert "-# an old document" in diff
    assert "+# a new document" in diff


# THE TABLE OF THE PINS IN THE CONTRACT MATRIX: it is RENDERED out of the
# manifest, and the whole of it: a consumer that was added is a row that
# appears, a consumer that was removed is a row that disappears, and the
# row that is not a fact of the manifest - the row of the reasoning - is
# kept as it is.


def _document_with(rows: list[str]) -> str:
    """A document whose table of the pins holds those rows."""
    return chr(10).join(
        [
            "# The contract matrix",
            "",
            "## What is pinned",
            "",
            "| What | Which one |",
            "|---|---|",
            *rows,
            "",
            "The prose of the document is not touched by the render.",
            "",
        ]
    )


def _manifest_with_a_consumer(name: str = "third-consumer") -> str:
    """The manifest of the repository with one more consumer in it."""
    return _manifest_text() + chr(10).join(
        [
            "[[consumer]]",
            f'name = "{name}"',
            'repository = "gazon1/third-consumer"',
            'commit = "' + "a" * 40 + '"',
            'default_branch = "main"',
            'release = "0.3.0"',
            "",
        ]
    )


def _row_of(consumer: str, commit: str, version: str = "0.3.0") -> str:
    """The row of that consumer, as the renderer writes it."""
    return f"| `{consumer}` | commit `{commit}`, the `v{version}` release |"


def test_a_consumer_that_was_added_gets_a_row() -> None:
    """A consumer of the manifest is a row of the table, even when the
    document was written before that consumer was there."""
    manifest = load_text(_manifest_with_a_consumer())
    document = _document_with(
        [
            "| the library | `process-kit` `0.4.0`, the wheel of the `v0.4.0` release, "
            "with its digest |",
            _row_of("chatgpt-use", "e38514acc993bdcc014143e979ce3db2d7ff2785"),
            _row_of("agent-isolation", "61773d3fa53cb4159c1016f9064cc9757e1dd7f4"),
        ]
    )
    rendered = render.with_pins(document, manifest, "0.4.0")
    assert f"| `{manifest.consumer('third-consumer').name}` |" in rendered
    assert rendered.count("third-consumer") == 1


def test_a_consumer_that_was_removed_loses_its_row() -> None:
    """A consumer that is not in the manifest any more is not a row of
    the table: the document does not keep a pin that nothing holds."""
    manifest = load(MANIFEST)
    document = _document_with(
        [
            "| the library | `process-kit` `0.4.0`, the wheel of the `v0.4.0` release, "
            "with its digest |",
            _row_of("chatgpt-use", "e38514acc993bdcc014143e979ce3db2d7ff2785"),
            _row_of("agent-isolation", "61773d3fa53cb4159c1016f9064cc9757e1dd7f4"),
            _row_of("a-gone-consumer", "b" * 40),
        ]
    )
    rendered = render.with_pins(document, manifest, "0.4.0")
    assert "a-gone-consumer" not in rendered
    assert "agent-isolation" in rendered


def test_a_commit_and_a_release_that_changed_are_rendered_again() -> None:
    """The row of a consumer carries the commit and the release of the
    manifest, and not the ones the document happened to carry."""
    manifest = load(MANIFEST)
    document = _document_with(
        [
            "| the library | `process-kit` `0.4.0`, the wheel of the `v0.4.0` release, "
            "with its digest |",
            _row_of("chatgpt-use", "e38514acc993bdcc014143e979ce3db2d7ff2785", "0.4.0"),
            _row_of("agent-isolation", "61773d3fa53cb4159c1016f9064cc9757e1dd7f4"),
        ]
    )
    rendered = render.with_pins(document, manifest, "0.4.0")
    assert _row_of("chatgpt-use", "e38514acc993bdcc014143e979ce3db2d7ff2785", "0.3.0") in rendered
    assert (
        _row_of("chatgpt-use", "e38514acc993bdcc014143e979ce3db2d7ff2785", "0.4.0") not in rendered
    )


def test_the_order_of_the_consumers_comes_from_the_manifest() -> None:
    """The rows are in the order of the manifest, and the order of the
    document is not a fact: a row is not duplicated when the rows are
    shuffled."""
    manifest = load(MANIFEST)
    document = _document_with(
        [
            "| the library | `process-kit` `0.4.0`, the wheel of the `v0.4.0` release, "
            "with its digest |",
            _row_of("agent-isolation", "61773d3fa53cb4159c1016f9064cc9757e1dd7f4"),
            _row_of("chatgpt-use", "e38514acc993bdcc014143e979ce3db2d7ff2785"),
        ]
    )
    rendered = render.with_pins(document, manifest, "0.4.0")
    assert rendered.count("`chatgpt-use` |") == 1
    assert rendered.count("`agent-isolation` |") == 1
    assert rendered.index("`chatgpt-use` |") < rendered.index("`agent-isolation` |")


def test_the_row_of_the_reasoning_is_kept() -> None:
    """The row of the reasoning is not a fact of the manifest, and the
    render keeps it as it is."""
    manifest = load(MANIFEST)
    reasoning = (
        '| the reasoning | ADR 0010 of `chatgpt-use`, "The synchronous supervisor and no cgroup" |'
    )
    document = _document_with(
        [
            "| the library | `process-kit` `0.4.0`, the wheel of the `v0.4.0` release, "
            "with its digest |",
            _row_of("chatgpt-use", "e38514acc993bdcc014143e979ce3db2d7ff2785"),
            _row_of("agent-isolation", "61773d3fa53cb4159c1016f9064cc9757e1dd7f4"),
            reasoning,
        ]
    )
    rendered = render.with_pins(document, manifest, "0.4.0")
    assert reasoning in rendered
    assert "The prose of the document is not touched by the render." in rendered


def test_a_manual_library_row_is_kept_and_stale_managed_library_row_is_replaced() -> None:
    """A user row that merely starts with `the library` is not a managed
    fact, but a stale renderer-produced library row is still replaced."""
    manifest = load(MANIFEST)
    manual = "| the library | Additional architectural reasoning |"
    stale_managed = (
        "| the library | `process-kit` `0.3.0`, the wheel of the `v0.3.0` release, "
        "with its digest |"
    )
    document = _document_with(
        [
            stale_managed,
            _row_of("chatgpt-use", "e38514acc993bdcc014143e979ce3db2d7ff2785"),
            _row_of("agent-isolation", "61773d3fa53cb4159c1016f9064cc9757e1dd7f4"),
            manual,
        ]
    )
    rendered = render.with_pins(document, manifest, "0.4.0")
    assert manual in rendered
    assert stale_managed not in rendered
    assert rendered.count("| the library |") == 2
    assert (
        "| the library | `process-kit` `0.4.0`, the wheel of the `v0.4.0` release, "
        "with its digest |"
    ) in rendered


def test_a_manual_library_row_is_kept_for_unpublished_version() -> None:
    """The no-release-yet managed library row is also recognized by shape."""
    manifest = load(MANIFEST)
    manual = "| the library | Additional architectural reasoning |"
    stale_managed = (
        "| the library | `process-kit` `0.4.0`, the wheel of the `v0.4.0` release, "
        "with its digest |"
    )
    document = _document_with(
        [
            stale_managed,
            _row_of("chatgpt-use", "e38514acc993bdcc014143e979ce3db2d7ff2785"),
            _row_of("agent-isolation", "61773d3fa53cb4159c1016f9064cc9757e1dd7f4"),
            manual,
        ]
    )
    rendered = render.with_pins(document, manifest, "9.9.9")
    assert manual in rendered
    assert stale_managed not in rendered
    assert (
        "| the library | `process-kit` `9.9.9`, "
        "the version of this branch, and no release of it yet |"
    ) in rendered
    assert rendered.count("| the library |") == 2


def test_the_render_of_the_pins_is_idempotent() -> None:
    """The render of the render is the render: a second pass does not
    move a row and does not add one."""
    manifest = load(MANIFEST)
    document = _document_with(
        [
            "| the library | `process-kit` `0.4.0`, the wheel of the `v0.4.0` release, "
            "with its digest |",
            _row_of("agent-isolation", "61773d3fa53cb4159c1016f9064cc9757e1dd7f4"),
            _row_of("chatgpt-use", "e38514acc993bdcc014143e979ce3db2d7ff2785"),
            "| the reasoning | ADR 0010 of `chatgpt-use` |",
        ]
    )
    once = render.with_pins(document, manifest, "0.4.0")
    assert render.with_pins(once, manifest, "0.4.0") == once


def test_a_document_without_the_table_of_the_pins_is_refused() -> None:
    """A document whose managed table is not there cannot be rendered,
    and the render says so instead of guessing."""
    manifest = load(MANIFEST)
    with pytest.raises(ValueError, match="What is pinned"):
        render.with_pins("# a document\n\nwith no table of the pins\n", manifest, "0.4.0")


def test_the_table_of_another_section_is_not_touched() -> None:
    """The managed table is the table of the section of the pins, and the
    tables of the other sections are the document's own."""
    manifest = load(MANIFEST)
    tick = chr(96)
    document = chr(10).join(
        [
            "# The contract matrix",
            "",
            "## The suites",
            "",
            "| The suite | The evidence |",
            "|---|---|",
            f"| {tick}library{tick} | static |",
            "",
            "## What is pinned",
            "",
            "| What | Which one |",
            "|---|---|",
            _row_of("chatgpt-use", "e38514acc993bdcc014143e979ce3db2d7ff2785"),
            _row_of("agent-isolation", "61773d3fa53cb4159c1016f9064cc9757e1dd7f4"),
            "",
        ]
    )
    rendered = render.with_pins(document, manifest, "0.4.0")
    assert f"| {tick}library{tick} | static |" in rendered
    assert rendered.count(f"| {tick}chatgpt-use{tick} |") == 1
    assert rendered.count(f"| {tick}agent-isolation{tick} |") == 1


def test_the_render_check_reports_a_consumer_that_is_not_in_the_document(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """The check of the generated documents fails when the manifest and
    the document hold a different set of consumers."""
    manifest_path = tmp_path / "compatibility.toml"
    manifest_path.write_text(_manifest_with_a_consumer(), encoding="utf-8")
    document = tmp_path / "contract-matrix.md"
    document.write_text(
        _document_with(
            [
                "| the library | `process-kit` `0.4.0`, the wheel of the `v0.4.0` release, "
                "with its digest |",
                _row_of("chatgpt-use", "e38514acc993bdcc014143e979ce3db2d7ff2785"),
                _row_of("agent-isolation", "61773d3fa53cb4159c1016f9064cc9757e1dd7f4"),
            ]
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(render, "CONTRACT_MATRIX", document)
    code = main(["--manifest", str(manifest_path), "render", "--check"])
    said = capsys.readouterr().out
    assert code == 1
    assert "STALE" in said
    assert "third-consumer" in said


def test_a_broken_contract_matrix_is_refused(tmp_path: Path, monkeypatch, capsys) -> None:
    """A document whose table of the pins is broken cannot be rendered,
    and the command line says so instead of falling over."""
    document = tmp_path / "contract-matrix.md"
    document.write_text(
        "# The contract matrix\n\n## What is pinned\n\nthere is no table here\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(render, "CONTRACT_MATRIX", document)
    code = main(["--manifest", str(MANIFEST), "render", "--check"])
    said = capsys.readouterr().out
    assert code == 1
    assert "Traceback" not in said
    assert "FAIL" in said
    assert "What is pinned" in said


def test_a_row_of_the_document_with_a_code_identifier_is_kept() -> None:
    """A row of the document is not a fact of the manifest, and a name
    in backticks does not make it one.

    The rows of the pins are recognized by their shape - the identity of
    a consumer, the commit it was audited at and the release it pins -
    and a row of the document that carries an identifier in backticks is
    the row of the document and is kept as it is.
    """
    manifest = load(MANIFEST)
    tick = chr(96)
    reasoning = f"| {tick}reasoning{tick} | ADR 0010 of {tick}chatgpt-use{tick} |"
    note = f"| {tick}the ADR{tick} | a note of the document |"
    document = _document_with(
        [
            "| the library | `process-kit` `0.4.0`, the wheel of the `v0.4.0` release, "
            "with its digest |",
            _row_of("chatgpt-use", "e38514acc993bdcc014143e979ce3db2d7ff2785"),
            _row_of("agent-isolation", "61773d3fa53cb4159c1016f9064cc9757e1dd7f4"),
            reasoning,
            note,
        ]
    )
    rendered = render.with_pins(document, manifest, "0.4.0")
    assert reasoning in rendered
    assert note in rendered
    assert render.with_pins(rendered, manifest, "0.4.0") == rendered


def test_the_render_fails_when_the_checked_in_document_is_stale(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """The gate rejects a document that nobody regenerated."""
    stale = tmp_path / "release-matrix.md"
    stale.write_text("# an old document" + chr(10), encoding="utf-8")
    monkeypatch.setattr(render, "MATRIX", stale)
    code = main(["--manifest", str(MANIFEST), "render", "--check"])
    said = capsys.readouterr().out
    assert code == 1
    assert "STALE" in said
    assert "release-matrix.md" in said


def test_the_proposal_is_a_patch_and_does_not_touch_the_consumer(tmp_path: Path) -> None:
    """The proposal is printed, and the checkout of the consumer is intact."""
    published = _published(tmp_path)
    manifest = load_text(_release_manifest(tmp_path, "0.4.0", artifact.describe(published).sha256))
    checkout = _consumer(tmp_path, OLD_PIN)
    before = (checkout / "pyproject.toml").read_text(encoding="utf-8")
    wheel = _wheel(tmp_path)
    patch = propose.propose(manifest, "chatgpt-use", wheel, checkout)
    after = (checkout / "pyproject.toml").read_text(encoding="utf-8")
    assert before == after
    assert "+" in patch
    assert "process_kit-0.4.0-py3-none-any.whl" in patch


def test_the_proposal_pins_the_published_artifact_and_not_the_local_build(
    tmp_path: Path,
) -> None:
    """The digest in the pin is the digest of the bytes the URL serves.

    A pin that names the digest of a local build is a pin that no consumer
    can install: the release and the build are two different artifacts.
    """
    published = _published(tmp_path)
    manifest = load_text(_release_manifest(tmp_path, "0.4.0", artifact.describe(published).sha256))
    wheel = _wheel(tmp_path)
    patch = propose.propose(manifest, "chatgpt-use", wheel)
    assert artifact.describe(published).sha256 in patch
    assert artifact.describe(wheel).sha256 not in patch
    assert "v0.4.0/process_kit-0.4.0-py3-none-any.whl#sha256=" in patch


def test_a_release_that_is_not_published_is_refused(tmp_path: Path) -> None:
    """A version with no published bytes has no pin, and no proposal."""
    manifest = load_text(_release_manifest(tmp_path, "0.4.0", "a" * 64))
    wheel = _wheel(tmp_path)
    with pytest.raises(propose.ProposalError, match="is not there"):
        propose.propose(manifest, "chatgpt-use", wheel)


def test_a_published_artifact_that_is_not_the_candidate_is_refused(tmp_path: Path) -> None:
    """A release of other code is not the artifact that was evaluated."""
    published = _published(tmp_path, body="other code")
    manifest = load_text(_release_manifest(tmp_path, "0.4.0", artifact.describe(published).sha256))
    wheel = _wheel(tmp_path)
    with pytest.raises(propose.ProposalError, match="does not carry the code"):
        propose.propose(manifest, "chatgpt-use", wheel)


def test_the_release_candidate_is_evaluated_against_the_exact_wheel(tmp_path: Path, capsys) -> None:
    """The wheel that is checked is the wheel whose facts are reported."""
    wheel = _wheel(tmp_path)
    code = main(
        [
            "--manifest",
            str(MANIFEST),
            "check",
            "--artifact",
            str(wheel),
        ]
    )
    said = capsys.readouterr().out
    built = artifact.describe(wheel)
    assert code == 0
    assert built.sha256 in said
    assert "process-kit 0.4.0" in said


def _other_wheel(tmp_path: Path) -> Path:
    """A wheel of another package: a valid wheel of the wrong package."""
    path = tmp_path / "other_kit-1.0.0-py3-none-any.whl"
    metadata = chr(10).join(["Metadata-Version: 2.1", "Name: other-kit", "Version: 1.0.0", ""])
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("other_kit-1.0.0.dist-info/METADATA", metadata)
        archive.writestr("other_kit/__init__.py", "")
    return path


def test_a_wheel_of_another_package_is_not_a_pass(tmp_path: Path, capsys) -> None:
    """The candidate artifact must be the artifact of this package, and a
    wheel of another package proves nothing about it."""
    code = main(
        [
            "--manifest",
            str(MANIFEST),
            "check",
            "--artifact",
            str(_other_wheel(tmp_path)),
        ]
    )
    said = capsys.readouterr().out
    assert code == 1
    line = _line_of(said, "the candidate artifact")
    assert line.startswith("FAIL")
    assert "other-kit" in said
    # The checks below it are not run: a wheel of another package says
    # nothing about the consumers of this one.
    assert "the pin of" not in said


def test_the_wheel_of_this_package_is_still_a_pass(tmp_path: Path, capsys) -> None:
    """The right wheel is still a pass, and it is still reported with its
    version and its digest."""
    wheel = _wheel(tmp_path)
    code = main(
        [
            "--manifest",
            str(MANIFEST),
            "check",
            "--artifact",
            str(wheel),
        ]
    )
    said = capsys.readouterr().out
    assert code == 0
    line = _line_of(said, "the candidate artifact")
    assert line.startswith("PASS")


def _damaged_wheel(tmp_path: Path, damage: str) -> Path:
    """A wheel whose bytes are damaged in the way that is asked for.

    The damage is made here and not simulated: the bytes of a real wheel
    are patched, so that the reader of the wheel meets the archive that
    is really there.
    """
    path = _wheel(tmp_path)
    data = bytearray(path.read_bytes())
    if damage == "zip":
        data = data[: len(data) // 2]
    elif damage == "compression":
        # The method of the compression of a member: 99 is not one that
        # Python reads.
        data[8:10] = (99).to_bytes(2, "little")
        central = data.index(b"PK\x01\x02")
        data[central + 10 : central + 12] = (99).to_bytes(2, "little")
    elif damage == "encryption":
        flags = int.from_bytes(data[6:8], "little") | 0x0001
        data[6:8] = flags.to_bytes(2, "little")
        central = data.index(b"PK\x01\x02")
        flags = int.from_bytes(data[central + 8 : central + 10], "little") | 0x0001
        data[central + 8 : central + 10] = flags.to_bytes(2, "little")
    elif damage == "data":
        # The compressed bytes of the first member, and nothing else.
        name_length = int.from_bytes(data[26:28], "little")
        extra_length = int.from_bytes(data[28:30], "little")
        start = 30 + name_length + extra_length
        data[start + 4] = data[start + 4] ^ 0xFF
    elif damage == "metadata":
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("process_kit-0.4.0.dist-info/METADATA", b"\xff\xfe\x00\x01")
            archive.writestr("process_kit/__init__.py", b"")
        return path
    else:
        raise AssertionError(f"the damage {damage!r} is not one of the known ones")
    path.write_bytes(bytes(data))
    return path


@pytest.mark.parametrize(
    "damage",
    ["zip", "compression", "encryption", "data", "metadata"],
)
def test_a_damaged_wheel_is_an_artifact_error(tmp_path: Path, damage: str) -> None:
    """Every way a wheel can be broken is an error of the artifact.

    The archive may be damaged as a whole, or one of its members may be
    compressed in a way that is not read, or be encrypted, or hold data
    that does not decompress, or hold metadata that is not UTF-8. Every
    one of them is said as an ArtifactError, and never as a trace of the
    reader of the archive.
    """
    path = _damaged_wheel(tmp_path, damage)
    with pytest.raises(artifact.ArtifactError):
        artifact.describe(path)


def test_a_damaged_member_of_the_code_is_an_artifact_error(tmp_path: Path) -> None:
    """The code of a wheel is read out of the wheel as well, and a
    member that cannot be read is an error of the artifact."""
    path = tmp_path / "process_kit-0.4.0-py3-none-any.whl"
    metadata = chr(10).join(["Metadata-Version: 2.1", "Name: process-kit", "Version: 0.4.0", ""])
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("process_kit-0.4.0.dist-info/METADATA", metadata)
        archive.writestr("process_kit/__init__.py", "x = 1\n")
    data = bytearray(path.read_bytes())
    header = data.index(b"PK\x03\x04", 4)
    name_length = int.from_bytes(data[header + 26 : header + 28], "little")
    extra_length = int.from_bytes(data[header + 28 : header + 30], "little")
    start = header + 30 + name_length + extra_length
    data[start + 4] = data[start + 4] ^ 0xFF
    path.write_bytes(bytes(data))
    with pytest.raises(artifact.ArtifactError):
        artifact.code(path.read_bytes(), str(path))


def test_a_truncated_member_is_a_controlled_artifact_error(tmp_path: Path, monkeypatch) -> None:
    """A member whose compressed data is cut short is a damaged artifact."""
    wheel = _wheel(tmp_path)
    data = wheel.read_bytes()

    real = zipfile.ZipFile

    class TruncatedZip(real):
        def read(self, name: str | zipfile.ZipInfo, pwd: bytes | None = None) -> bytes:
            member = name.filename if isinstance(name, zipfile.ZipInfo) else name
            if member.endswith(".dist-info/METADATA"):
                raise EOFError("unexpected end of data")
            return super().read(name, pwd)

    monkeypatch.setattr(zipfile, "ZipFile", TruncatedZip)
    with pytest.raises(artifact.ArtifactError, match="truncated"):
        artifact.describe(wheel)
    with pytest.raises(artifact.ArtifactError, match="truncated"):
        artifact.code(data, str(wheel))


@pytest.mark.parametrize(
    "damage",
    ["zip", "compression", "encryption", "data", "metadata"],
)
def test_a_damaged_wheel_is_a_controlled_failure(tmp_path: Path, capsys, damage: str) -> None:
    """The command line says that the artifact is broken, and it does
    not fall over while it says it."""
    code = main(
        [
            "--manifest",
            str(MANIFEST),
            "check",
            "--artifact",
            str(_damaged_wheel(tmp_path, damage)),
        ]
    )
    said = capsys.readouterr().out
    assert code == 1
    assert "Traceback" not in said
    assert _line_of(said, "the candidate artifact").startswith("FAIL")


def test_the_report_never_renders_a_failure_as_a_pass() -> None:
    """The four answers are four answers."""
    failed = report.Result(name="a", evidence="consumer", status=report.FAIL)
    assert failed.failed and failed.blocking
    skipped = report.Result(name="a", evidence="host", status=report.SKIPPED, required=False)
    assert not skipped.failed and not skipped.blocking
    passed = report.Result(name="a", evidence="library", status=report.PASS)
    assert not passed.blocking


def test_the_audit_needs_nothing_but_the_standard_library() -> None:
    """The tooling adds no dependency to the package and to the workflow."""
    raw = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert raw["project"]["dependencies"] == []
    source = ROOT / "tools" / "release_audit"
    for path in sorted(source.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        assert "import requests" not in text
        assert "import yaml" not in text


def test_the_command_line_runs_without_the_package_installed() -> None:
    """The audit runs with the standard library and nothing else."""
    finished = subprocess.run(
        [sys.executable, "-m", "release_audit", "--manifest", str(MANIFEST), "check"],
        cwd=ROOT,
        env={"PYTHONPATH": str(ROOT / "tools"), "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert finished.returncode == 0, finished.stderr


def test_the_command_line_names_the_release_of_the_branch_and_the_others() -> None:
    """The release of the repository is the one of its own version, and
    another one is named."""

    def say(*arguments: str) -> str:
        finished = subprocess.run(
            [sys.executable, "-m", "release_audit", "release", *arguments],
            cwd=ROOT,
            env={"PYTHONPATH": str(ROOT / "tools"), "PATH": "/usr/bin:/bin"},
            capture_output=True,
            text=True,
            check=False,
        )
        assert finished.returncode == 0, finished.stderr
        return finished.stdout.strip()

    assert say("--field", "version") == render.package_version()
    assert say("--version", "0.3.0", "--field", "version") == "0.3.0"
    assert say("--version", "0.3.0", "--field", "sha256") == (
        "b89255d90edb8e21ecad65ea9c7d886819dc8b56efd5a0e6e3ed2c19402bea9f"
    )


# The dependency snapshot of a consumer: its pyproject and its lock file.
# The two are one snapshot, and the audit holds them against each other.

OLD_URL = "https://example.org/process_kit-0.3.0-py3-none-any.whl"
OLD_DIGEST = "a" * 64


def _lock_text(url: str = OLD_URL, digest: str = OLD_DIGEST, version: str = "0.3.0") -> str:
    """A lock file of the shape the lock files of the consumers have."""
    return chr(10).join(
        [
            "version = 1",
            "revision = 5",
            'requires-python = "==3.12.*"',
            "",
            "[[package]]",
            'name = "process-kit"',
            f'version = "{version}"',
            f'source = {{ url = "{url}" }}',
            "wheels = [",
            f'    {{ url = "{url}", hash = "sha256:{digest}" }},',
            "]",
            "",
        ]
    )


def _consumer_with_lock(
    tmp_path: Path,
    requirement: str = OLD_PIN,
    url: str = OLD_URL,
    digest: str = OLD_DIGEST,
    version: str = "0.3.0",
) -> Path:
    """A consumer that has both a pyproject and a lock file."""
    checkout = _consumer(tmp_path, requirement)
    (checkout / "uv.lock").write_text(_lock_text(url, digest, version), encoding="utf-8")
    return checkout


# A stand-in for the resolver of the consumer: it moves the lock file to
# the pin of the pyproject, and it says whether the lock file agrees with
# it. It is the tool of the consumer that does this work, and the audit
# calls it as it is.
RESOLVER = r"""#!/usr/bin/env python3
import os
import re
import sys
from pathlib import Path

log = os.environ.get("FAKE_UV_LOG")
if log:
    with open(log, "a", encoding="utf-8") as handle:
        handle.write(" ".join(sys.argv[1:]) + chr(10))

cwd = Path.cwd()
pyproject = (cwd / "pyproject.toml").read_text(encoding="utf-8")
found = re.search(
    r'["\']process-kit @ (?P<url>[^"\'#]+)#sha256=(?P<digest>[0-9a-f]{64})["\']',
    pyproject,
)
url = found.group("url")
digest = found.group("digest")
version = url.rsplit("/", 1)[-1].split("-")[1]
lock = cwd / "uv.lock"
text = lock.read_text(encoding="utf-8")

if sys.argv[1:] == ["lock", "--check"]:
    sys.exit(0 if url in text and digest in text else 1)

old_url = re.search(r'source = \{ url = "(?P<url>[^"]+)" \}', text).group("url")
old_digest = re.search(r'hash = "sha256:(?P<digest>[0-9a-f]{64})"', text).group("digest")
text = text.replace(old_url, url).replace(old_digest, digest)
text = re.sub(r'(name = "process-kit"\nversion = ")[^"]+', r'\g<1>' + version, text)
lock.write_text(text, encoding="utf-8")
"""

# A resolver that fails at everything: the proposal must not be published
# when the lock file of a consumer cannot be resolved.
BROKEN_RESOLVER = r"""#!/usr/bin/env python3
import sys
sys.exit(1)
"""

# A resolver that resolves nothing: the lock file stays as it was, and the
# proposal that would carry it is not published either.
SILENT_RESOLVER = r"""#!/usr/bin/env python3
import sys
sys.exit(0)
"""

# A resolver that resolves the lock file and then says that the lock file
# is not in agreement with the metadata.
CHECKING_RESOLVER = r"""#!/usr/bin/env python3
import re
import sys
from pathlib import Path

cwd = Path.cwd()
pyproject = (cwd / "pyproject.toml").read_text(encoding="utf-8")
found = re.search(
    r'["\']process-kit @ (?P<url>[^"\'#]+)#sha256=(?P<digest>[0-9a-f]{64})["\']',
    pyproject,
)
url = found.group("url")
digest = found.group("digest")
version = url.rsplit("/", 1)[-1].split("-")[1]
lock = cwd / "uv.lock"
text = lock.read_text(encoding="utf-8")
if sys.argv[1:] == ["lock", "--check"]:
    sys.exit(1)
old_url = re.search(r'source = \{ url = "(?P<url>[^"]+)" \}', text).group("url")
old_digest = re.search(r'hash = "sha256:(?P<digest>[0-9a-f]{64})"', text).group("digest")
text = text.replace(old_url, url).replace(old_digest, digest)
text = re.sub(r'(name = "process-kit"\nversion = ")[^"]+', r'\g<1>' + version, text)
lock.write_text(text, encoding="utf-8")
"""


def _resolver(tmp_path: Path, monkeypatch, body: str = RESOLVER) -> Path:
    """The resolver of the consumer, and the PATH that finds it."""
    directory = tmp_path / "bin"
    directory.mkdir(exist_ok=True)
    script = directory / "uv"
    script.write_text(body, encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{directory}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_UV_LOG", str(tmp_path / "resolver.log"))
    return script


def test_the_metadata_and_the_lock_of_a_consumer_are_read_together(tmp_path: Path) -> None:
    """Both sources are there, both say the same thing, and the pin is one."""
    checkout = _consumer_with_lock(tmp_path)
    pin = consumers.derive_pin(checkout, "process-kit")
    assert pin is not None
    assert pin.version == "0.3.0"
    assert pin.url == OLD_URL
    assert pin.sha256 == OLD_DIGEST
    assert pin.source == "pyproject.toml and uv.lock"


@pytest.mark.parametrize(
    ("url", "digest", "version"),
    [
        (OLD_URL, OLD_DIGEST, "0.4.0"),
        ("https://example.org/process_kit-0.3.0-py3-none-any.whl?other=1", OLD_DIGEST, "0.3.0"),
        (OLD_URL, "b" * 64, "0.3.0"),
    ],
)
def test_metadata_and_lock_that_disagree_are_reported(
    tmp_path: Path, url: str, digest: str, version: str
) -> None:
    """A pin in the pyproject and another one in the lock file are a
    broken dependency snapshot, and the audit says which one differs."""
    checkout = _consumer_with_lock(tmp_path, url=url, digest=digest, version=version)
    with pytest.raises(consumers.ConsumerError, match="disagree"):
        consumers.derive_pin(checkout, "process-kit")


def test_a_lock_that_holds_a_broken_block_is_reported(tmp_path: Path) -> None:
    """A block of the package that states no wheel is not a pin."""
    checkout = _consumer(tmp_path, OLD_PIN)
    (checkout / "uv.lock").write_text(
        chr(10).join(["[[package]]", 'name = "process-kit"', 'version = "0.3.0"', ""]),
        encoding="utf-8",
    )
    with pytest.raises(consumers.ConsumerError, match="states no version or no wheel"):
        consumers.derive_pin(checkout, "process-kit")


def test_a_consumer_that_holds_no_pin_in_either_source_is_no_pin(tmp_path: Path) -> None:
    """A consumer that locks and pins nothing anywhere is a broken
    snapshot, and not a consumer without a pin."""
    checkout = _consumer(tmp_path, "click>=8")
    (checkout / "uv.lock").write_text(_lock_text(), encoding="utf-8")
    checkout.joinpath("uv.lock").write_text(
        chr(10).join(["[[package]]", 'name = "click"', 'version = "8.1.0"', ""]),
        encoding="utf-8",
    )
    with pytest.raises(consumers.ConsumerError, match=r"uv\.lock"):
        consumers.derive_pin(checkout, "process-kit")


def test_a_consumer_with_only_a_pyproject_is_still_read(tmp_path: Path) -> None:
    """A consumer that does not lock is not a fault."""
    checkout = _consumer(tmp_path, OLD_PIN)
    pin = consumers.derive_pin(checkout, "process-kit")
    assert pin is not None
    assert pin.source == "pyproject.toml"


def test_the_proposal_updates_the_lock_file_of_the_consumer(tmp_path: Path, monkeypatch) -> None:
    """A proposal that moves the pin and leaves the lock file behind is a
    proposal that breaks the next `uv sync --locked` of that consumer."""
    published = _published(tmp_path)
    manifest = load_text(_release_manifest(tmp_path, "0.4.0", artifact.describe(published).sha256))
    checkout = _consumer_with_lock(tmp_path)
    _resolver(tmp_path, monkeypatch)
    patch = propose.propose(manifest, "chatgpt-use", _wheel(tmp_path), checkout)
    assert "a/uv.lock" in patch
    assert "b/uv.lock" in patch
    added = [line for line in patch.splitlines() if line.startswith("+")]
    assert any(artifact.describe(published).sha256 in line for line in added)
    assert not any(OLD_DIGEST in line for line in added)


def test_the_proposal_resolves_the_lock_file_of_the_consumer(tmp_path: Path, monkeypatch) -> None:
    """The lock file is resolved by the resolver of the consumer, and it
    is checked for being in agreement with the metadata."""
    published = _published(tmp_path)
    manifest = load_text(_release_manifest(tmp_path, "0.4.0", artifact.describe(published).sha256))
    checkout = _consumer_with_lock(tmp_path)
    _resolver(tmp_path, monkeypatch)
    propose.propose(manifest, "chatgpt-use", _wheel(tmp_path), checkout)
    said = (tmp_path / "resolver.log").read_text(encoding="utf-8")
    assert "lock" in said
    assert "lock --check" in said


def test_the_proposal_leaves_the_checkout_of_the_consumer_alone(
    tmp_path: Path, monkeypatch
) -> None:
    """The proposal is made in a copy: the checkout of the consumer is
    the checkout it was before."""
    published = _published(tmp_path)
    manifest = load_text(_release_manifest(tmp_path, "0.4.0", artifact.describe(published).sha256))
    checkout = _consumer_with_lock(tmp_path)
    _resolver(tmp_path, monkeypatch)
    before = {name: (checkout / name).read_bytes() for name in ("pyproject.toml", "uv.lock")}
    propose.propose(manifest, "chatgpt-use", _wheel(tmp_path), checkout)
    after = {name: (checkout / name).read_bytes() for name in ("pyproject.toml", "uv.lock")}
    assert before == after


def test_a_resolver_that_fails_publishes_no_patch(tmp_path: Path, monkeypatch) -> None:
    """A lock file that could not be resolved is a proposal that is not
    published at all."""
    published = _published(tmp_path)
    manifest = load_text(_release_manifest(tmp_path, "0.4.0", artifact.describe(published).sha256))
    checkout = _consumer_with_lock(tmp_path)
    _resolver(tmp_path, monkeypatch, BROKEN_RESOLVER)
    with pytest.raises(propose.ProposalError, match="could not be updated"):
        propose.propose(manifest, "chatgpt-use", _wheel(tmp_path), checkout)


def test_a_lock_file_that_stays_out_of_agreement_publishes_no_patch(
    tmp_path: Path, monkeypatch
) -> None:
    """A lock file that still names the old artifact is not a patch that
    may be carried to the consumer."""
    published = _published(tmp_path)
    manifest = load_text(_release_manifest(tmp_path, "0.4.0", artifact.describe(published).sha256))
    checkout = _consumer_with_lock(tmp_path)
    _resolver(tmp_path, monkeypatch, SILENT_RESOLVER)
    with pytest.raises(propose.ProposalError, match="disagree"):
        propose.propose(manifest, "chatgpt-use", _wheel(tmp_path), checkout)


def test_a_resolver_that_finds_the_lock_file_out_of_date_publishes_no_patch(
    tmp_path: Path, monkeypatch
) -> None:
    """A lock file that the resolver itself calls stale ends the proposal."""
    published = _published(tmp_path)
    manifest = load_text(_release_manifest(tmp_path, "0.4.0", artifact.describe(published).sha256))
    checkout = _consumer_with_lock(tmp_path)
    _resolver(tmp_path, monkeypatch, CHECKING_RESOLVER)
    with pytest.raises(propose.ProposalError, match="not in agreement"):
        propose.propose(manifest, "chatgpt-use", _wheel(tmp_path), checkout)


def test_a_consumer_without_a_lock_file_is_proposed_without_one(
    tmp_path: Path, monkeypatch
) -> None:
    """A consumer that does not lock gets no lock file and no resolver."""
    published = _published(tmp_path)
    manifest = load_text(_release_manifest(tmp_path, "0.4.0", artifact.describe(published).sha256))
    checkout = _consumer(tmp_path, OLD_PIN)
    _resolver(tmp_path, monkeypatch, BROKEN_RESOLVER)
    patch = propose.propose(manifest, "chatgpt-use", _wheel(tmp_path), checkout)
    assert "a/pyproject.toml" in patch
    assert "uv.lock" not in patch


def test_the_command_line_publishes_no_patch_when_the_lock_file_fails(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """The failure of the resolver is reported and is not a patch."""
    published = _published(tmp_path)
    manifest_path = tmp_path / "compatibility.toml"
    manifest_path.write_text(
        _release_manifest(tmp_path, "0.4.0", artifact.describe(published).sha256),
        encoding="utf-8",
    )
    checkout = _consumer_with_lock(tmp_path)
    _resolver(tmp_path, monkeypatch, BROKEN_RESOLVER)
    code = main(
        [
            "--manifest",
            str(manifest_path),
            "propose-updates",
            "--consumer",
            "chatgpt-use",
            "--wheel",
            str(_wheel(tmp_path)),
            "--checkout",
            str(checkout),
        ]
    )
    said = capsys.readouterr().out
    assert code == 1
    assert "FAIL  proposal" in said
    assert "a/pyproject.toml" not in said


# THE DEPENDENCY SNAPSHOT OF A CONSUMER: the pyproject and the lock file
# are one snapshot, and a pin that is in one of them and not in the other
# one is a broken snapshot. The audit never picks the half that is there.


def test_a_pin_in_the_metadata_and_none_in_the_lock_is_reported(tmp_path: Path) -> None:
    """The lock file is there and says nothing about the package: the
    snapshot is broken, and the audit says which half is missing it."""
    checkout = _consumer(tmp_path, OLD_PIN)
    (checkout / "uv.lock").write_text(
        chr(10).join(["[[package]]", 'name = "click"', 'version = "8.1.0"', ""]),
        encoding="utf-8",
    )
    with pytest.raises(consumers.ConsumerError, match=r"uv\.lock") as said:
        consumers.derive_pin(checkout, "process-kit")
    assert "process-kit" in str(said.value)


def test_a_pin_in_the_lock_and_none_in_the_metadata_is_reported(tmp_path: Path) -> None:
    """The lock file names the package and the metadata does not: the
    snapshot is broken in the other direction, and it is reported too."""
    checkout = tmp_path / "consumer"
    checkout.mkdir()
    (checkout / "pyproject.toml").write_text(
        chr(10).join(["[project]", 'name = "consumer"', "dependencies = []", ""]),
        encoding="utf-8",
    )
    (checkout / "uv.lock").write_text(_lock_text(), encoding="utf-8")
    with pytest.raises(consumers.ConsumerError, match=r"pyproject\.toml"):
        consumers.derive_pin(checkout, "process-kit")


def test_a_consumer_that_does_not_lock_is_still_read(tmp_path: Path) -> None:
    """A consumer without a lock file states its pin in its metadata, and
    that is the whole of what it states."""
    checkout = _consumer(tmp_path, OLD_PIN)
    assert not (checkout / "uv.lock").exists()
    pin = consumers.derive_pin(checkout, "process-kit")
    assert pin is not None
    assert pin.source == "pyproject.toml"


def test_the_command_line_reports_a_broken_dependency_snapshot(tmp_path: Path, capsys) -> None:
    """The check says that the snapshot of the consumer is broken, and it
    is not green."""
    checkout = _consumer_of_the_snapshot(tmp_path)
    (checkout / "uv.lock").write_text(_lock_text(OLD_URL, "b" * 64, "0.3.0"), encoding="utf-8")
    code = main(
        [
            "--manifest",
            str(MANIFEST),
            "check",
            "--consumer",
            f"chatgpt-use={checkout}",
        ]
    )
    said = capsys.readouterr().out
    assert code == 1
    assert "disagree" in said


# THE DEPENDENCY SNAPSHOT IS READ AS TOML: a file that cannot be parsed
# is a broken snapshot and not a snapshot without a pin. The lock files of
# the consumers are TOML files, and the audit reads them as such.

REAL_URL = (
    "https://github.com/gazon1/pgroups/releases/download/v0.3.0/process_kit-0.3.0-py3-none-any.whl"
)
REAL_DIGEST = "b89255d90edb8e21ecad65ea9c7d886819dc8b56efd5a0e6e3ed2c19402bea9f"


def _real_lock_text(url: str = REAL_URL, digest: str = REAL_DIGEST, version: str = "0.3.0") -> str:
    """A lock file of the shape the lock files of the consumers have: a
    header, a package of a registry and the package of the snapshot."""
    return chr(10).join(
        [
            "version = 1",
            "revision = 5",
            'requires-python = "==3.12.*"',
            "",
            "[[package]]",
            'name = "click"',
            'version = "8.1.0"',
            'source = { registry = "https://pypi.org/simple" }',
            "",
            "[[package]]",
            'name = "process-kit"',
            f'version = "{version}"',
            f'source = {{ url = "{url}" }}',
            "wheels = [",
            f'    {{ url = "{url}", hash = "sha256:{digest}" }},',
            "]",
            "",
        ]
    )


def _broken_lock_text(url: str = OLD_URL, digest: str = OLD_DIGEST) -> str:
    """A lock file that is NOT a TOML file, and that holds the fragments
    of a pin all the same: a reader of the text would find them."""
    return chr(10).join(
        [
            "version = 1",
            "",
            "[[package]]",
            'name = "process-kit"',
            'version = "0.3.0"',
            f'source = {{ url = "{url}" }}',
            "wheels = [",
            f'    {{ url = "{url}", hash = "sha256:{digest}" }},',
            "]",
            "",
            "[[package]]",
            'name = "click',
            "",
        ]
    )


def _consumer_of_the_real_format(tmp_path: Path) -> Path:
    """A consumer whose two files are the files of a consumer of the
    snapshot: the pyproject of the pin and the lock file of the shape
    the lock files of the consumers have."""
    checkout = tmp_path / "consumer"
    checkout.mkdir()
    (checkout / "pyproject.toml").write_text(
        chr(10).join(
            [
                "[project]",
                'name = "consumer"',
                "dependencies = [",
                f'    "process-kit @ {REAL_URL}#sha256={REAL_DIGEST}",',
                "]",
                "",
                "[dependency-groups]",
                'dev = ["pytest>=8"]',
                "",
            ]
        ),
        encoding="utf-8",
    )
    (checkout / "uv.lock").write_text(_real_lock_text(), encoding="utf-8")
    return checkout


def test_the_lock_file_of_a_consumer_of_the_snapshot_is_read(tmp_path: Path) -> None:
    """The lock files of the two consumers are read as the TOML files
    they are, and the pin is read out of the block of the package."""
    checkout = _consumer_of_the_real_format(tmp_path)
    pin = consumers.derive_pin(checkout, "process-kit")
    assert pin is not None
    assert pin.version == "0.3.0"
    assert pin.url == REAL_URL
    assert pin.sha256 == REAL_DIGEST
    assert pin.source == "pyproject.toml and uv.lock"


def test_a_lock_file_that_is_not_toml_is_reported(tmp_path: Path) -> None:
    """A lock file that is not a TOML file is a broken snapshot.

    The fragments of a pin are in it, and a reader of the text would
    find them and believe them: the audit reads the file as the TOML
    file it is supposed to be, and says that it is broken.
    """
    checkout = _consumer_with_lock(tmp_path)
    text = _broken_lock_text()
    assert 'name = "process-kit"' in text
    (checkout / "uv.lock").write_text(text, encoding="utf-8")
    with pytest.raises(consumers.ConsumerError, match="not a valid TOML"):
        consumers.derive_pin(checkout, "process-kit")


def test_a_pyproject_that_is_not_toml_is_reported(tmp_path: Path) -> None:
    """A pyproject that cannot be parsed is a broken snapshot, and not a
    traceback of the parser."""
    checkout = tmp_path / "consumer"
    checkout.mkdir()
    (checkout / "pyproject.toml").write_text(
        chr(10).join(
            [
                "[project]",
                'name = "consumer"',
                "dependencies = [",
                f'    "process-kit @ {OLD_URL}#sha256={OLD_DIGEST}",',
                "",
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(consumers.ConsumerError, match="not a valid TOML"):
        consumers.derive_pin(checkout, "process-kit")


def test_a_pyproject_with_a_broken_project_table_is_reported(tmp_path: Path) -> None:
    """A project that is not a table is a broken pyproject, and not a
    pyproject without dependencies."""
    checkout = tmp_path / "consumer"
    checkout.mkdir()
    (checkout / "pyproject.toml").write_text(
        chr(10).join(['project = "consumer"', "", ""]),
        encoding="utf-8",
    )
    with pytest.raises(consumers.ConsumerError, match="not a table"):
        consumers.derive_pin(checkout, "process-kit")


def test_a_pyproject_with_dependencies_that_are_not_a_list_is_reported(tmp_path: Path) -> None:
    """Dependencies that are not a list are a broken pyproject."""
    checkout = tmp_path / "consumer"
    checkout.mkdir()
    (checkout / "pyproject.toml").write_text(
        chr(10).join(
            [
                "[project]",
                'name = "consumer"',
                f'dependencies = "process-kit @ {OLD_URL}#sha256={OLD_DIGEST}"',
                "",
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(consumers.ConsumerError, match="not a list"):
        consumers.derive_pin(checkout, "process-kit")


def test_a_pyproject_with_a_dependency_that_is_not_a_requirement_is_reported(
    tmp_path: Path,
) -> None:
    """A dependency that is not a requirement is a broken pyproject, and
    not a dependency that the audit reads past."""
    checkout = tmp_path / "consumer"
    checkout.mkdir()
    (checkout / "pyproject.toml").write_text(
        chr(10).join(["[project]", 'name = "consumer"', "dependencies = [42]", ""]),
        encoding="utf-8",
    )
    with pytest.raises(consumers.ConsumerError, match="not a requirement"):
        consumers.derive_pin(checkout, "process-kit")


def test_a_lock_file_with_a_broken_package_block_is_reported(tmp_path: Path) -> None:
    """A block whose version is not a version is a broken block."""
    checkout = _consumer_with_lock(tmp_path)
    (checkout / "uv.lock").write_text(
        chr(10).join(
            [
                "[[package]]",
                'name = "process-kit"',
                "version = 3",
                f'source = {{ url = "{OLD_URL}" }}',
                "wheels = [",
                f'    {{ url = "{OLD_URL}", hash = "sha256:{OLD_DIGEST}" }},',
                "]",
                "",
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(consumers.ConsumerError, match="states no version or no wheel"):
        consumers.derive_pin(checkout, "process-kit")


def test_a_lock_file_without_a_source_url_is_reported(tmp_path: Path) -> None:
    """A package of a registry is not a pin of the wheel of a release.

    The wheel of the block carries the url of the release, and the source
    of the block says that the package comes from a registry: the two
    halves of the block disagree, and the audit says so.
    """
    checkout = _consumer_with_lock(tmp_path)
    (checkout / "uv.lock").write_text(
        chr(10).join(
            [
                "[[package]]",
                'name = "process-kit"',
                'version = "0.3.0"',
                'source = { registry = "https://pypi.org/simple" }',
                "wheels = [",
                f'    {{ url = "{OLD_URL}", hash = "sha256:{OLD_DIGEST}" }},',
                "]",
                "",
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(consumers.ConsumerError, match="no source url"):
        consumers.derive_pin(checkout, "process-kit")


def test_a_lock_file_whose_source_url_is_not_the_url_of_its_wheel_is_reported(
    tmp_path: Path,
) -> None:
    """The source of a block and the wheels of that block are one
    artifact: a wheel entry that names another url is contradictory."""
    checkout = _consumer_with_lock(tmp_path)
    (checkout / "uv.lock").write_text(
        chr(10).join(
            [
                "[[package]]",
                'name = "process-kit"',
                'version = "0.3.0"',
                'source = { url = "https://example.org/other-0.3.0-py3-none-any.whl" }',
                "wheels = [",
                f'    {{ url = "{OLD_URL}", hash = "sha256:{OLD_DIGEST}" }},',
                "]",
                "",
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(consumers.ConsumerError, match="does not match the source url"):
        consumers.derive_pin(checkout, "process-kit")


def test_a_lock_file_with_two_blocks_of_the_package_is_reported(tmp_path: Path) -> None:
    """Two blocks of one package are not a pin: the audit does not pick
    the one it reads first."""
    checkout = _consumer_with_lock(tmp_path)
    block = chr(10).join(
        [
            "[[package]]",
            'name = "process-kit"',
            'version = "0.3.0"',
            f'source = {{ url = "{OLD_URL}" }}',
            "wheels = [",
            f'    {{ url = "{OLD_URL}", hash = "sha256:{OLD_DIGEST}" }},',
            "]",
            "",
        ]
    )
    (checkout / "uv.lock").write_text(block + block, encoding="utf-8")
    with pytest.raises(consumers.ConsumerError, match="blocks of process-kit"):
        consumers.derive_pin(checkout, "process-kit")


def test_a_lock_file_with_two_digests_for_one_url_is_reported(tmp_path: Path) -> None:
    """Two wheels of one url with two digests are two artifacts, and the
    audit does not pick one of them."""
    checkout = _consumer_with_lock(tmp_path)
    (checkout / "uv.lock").write_text(
        chr(10).join(
            [
                "[[package]]",
                'name = "process-kit"',
                'version = "0.3.0"',
                f'source = {{ url = "{OLD_URL}" }}',
                "wheels = [",
                f'    {{ url = "{OLD_URL}", hash = "sha256:{OLD_DIGEST}" }},',
                f'    {{ url = "{OLD_URL}", hash = "sha256:{"b" * 64}" }},',
                "]",
                "",
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(consumers.ConsumerError, match="different digests"):
        consumers.derive_pin(checkout, "process-kit")


def test_a_lock_file_with_a_contradictory_wheel_url_is_reported(tmp_path: Path) -> None:
    """A wheel entry that points at another URL makes the snapshot contradictory."""
    checkout = _consumer_with_lock(tmp_path)
    other_url = "https://another.example.com/process_kit-0.4.0-py3-none-any.whl"
    (checkout / "uv.lock").write_text(
        chr(10).join(
            [
                "[[package]]",
                'name = "process-kit"',
                'version = "0.4.0"',
                f'source = {{ url = "{OLD_URL}" }}',
                "wheels = [",
                f'    {{ url = "{OLD_URL}", hash = "sha256:{OLD_DIGEST}" }},',
                f'    {{ url = "{other_url}", hash = "sha256:{"a" * 64}" }},',
                "]",
                "",
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(consumers.ConsumerError, match="does not match the source url"):
        consumers.derive_pin(checkout, "process-kit")


def test_the_command_line_reports_a_broken_lock_file(tmp_path: Path, capsys) -> None:
    """A lock file that is broken is a FAIL of the check, and not a
    traceback of the parser of TOML."""
    checkout = _consumer_of_the_snapshot(tmp_path)
    (checkout / "uv.lock").write_text(_broken_lock_text(), encoding="utf-8")
    code = main(
        [
            "--manifest",
            str(MANIFEST),
            "check",
            "--consumer",
            f"chatgpt-use={checkout}",
        ]
    )
    said = capsys.readouterr().out
    assert code == 1
    assert "Traceback" not in said
    assert "not a valid TOML" in said


def test_the_command_line_publishes_no_patch_when_the_metadata_is_broken(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    """The proposal of a consumer whose metadata is broken is not a
    patch, and it is not a traceback of the parser of TOML."""
    published = _published(tmp_path)
    manifest_path = tmp_path / "compatibility.toml"
    manifest_path.write_text(
        _release_manifest(tmp_path, "0.4.0", artifact.describe(published).sha256),
        encoding="utf-8",
    )
    checkout = _consumer_with_lock(tmp_path)
    (checkout / "uv.lock").write_text(_broken_lock_text(), encoding="utf-8")
    _resolver(tmp_path, monkeypatch)
    code = main(
        [
            "--manifest",
            str(manifest_path),
            "propose-updates",
            "--consumer",
            "chatgpt-use",
            "--wheel",
            str(_wheel(tmp_path)),
            "--checkout",
            str(checkout),
        ]
    )
    said = capsys.readouterr().out
    assert code == 1
    assert "Traceback" not in said
    assert "FAIL  proposal" in said
    assert "not a valid TOML" in said


# THE SELECTION OF THE SUITES: a suite that the manifest does not hold runs
# nothing, and a suite that was asked for and did not run is not a pass.


def test_a_suite_that_the_manifest_does_not_hold_is_refused(capsys) -> None:
    """An unknown suite runs nothing at all, and a check that ran
    nothing is not a check that passed."""
    code = main(["--manifest", str(MANIFEST), "check", "--suite", "nothing"])
    said = capsys.readouterr().out
    assert code == 1
    assert "there is no suite named nothing" in said


def test_a_selected_consumer_suite_without_a_checkout_is_unavailable(
    tmp_path: Path, capsys
) -> None:
    """The suite was asked for and the checkout it needs was not given:
    the evidence is missing, and a missing evidence is not a green."""
    code = main(
        [
            "--manifest",
            str(MANIFEST),
            "check",
            "--suite",
            "chatgpt-use-parity",
        ]
    )
    said = capsys.readouterr().out
    assert code == 1
    line = _line_of(said, "chatgpt-use-parity")
    assert line.startswith("UNAVAILABLE")
    assert "checkout of chatgpt-use" in said


def test_a_selected_suite_that_did_not_run_is_not_green(tmp_path: Path, capsys) -> None:
    """A suite that was asked for and did not run keeps the gate from
    being green: it was not asked for, and it did not happen."""
    checkout = _consumer_of_the_snapshot(tmp_path)
    (checkout / "tests").mkdir()
    (checkout / "tests" / "test_process_kit.py").write_text(
        chr(10).join(["def test_it_passes():", "    assert True", ""]), encoding="utf-8"
    )
    manifest = _manifest_with(tmp_path)
    code = main(
        [
            "--manifest",
            str(manifest),
            "check",
            "--consumer",
            f"chatgpt-use={checkout}",
            "--suite",
            "chatgpt-use-parity",
        ]
    )
    said = capsys.readouterr().out
    assert code == 1
    line = _line_of(said, "chatgpt-use-parity")
    assert line.startswith("SKIPPED")


def test_a_selected_suite_that_ran_is_green(tmp_path: Path, capsys) -> None:
    """The same suite, asked for and run: the answer is a pass, and the
    gate is green."""
    checkout = _consumer_of_the_snapshot(tmp_path)
    (checkout / "tests").mkdir()
    (checkout / "tests" / "test_process_kit.py").write_text(
        chr(10).join(["def test_it_passes():", "    assert True", ""]), encoding="utf-8"
    )
    manifest = _manifest_with(tmp_path)
    code = main(
        [
            "--manifest",
            str(manifest),
            "check",
            "--consumer",
            f"chatgpt-use={checkout}",
            "--suite",
            "chatgpt-use-parity",
            "--run-suites",
        ]
    )
    said = capsys.readouterr().out
    assert code == 0, said
    line = _line_of(said, "chatgpt-use-parity")
    assert line.startswith("PASS")


def test_the_plain_check_without_the_checkouts_of_the_consumers_is_green(capsys) -> None:
    """The local check of the snapshot itself does not need the checkouts
    of the consumers, and it is green."""
    code = main(["--manifest", str(MANIFEST), "check"])
    said = capsys.readouterr().out
    assert code == 0, said


def test_the_release_update_gate_fails_when_the_parity_suite_fails(tmp_path: Path, capsys) -> None:
    """The workflow-shaped parity gate is fail-closed on a red suite.

    The release-update workflow runs the consumer parity suite against the
    exact candidate wheel before proposing a pin update. A failing suite
    must fail that command, so the workflow cannot continue to proposal.
    """
    checkout = tmp_path / "consumer"
    (checkout / "tests").mkdir(parents=True)
    (checkout / "tests" / "test_process_kit.py").write_text(
        chr(10).join(["def test_it_fails():", "    assert False", ""]), encoding="utf-8"
    )
    manifest_text = _manifest_text().replace(
        chr(10).join(
            [
                "paths = [",
                '    "tests/python/test_process_kit.py",',
                '    "tests/python/test_process_lifecycle.py",',
                '    "tests/python/test_process_output.py",',
                "]",
            ]
        ),
        'paths = ["tests/test_process_kit.py"]',
    )
    with tempfile.TemporaryDirectory() as directory:
        manifest = Path(directory) / "compatibility.toml"
        manifest.write_text(manifest_text, encoding="utf-8")
        code = main(
            [
                "--manifest",
                str(manifest),
                "check",
                "--artifact",
                str(_wheel(tmp_path)),
                "--consumer",
                f"chatgpt-use={checkout}",
                "--suite",
                "chatgpt-use-parity",
                "--run-suites",
            ]
        )
    said = capsys.readouterr().out
    assert code == 1
    assert _line_of(said, "chatgpt-use-parity").startswith("FAIL")


def test_the_release_update_gate_fails_when_the_parity_suite_is_unavailable(
    tmp_path: Path, capsys
) -> None:
    """The workflow-shaped parity gate is fail-closed when the suite is missing."""
    checkout = tmp_path / "consumer"
    checkout.mkdir()
    code = main(
        [
            "--manifest",
            str(MANIFEST),
            "check",
            "--artifact",
            str(_wheel(tmp_path)),
            "--consumer",
            f"chatgpt-use={checkout}",
            "--suite",
            "chatgpt-use-parity",
            "--run-suites",
        ]
    )
    said = capsys.readouterr().out
    assert code == 1
    assert _line_of(said, "chatgpt-use-parity").startswith("UNAVAILABLE")


def test_the_release_update_gate_fails_when_the_parity_suite_did_not_run(
    tmp_path: Path, capsys
) -> None:
    """The workflow-shaped parity gate is fail-closed when the suite was not run."""
    checkout = _consumer_of_the_snapshot(tmp_path)
    (checkout / "tests").mkdir()
    (checkout / "tests" / "test_process_kit.py").write_text(
        chr(10).join(["def test_it_passes():", "    assert True", ""]), encoding="utf-8"
    )
    manifest = _manifest_with(tmp_path)
    code = main(
        [
            "--manifest",
            str(manifest),
            "check",
            "--artifact",
            str(_wheel(tmp_path)),
            "--consumer",
            f"chatgpt-use={checkout}",
            "--suite",
            "chatgpt-use-parity",
        ]
    )
    said = capsys.readouterr().out
    assert code == 1
    assert _line_of(said, "chatgpt-use-parity").startswith("SKIPPED")


def _process_running(pid: int) -> bool:
    """True when the process exists and is not a zombie."""
    try:
        data = Path(f"/proc/{pid}/stat").read_bytes()
    except FileNotFoundError:
        return False
    except OSError:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        return True
    rparen = data.rfind(b") ")
    if rparen < 0:
        return True
    return data[rparen + 2 : rparen + 3] != b"Z"


def _wait_until_gone(pid: int, *, seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if not _process_running(pid):
            return True
        # A small poll interval; the condition above is the synchronization.
        time.sleep(0.05)
    return not _process_running(pid)


def _kill_leftover(pid: int | None) -> None:
    if pid is None:
        return
    with contextlib.suppress(ProcessLookupError):
        os.kill(pid, signal.SIGKILL)


def test_a_timed_out_suite_stops_its_whole_process_group(tmp_path: Path) -> None:
    """A timeout that leaves a grandchild behind is a leak, not a timeout.

    The suite is a process that starts another process and then sleeps
    past the limit. After the timeout the whole process group must be
    gone: the direct child and the grandchild it started.
    """
    import threading
    import time

    from release_audit import cli

    pid_file = tmp_path / "grandchild.pid"
    ready_file = tmp_path / "grandchild.ready"
    script = tmp_path / "hang.py"
    script.write_text(
        "\n".join(
            [
                "import os, subprocess, sys, time",
                f"pid_file = {str(pid_file)!r}",
                f"ready_file = {str(ready_file)!r}",
                "grandchild = (",
                "    'import os, sys, time\\n'",
                "    'open(sys.argv[1], \"w\").write(str(os.getpid()))\\n'",
                '    \'open(sys.argv[2], "w").write("ready")\\n\'',
                "    'time.sleep(300)\\n'",
                ")",
                "subprocess.Popen([sys.executable, '-c', grandchild, pid_file, ready_file])",
                "time.sleep(300)",
                "",
            ]
        ),
        encoding="utf-8",
    )

    grandchild: int | None = None
    result: dict[str, tuple[int, str]] = {}

    def run_it() -> None:
        result["value"] = cli._run((sys.executable, str(script), str(pid_file)), tmp_path, 5.0)

    try:
        runner = threading.Thread(target=run_it)
        runner.start()

        deadline = time.monotonic() + 30
        while not ready_file.exists() or not pid_file.exists():
            if not runner.is_alive() and "value" in result:
                break
            if time.monotonic() > deadline:
                break
            time.sleep(0.05)

        runner.join(timeout=30)
        assert not runner.is_alive(), "the timed-out run did not return"

        assert ready_file.exists(), "the grandchild did not become ready"
        assert pid_file.exists(), "the grandchild pid was not recorded"
        grandchild = int(pid_file.read_text(encoding="utf-8").strip())

        code, output = result["value"]
        assert code == 124
        assert "did not finish in 5.0 seconds" in output
        assert _wait_until_gone(grandchild, seconds=5), (
            f"the grandchild {grandchild} is still running after timeout"
        )
    finally:
        if grandchild is None and pid_file.exists():
            with contextlib.suppress(Exception):
                grandchild = int(pid_file.read_text(encoding="utf-8").strip())
        _kill_leftover(grandchild)


def test_a_timed_out_resolver_stops_its_whole_process_group(tmp_path: Path, monkeypatch) -> None:
    """The lock resolver uses the same bounded run and leaves no orphan."""
    import stat
    import threading
    import time

    from release_audit import propose

    pid_file = tmp_path / "grandchild.pid"
    ready_file = tmp_path / "grandchild.ready"
    resolver = tmp_path / "uv"
    resolver.write_text(
        "#!/usr/bin/env python3\n"
        "import os, subprocess, sys, time\n"
        f"pid_file = {str(pid_file)!r}\n"
        f"ready_file = {str(ready_file)!r}\n"
        "grandchild = (\n"
        "    'import os, sys, time\\n'"
        "    'open(sys.argv[1], \"w\").write(str(os.getpid()))\\n'"
        '    \'open(sys.argv[2], "w").write("ready")\\n\''
        "    'time.sleep(300)\\n'"
        ")\n"
        "subprocess.Popen([sys.executable, '-c', grandchild, pid_file, ready_file])\n"
        "time.sleep(300)\n",
        encoding="utf-8",
    )
    resolver.chmod(resolver.stat().st_mode | stat.S_IXUSR)

    monkeypatch.setattr(propose, "UV", str(resolver))
    monkeypatch.setattr(propose, "LOCK_TIMEOUT", 5.0)

    grandchild: int | None = None
    result: dict[str, tuple[int, str]] = {}

    def run_it() -> None:
        result["value"] = propose._uv(["lock"], tmp_path)

    try:
        runner = threading.Thread(target=run_it)
        runner.start()

        deadline = time.monotonic() + 30
        while not ready_file.exists() or not pid_file.exists():
            if not runner.is_alive() and "value" in result:
                break
            if time.monotonic() > deadline:
                break
            time.sleep(0.05)

        runner.join(timeout=30)
        assert not runner.is_alive(), "the timed-out run did not return"

        assert ready_file.exists(), "the grandchild did not become ready"
        assert pid_file.exists(), "the grandchild pid was not recorded"
        grandchild = int(pid_file.read_text(encoding="utf-8").strip())

        code, output = result["value"]
        assert code == 124
        assert "did not finish in 5.0 seconds" in output
        assert _wait_until_gone(grandchild, seconds=5), (
            f"the grandchild {grandchild} is still running after timeout"
        )
    finally:
        if grandchild is None and pid_file.exists():
            with contextlib.suppress(Exception):
                grandchild = int(pid_file.read_text(encoding="utf-8").strip())
        _kill_leftover(grandchild)


def test_a_missing_command_is_reported_not_raised(tmp_path: Path) -> None:
    """A command that is not there is a controlled failure, not an exception."""
    from release_audit import cli

    code, output = cli._run(("definitely-not-a-real-command",), tmp_path, 1.0)
    assert code == 127
    assert "definitely-not-a-real-command" in output


def test_a_completed_command_returns_its_exit_code_and_output(tmp_path: Path) -> None:
    """The bounded run keeps the result of a command that finishes."""
    from release_audit import cli

    code, output = cli._run(
        (sys.executable, "-c", "import sys; print('hello'); sys.exit(3)"),
        tmp_path,
        5.0,
    )
    assert code == 3
    assert "hello" in output


def test_a_large_stdout_is_drained_and_only_the_tail_is_kept(tmp_path: Path) -> None:
    """A chatty command does not fill memory, and the end of stdout remains."""
    from release_audit import process

    # More output than the limit, but small enough to be fast.
    total = 2000
    script = (
        "import sys\n"
        f"for i in range({total}):\n"
        "    print(f'OUT-LINE-{i:04d}')\n"
        "print('OUT-END')\n"
    )
    code, output = process.run(
        (sys.executable, "-c", script),
        cwd=tmp_path,
        timeout=30.0,
        limit=200,
    )
    assert code == 0
    assert len(output.encode("utf-8")) <= 200
    assert "OUT-END" in output
    # The beginning was larger than the kept tail and must not be retained.
    assert "OUT-LINE-0000" not in output


def test_a_large_stderr_is_drained_and_only_the_tail_is_kept(tmp_path: Path) -> None:
    """A chatty stderr does not fill memory, and the end of stderr remains."""
    from release_audit import process

    total = 2000
    script = (
        "import sys\n"
        f"for i in range({total}):\n"
        "    print(f'ERR-LINE-{i:04d}', file=sys.stderr)\n"
        "print('ERR-END', file=sys.stderr)\n"
    )
    code, output = process.run(
        (sys.executable, "-c", script),
        cwd=tmp_path,
        timeout=30.0,
        limit=200,
    )
    assert code == 0
    assert len(output.encode("utf-8")) <= 200
    assert "ERR-END" in output
    assert "ERR-LINE-0000" not in output


def test_large_output_on_both_streams_is_drained_without_deadlock(tmp_path: Path) -> None:
    """Both streams may be noisy at once; the run drains them and finishes."""
    from release_audit import process

    total = 1500
    script = (
        "import sys\n"
        f"for i in range({total}):\n"
        "    print(f'OUT-{i:04d}')\n"
        "    print(f'ERR-{i:04d}', file=sys.stderr)\n"
        "print('OUT-LAST')\n"
        "print('ERR-LAST', file=sys.stderr)\n"
    )
    code, output = process.run(
        (sys.executable, "-c", script),
        cwd=tmp_path,
        timeout=30.0,
        limit=400,
    )
    assert code == 0
    assert len(output.encode("utf-8")) <= 400
    # The tail of each stream is diagnostic data; both must survive.
    assert "OUT-LAST" in output
    assert "ERR-LAST" in output


def test_a_large_output_keeps_the_exit_code(tmp_path: Path) -> None:
    """Bounding the output does not change the exit code of the command."""
    from release_audit import process

    script = "import sys\nfor i in range(2000):\n    print(f'LINE-{i:04d}')\nsys.exit(7)\n"
    code, output = process.run(
        (sys.executable, "-c", script),
        cwd=tmp_path,
        timeout=30.0,
        limit=128,
    )
    assert code == 7
    assert len(output.encode("utf-8")) <= 128
    assert "LINE-1999" in output


def test_a_large_output_does_not_grow_process_memory(tmp_path: Path) -> None:
    """The saved output is bounded even when the command writes much more."""
    import tracemalloc

    from release_audit import process

    script = "import sys\nfor i in range(200000):\n    print('X' * 100)\nprint('THE-END')\n"
    tracemalloc.start()
    code, output = process.run(
        (sys.executable, "-c", script),
        cwd=tmp_path,
        timeout=60.0,
        limit=256,
    )
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert code == 0
    assert "THE-END" in output
    assert len(output.encode("utf-8")) <= 256
    # The command produced ~20 MB of output; the runner must not retain it.
    assert peak < 8 * 1024 * 1024


def test_a_successful_command_does_not_leave_its_process_group_running(
    tmp_path: Path,
) -> None:
    """A command that exits 0 must not leave descendants behind.

    The direct child spawns a grandchild in the same process group, closes
    inherited stdio for that grandchild, and exits successfully. The runner
    must reap the direct child, stop the leftover group, and still return the
    direct child's exit code and output.
    """
    from release_audit import process

    pid_file = tmp_path / "grandchild.pid"
    ready_file = tmp_path / "grandchild.ready"
    script = "\n".join(
        [
            "import os, subprocess, sys, time",
            f"pid_file = {str(pid_file)!r}",
            f"ready_file = {str(ready_file)!r}",
            "grandchild = (",
            "    'import os, sys, time\\n'",
            "    'open(sys.argv[1], \"w\").write(str(os.getpid()))\\n'",
            '    \'open(sys.argv[2], "w").write("ready")\\n\'',
            "    'time.sleep(300)\\n'",
            ")",
            "subprocess.Popen(",
            "    [sys.executable, '-c', grandchild, pid_file, ready_file],",
            "    stdout=subprocess.DEVNULL,",
            "    stderr=subprocess.DEVNULL,",
            ")",
            "deadline = time.monotonic() + 30",
            "while not os.path.exists(ready_file):",
            "    if time.monotonic() > deadline:",
            "        raise SystemExit('grandchild did not become ready')",
            "    time.sleep(0.02)",
            "print('direct-ok')",
            "sys.stdout.flush()",
            "os._exit(0)",
            "",
        ]
    )

    grandchild: int | None = None
    try:
        code, output = process.run(
            (sys.executable, "-c", script),
            cwd=tmp_path,
            timeout=30.0,
            limit=4000,
        )

        assert ready_file.exists(), "the grandchild did not become ready"
        assert pid_file.exists(), "the grandchild pid was not recorded"
        grandchild = int(pid_file.read_text(encoding="utf-8").strip())
        assert code == 0
        assert "direct-ok" in output
        assert _wait_until_gone(grandchild, seconds=5), (
            f"the grandchild {grandchild} is still running after a successful command"
        )
    finally:
        if grandchild is None and pid_file.exists():
            with contextlib.suppress(Exception):
                grandchild = int(pid_file.read_text(encoding="utf-8").strip())
        _kill_leftover(grandchild)


def test_a_wheel_of_another_package_is_refused_by_the_verification(tmp_path: Path, capsys) -> None:
    """The verification of an artifact holds the package of the wheel to
    the package of the snapshot."""
    code = main(
        [
            "--manifest",
            str(MANIFEST),
            "verify-artifact",
            "--wheel",
            str(_other_wheel(tmp_path)),
        ]
    )
    said = capsys.readouterr().out
    assert code == 1
    assert "the artifact is other-kit and not process-kit" in said


def test_the_wheel_of_the_package_is_accepted_by_the_verification(tmp_path: Path, capsys) -> None:
    """The right wheel is still a pass, and it is still reported with its
    version and its digest."""
    wheel = _wheel(tmp_path)
    code = main(["--manifest", str(MANIFEST), "verify-artifact", "--wheel", str(wheel)])
    said = capsys.readouterr().out
    assert code == 0, said
    assert "PASS  artifact" in said


def test_a_digest_that_is_not_the_digest_of_the_wheel_is_refused(tmp_path: Path, capsys) -> None:
    """The digest that was expected is the digest of the bytes."""
    code = main(
        [
            "--manifest",
            str(MANIFEST),
            "verify-artifact",
            "--wheel",
            str(_wheel(tmp_path)),
            "--expect-sha256",
            "0" * 64,
        ]
    )
    said = capsys.readouterr().out
    assert code == 1
    assert "the digest is" in said


def test_a_version_that_is_not_the_version_of_the_wheel_is_refused(tmp_path: Path, capsys) -> None:
    """The version that was expected is the version of the wheel."""
    code = main(
        [
            "--manifest",
            str(MANIFEST),
            "verify-artifact",
            "--wheel",
            str(_wheel(tmp_path)),
            "--expect-version",
            "9.9.9",
        ]
    )
    said = capsys.readouterr().out
    assert code == 1
    assert "the version is" in said


def test_a_damaged_wheel_is_a_failure_and_not_a_traceback(tmp_path: Path, capsys) -> None:
    """A wheel that is not a wheel is said so, and the audit does not fall
    over on it."""
    damaged = tmp_path / "process_kit-0.4.0-py3-none-any.whl"
    damaged.write_bytes(b"this is not a wheel at all")
    code = main(
        [
            "--manifest",
            str(MANIFEST),
            "verify-artifact",
            "--wheel",
            str(damaged),
        ]
    )
    said = capsys.readouterr().out
    assert code == 1
    assert "is not a wheel" in said
    assert "Traceback" not in said


def test_a_wheel_with_a_damaged_metadata_is_a_failure(tmp_path: Path, capsys) -> None:
    """A wheel whose metadata names nothing is not an artifact of this
    package."""
    path = tmp_path / "process_kit-0.4.0-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("process_kit-0.4.0.dist-info/METADATA", "Metadata-Version: 2.1\n")
    code = main(["--manifest", str(MANIFEST), "verify-artifact", "--wheel", str(path)])
    said = capsys.readouterr().out
    assert code == 1
    assert "does not name itself" in said
    assert "Traceback" not in said


def test_a_wheel_with_a_metadata_that_is_not_text_is_a_failure(tmp_path: Path, capsys) -> None:
    """A metadata that is not UTF-8 is a damaged artifact, and the audit
    says so instead of falling over on it."""
    path = tmp_path / "process_kit-0.4.0-py3-none-any.whl"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("process_kit-0.4.0.dist-info/METADATA", b"\xff\xfe\x00\x01")
    code = main(["--manifest", str(MANIFEST), "verify-artifact", "--wheel", str(path)])
    said = capsys.readouterr().out
    assert code == 1
    assert "not UTF-8" in said
    assert "Traceback" not in said


# THE NAMES OF THE MANIFEST: they are the names of the CLI, the parts of a
# matrix of a workflow and the names of the suites. A name that is not a
# name is a value that cannot be carried safely.


def test_a_consumer_with_a_name_that_is_not_a_name_is_refused() -> None:
    text = _manifest_text().replace('name = "chatgpt-use"', 'name = "chatgpt use"', 1)
    with pytest.raises(ManifestError, match="is not a name"):
        load_text(text)


def test_a_suite_with_a_name_that_is_not_a_name_is_refused() -> None:
    text = _manifest_text().replace('name = "contract-matrix"', 'name = "contract matrix"', 1)
    with pytest.raises(ManifestError, match="is not a name"):
        load_text(text)


def test_a_release_with_a_url_that_is_not_a_release_url_is_refused() -> None:
    text = _manifest_text().replace(
        "https://github.com/gazon1/pgroups/releases/download/v0.4.0",
        "https://example.org/releases/download/v0.4.0",
    )
    with pytest.raises(ManifestError, match="not the URL of a release"):
        load_text(text)


def test_a_release_whose_url_is_not_the_wheel_of_the_package_is_refused() -> None:
    text = _manifest_text().replace(
        "process_kit-0.4.0-py3-none-any.whl",
        "other_kit-0.4.0-py3-none-any.whl",
    )
    with pytest.raises(ManifestError, match="not the wheel of process-kit"):
        load_text(text)


def test_a_version_that_is_not_a_version_is_refused() -> None:
    text = _manifest_text().replace('version = "0.4.0"', 'version = "the latest"', 1)
    with pytest.raises(ManifestError, match="not a version"):
        load_text(text)


def test_a_consumer_that_is_named_twice_is_refused() -> None:
    text = _manifest_text().replace(
        '[[consumer]]\nname = "agent-isolation"',
        chr(10).join(
            [
                "[[consumer]]",
                'name = "chatgpt-use"',
                'repository = "gazon1/chatgpt-use"',
                'commit = "e38514acc993bdcc014143e979ce3db2d7ff2785"',
                'default_branch = "main"',
                'release = "0.3.0"',
                "",
                "[[consumer]]",
                'name = "agent-isolation"',
            ]
        ),
    )
    with pytest.raises(ManifestError, match="named twice"):
        load_text(text)


def test_a_suite_that_is_named_twice_is_refused() -> None:
    text = _manifest_text().replace(
        '[[suite]]\nname = "library"',
        chr(10).join(
            [
                "[[suite]]",
                'name = "contract-matrix"',
                'evidence = "static"',
                'paths = ["tests/test_contract_matrix.py"]',
                "",
                "[[suite]]",
                'name = "library"',
            ]
        ),
    )
    with pytest.raises(ManifestError, match="named twice"):
        load_text(text)


def test_a_release_that_is_named_twice_is_refused() -> None:
    text = (
        _manifest_text()
        + chr(10)
        + chr(10).join(
            [
                "[[release]]",
                'version = "0.3.0"',
                'url = "https://github.com/gazon1/pgroups/releases/download/v0.3.0/'
                'process_kit-0.3.0-py3-none-any.whl"',
                'sha256 = "b89255d90edb8e21ecad65ea9c7d886819dc8b56efd5a0e6e3ed2c19402bea9f"',
                "",
            ]
        )
    )
    with pytest.raises(ManifestError, match="named twice"):
        load_text(text)


# --------------------------------------------------------------------------
# The artifact that is offered: its install metadata is part of it.
# --------------------------------------------------------------------------


def _members_of(
    version: str = "0.4.0",
    metadata: str | None = None,
    wheel: str | None = None,
    entry_points: str | None = None,
    record: str | None = None,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    """The members of a wheel of the package."""
    members = {
        "process_kit/__init__.py": "",
        f"process_kit-{version}.dist-info/METADATA": (
            _metadata_of(version) if metadata is None else metadata
        ),
        f"process_kit-{version}.dist-info/WHEEL": (
            chr(10).join(["Wheel-Version: 1.0", "Generator: uv 0.9.0", ""])
            if wheel is None
            else wheel
        ),
        f"process_kit-{version}.dist-info/RECORD": (
            "process_kit/__init__.py,," + chr(10) if record is None else record
        ),
    }
    if entry_points is not None:
        members[f"process_kit-{version}.dist-info/entry_points.txt"] = entry_points
    if extra is not None:
        members.update(extra)
    return members


def _wheel_of(tmp_path: Path, members: dict[str, str], name: str = "wheel.whl") -> Path:
    """A wheel with exactly those members."""
    path = tmp_path / name
    with zipfile.ZipFile(path, "w") as archive:
        for member, content in members.items():
            archive.writestr(member, content)
    return path


@pytest.mark.parametrize(
    "changed",
    [
        {"metadata": _metadata_of("0.4.0") + "Requires-Dist: click>=8" + chr(10)},
        {"metadata": _metadata_of("0.4.0") + "Requires-Python: >=3.13" + chr(10)},
        {"wheel": chr(10).join(["Wheel-Version: 1.0", "Generator: uv 0.9.1", ""])},
        {"entry_points": chr(10).join(["[console_scripts]", "process-kit = kit.cli:main", ""])},
    ],
    ids=["requires-dist", "requires-python", "wheel", "entry-points"],
)
def test_the_install_metadata_is_part_of_the_artifact(tmp_path: Path, changed: dict) -> None:
    """Two wheels that install differently are two artifacts.

    The code of the two wheels is the same and the metadata that says
    what is installed with them is not: a wheel that asks for another
    dependency, or that runs another command, is not the artifact that
    was checked.
    """
    same = _wheel_of(tmp_path, _members_of(), "same.whl")
    other = _wheel_of(tmp_path, _members_of(**changed), "other.whl")
    assert artifact.code(same.read_bytes(), str(same)) != artifact.code(
        other.read_bytes(), str(other)
    )


def test_the_record_of_a_wheel_is_not_the_artifact(tmp_path: Path) -> None:
    """The RECORD holds the checksums of one build, and not the artifact."""
    one = _wheel_of(tmp_path, _members_of(record="the build of one"), "one.whl")
    other = _wheel_of(tmp_path, _members_of(record="the build of another"), "other.whl")
    assert artifact.code(one.read_bytes(), str(one)) == artifact.code(
        other.read_bytes(), str(other)
    )


def test_two_wheels_that_differ_only_by_executable_mode_are_not_the_same(
    tmp_path: Path,
) -> None:
    """An executable script and a non-executable one install differently."""

    def make(name: str, executable: bool) -> Path:
        path = tmp_path / name
        with zipfile.ZipFile(path, "w") as archive:
            for member, content in _members_of().items():
                archive.writestr(member, content)
            info = zipfile.ZipInfo("process_kit/cli.sh")
            info.create_system = 3
            info.external_attr = (0o100755 if executable else 0o100644) << 16
            archive.writestr(info, "#!/bin/sh\necho hi\n")
        return path

    plain = make("plain.whl", executable=False)
    executable = make("exec.whl", executable=True)
    same = make("plain2.whl", executable=False)

    assert artifact.code(plain.read_bytes(), str(plain)) != artifact.code(
        executable.read_bytes(), str(executable)
    )
    # Sanity: the same mode is still the same artifact.
    assert artifact.code(plain.read_bytes(), str(plain)) == artifact.code(
        same.read_bytes(), str(same)
    )


def test_a_wheel_with_duplicate_member_names_is_refused(tmp_path: Path) -> None:
    """A ZIP with the same name twice is ambiguous and not an artifact."""
    path = tmp_path / "dup.whl"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("process_kit/__init__.py", "one\n")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            archive.writestr("process_kit/__init__.py", "two\n")
    path.write_bytes(buf.getvalue())
    with pytest.raises(artifact.ArtifactError, match="more than once"):
        artifact.code(path.read_bytes(), str(path))


def test_a_wheel_with_duplicate_record_is_refused(tmp_path: Path) -> None:
    """A duplicate RECORD is ambiguous too, even though RECORD is not compared."""
    path = tmp_path / "dup-record.whl"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("process_kit/__init__.py", "")
        archive.writestr("process_kit-0.4.0.dist-info/METADATA", _metadata_of("0.4.0"))
        archive.writestr("process_kit-0.4.0.dist-info/RECORD", "one\n")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            archive.writestr("process_kit-0.4.0.dist-info/RECORD", "two\n")
    path.write_bytes(buf.getvalue())
    with pytest.raises(artifact.ArtifactError, match="more than once"):
        artifact.code(path.read_bytes(), str(path))


def test_a_file_that_is_added_or_removed_is_another_artifact(tmp_path: Path) -> None:
    """A wheel that holds a file more or less is another artifact."""
    plain = _wheel_of(tmp_path, _members_of(), "plain.whl")
    more = _wheel_of(
        tmp_path,
        _members_of(extra={"process_kit/extra.py": "the extra"}),
        "more.whl",
    )
    assert artifact.code(plain.read_bytes(), str(plain)) != artifact.code(
        more.read_bytes(), str(more)
    )


def test_a_published_wheel_with_another_install_metadata_is_refused(tmp_path: Path) -> None:
    """The published release must be the artifact that was evaluated.

    A release whose metadata says something else installs differently,
    and a proposal that offers it offers an artifact that was not
    checked.
    """
    published = _published(
        tmp_path,
        metadata=_metadata_of("0.4.0") + "Requires-Dist: click>=8" + chr(10),
    )
    manifest = load_text(_release_manifest(tmp_path, "0.4.0", artifact.describe(published).sha256))
    wheel = _wheel(tmp_path)
    with pytest.raises(propose.ProposalError, match="does not carry the code"):
        propose.propose(manifest, "chatgpt-use", wheel)


def test_a_published_wheel_with_different_executable_mode_is_refused(
    tmp_path: Path,
) -> None:
    """Same bytes and names but different install mode is a different artifact."""
    published_dir = tmp_path / "releases" / "download" / "v0.4.0"
    published_dir.mkdir(parents=True, exist_ok=True)
    published = published_dir / "process_kit-0.4.0-py3-none-any.whl"
    with zipfile.ZipFile(published, "w") as archive:
        archive.writestr("process_kit-0.4.0.dist-info/METADATA", _metadata_of("0.4.0"))
        script = zipfile.ZipInfo("process_kit/cli.sh")
        script.create_system = 3
        script.external_attr = (0o100644) << 16
        archive.writestr(script, "#!/bin/sh\necho hi\n")
        archive.writestr("process_kit/__init__.py", "")
        archive.writestr("process_kit-0.4.0.dist-info/RECORD", "x\n")

    manifest = load_text(_release_manifest(tmp_path, "0.4.0", artifact.describe(published).sha256))

    candidate = tmp_path / "candidate.whl"
    with zipfile.ZipFile(candidate, "w") as archive:
        archive.writestr("process_kit-0.4.0.dist-info/METADATA", _metadata_of("0.4.0"))
        script = zipfile.ZipInfo("process_kit/cli.sh")
        script.create_system = 3
        script.external_attr = (0o100755) << 16
        archive.writestr(script, "#!/bin/sh\necho hi\n")
        archive.writestr("process_kit/__init__.py", "")
        archive.writestr("process_kit-0.4.0.dist-info/RECORD", "y\n")

    with pytest.raises(propose.ProposalError, match="does not carry the code"):
        propose.propose(manifest, "chatgpt-use", candidate)


# --------------------------------------------------------------------------
# The dependency snapshot: every declaration of the package is read.
# --------------------------------------------------------------------------


OTHER_PIN = (
    "process-kit @ https://example.org/process_kit-0.4.0-py3-none-any.whl#sha256=" + "b" * 64
)


def _pyproject_of(
    dependencies: list[str] | None = None,
    optional: list[str] | None = None,
    groups: list[str] | None = None,
) -> str:
    """A pyproject with those dependencies in those places."""
    lines = ["[project]", 'name = "consumer"', "dependencies = ["]
    for dependency in dependencies or []:
        lines.append(f'    "{dependency}",')
    lines.append("]")
    if optional is not None:
        lines += ["", "[project.optional-dependencies]", "extra = ["]
        for dependency in optional:
            lines.append(f'    "{dependency}",')
        lines.append("]")
    if groups is not None:
        lines += ["", "[dependency-groups]", "dev = ["]
        for dependency in groups:
            lines.append(f'    "{dependency}",')
        lines.append("]")
    return chr(10).join(lines) + chr(10)


def _consumer_of(tmp_path: Path, body: str) -> Path:
    """A consumer whose pyproject is that text."""
    checkout = tmp_path / "consumer"
    checkout.mkdir(exist_ok=True)
    (checkout / "pyproject.toml").write_text(body, encoding="utf-8")
    return checkout


def test_one_declaration_of_the_package_is_one_pin(tmp_path: Path) -> None:
    """The pin of a consumer is the pin its metadata states."""
    checkout = _consumer_of(tmp_path, _pyproject_of([OLD_PIN]))
    pin = consumers.derive_pin(checkout, "process-kit")
    assert pin is not None
    assert pin.version == "0.3.0"
    assert pin.sha256 == "a" * 64


def test_two_declarations_of_the_same_artifact_are_one_pin(tmp_path: Path) -> None:
    """The same artifact stated twice is one declaration written twice."""
    checkout = _consumer_of(tmp_path, _pyproject_of([OLD_PIN], groups=[OLD_PIN]))
    pin = consumers.derive_pin(checkout, "process-kit")
    assert pin is not None
    assert pin.version == "0.3.0"
    assert pin.sha256 == "a" * 64


@pytest.mark.parametrize(
    "second",
    [
        "process-kit @ https://example.org/process_kit-0.4.0-py3-none-any.whl#sha256=" + "a" * 64,
        "process-kit @ https://example.org/process_kit-0.3.0-py3-none-any.whl#sha256=" + "b" * 64,
        OTHER_PIN,
    ],
    ids=["another-version", "another-digest", "another-url"],
)
def test_two_declarations_that_disagree_are_a_broken_snapshot(tmp_path: Path, second: str) -> None:
    """A snapshot that states two pins of one package is broken.

    The first declaration that is read is not the one that is believed:
    a correct pin in one place and a wrong one in another place is a
    snapshot that is broken, and not a pin.
    """
    checkout = _consumer_of(tmp_path, _pyproject_of([OLD_PIN], groups=[second]))
    with pytest.raises(consumers.ConsumerError, match="two pins of process-kit"):
        consumers.derive_pin(checkout, "process-kit")


def test_a_correct_pin_and_a_wrong_one_in_two_places_are_a_broken_snapshot(
    tmp_path: Path,
) -> None:
    """The place of the wrong declaration does not make it right."""
    checkout = _consumer_of(tmp_path, _pyproject_of([OLD_PIN], optional=[OTHER_PIN]))
    with pytest.raises(consumers.ConsumerError, match="two pins of process-kit"):
        consumers.derive_pin(checkout, "process-kit")


def test_a_consumer_without_a_lock_file_may_state_the_pin_twice(tmp_path: Path) -> None:
    """A consumer that does not lock is still a consumer."""
    checkout = _consumer_of(tmp_path, _pyproject_of([OLD_PIN], groups=[OLD_PIN]))
    assert consumers.derive_pin(checkout, "process-kit") is not None


# --------------------------------------------------------------------------
# The proposal: the forms of TOML that the checker reads.
# --------------------------------------------------------------------------


def _applied(tmp_path: Path, checkout: Path, patch: str) -> Path:
    """The checkout with that patch applied to it."""
    work = tmp_path / "applied"
    shutil.copytree(checkout, work)
    finished = subprocess.run(
        ["git", "apply", "-p1"],
        cwd=work,
        input=patch,
        text=True,
        capture_output=True,
        check=False,
    )
    assert finished.returncode == 0, finished.stderr
    return work


def _proposal_of(tmp_path: Path, body: str) -> tuple[Path, str]:
    """A proposal of that pyproject, and the checkout it was made of."""
    checkout = _consumer_of(tmp_path, body)
    published = _published(tmp_path)
    manifest = load_text(_release_manifest(tmp_path, "0.4.0", artifact.describe(published).sha256))
    wheel = _wheel(tmp_path)
    patch = propose.propose(manifest, "chatgpt-use", wheel, checkout)
    return checkout, patch


@pytest.mark.parametrize("quote", ['"', "'"], ids=["double", "single"])
def test_a_dependency_in_any_form_of_string_is_proposed(tmp_path: Path, quote: str) -> None:
    """The forms of TOML that the checker reads are the forms that are written.

    A dependency in single quotes is a dependency, and the proposal
    moves it like it moves a dependency in double quotes.
    """
    body = chr(10).join(
        [
            "[project]",
            'name = "consumer"',
            "dependencies = [",
            f"    {quote}{OLD_PIN}{quote},",
            "]",
            "",
        ]
    )
    checkout, patch = _proposal_of(tmp_path, body)
    applied = _applied(tmp_path, checkout, patch)
    stated = tomllib.loads((applied / "pyproject.toml").read_text(encoding="utf-8"))
    found = stated["project"]["dependencies"]
    assert len(found) == 1
    assert found[0].startswith("process-kit @ ")
    assert "process_kit-0.4.0-py3-none-any.whl" in found[0]


def test_every_declaration_of_the_package_is_moved(tmp_path: Path) -> None:
    """A package that is declared twice is moved twice."""
    body = chr(10).join(
        [
            "[project]",
            'name = "consumer"',
            "dependencies = [",
            f'    "{OLD_PIN}",',
            "]",
            "",
            "[dependency-groups]",
            "dev = [",
            f"    '{OLD_PIN}',",
            "]",
            "",
        ]
    )
    checkout, patch = _proposal_of(tmp_path, body)
    applied = _applied(tmp_path, checkout, patch)
    stated = tomllib.loads((applied / "pyproject.toml").read_text(encoding="utf-8"))
    for found in (stated["project"]["dependencies"][0], stated["dependency-groups"]["dev"][0]):
        assert found.startswith("process-kit @ ")
        assert "process_kit-0.4.0-py3-none-any.whl" in found


def test_the_rest_of_the_pyproject_is_not_touched(tmp_path: Path) -> None:
    """The comments and the other dependencies stay as they are."""
    body = chr(10).join(
        [
            "# the dependencies of the consumer",
            "[project]",
            'name = "consumer"',
            "dependencies = [",
            '    "click>=8",  # the click of the project',
            f'    "{OLD_PIN}",',
            "]",
            "",
        ]
    )
    checkout, patch = _proposal_of(tmp_path, body)
    applied = _applied(tmp_path, checkout, patch)
    text = (applied / "pyproject.toml").read_text(encoding="utf-8")
    assert "# the dependencies of the consumer" in text
    assert '"click>=8",  # the click of the project' in text


def test_a_proposal_moves_only_dependency_declarations(tmp_path: Path) -> None:
    """A string that names the package is not a dependency declaration.

    The proposal rewrites the pins of the package in the dependency
    declarations, and it leaves every other place where the same text
    happens to stand: a tool setting, a comment and a dependency of
    another package.
    """
    body = chr(10).join(
        [
            "# " + OLD_PIN,
            "[project]",
            'name = "consumer"',
            "dependencies = [",
            '    "click>=8",',
            f'    "{OLD_PIN}",',
            "]",
            "",
            "[dependency-groups]",
            "dev = [",
            f"    '{OLD_PIN}',",
            "]",
            "",
            "[tool.example]",
            f'description = "{OLD_PIN}"',
            'command = "echo process-kit"',
            "",
        ]
    )
    checkout, patch = _proposal_of(tmp_path, body)
    applied = _applied(tmp_path, checkout, patch)
    text = (applied / "pyproject.toml").read_text(encoding="utf-8")
    stated = tomllib.loads(text)

    # All real dependency declarations of the package are updated.
    assert stated["project"]["dependencies"][0] == "click>=8"
    assert "process_kit-0.4.0-py3-none-any.whl" in stated["project"]["dependencies"][1]
    assert "process_kit-0.4.0-py3-none-any.whl" in stated["dependency-groups"]["dev"][0]

    # The tool setting, the comment and the other dependency are untouched.
    assert stated["tool"]["example"]["description"] == OLD_PIN
    assert stated["tool"]["example"]["command"] == "echo process-kit"
    assert "# " + OLD_PIN in text

    # The pin the audit reads is the proposed one.
    pin = consumers.derive_pin(applied, "process-kit")
    assert pin is not None
    assert pin.version == "0.4.0"

    # Only the two dependency declarations moved.
    assert patch.count("process_kit-0.4.0-py3-none-any.whl") == 2
    assert patch.count("process_kit-0.3.0-py3-none-any.whl") == 2
    assert 'description = "' + OLD_PIN + '"' not in patch
    assert "# " + OLD_PIN not in patch

    # Repeating the proposal on the already-updated checkout changes nothing.
    repeat = tmp_path / "repeat"
    repeat.mkdir()
    published_again = _published(repeat)
    manifest_again = load_text(
        _release_manifest(repeat, "0.4.0", artifact.describe(published_again).sha256)
    )
    repeated = propose.propose(manifest_again, "chatgpt-use", _wheel(repeat), applied)
    assert repeated == ""


def test_the_written_pyproject_states_the_proposed_pin(tmp_path: Path) -> None:
    """The file that the patch carries states the pin that is proposed."""
    body = chr(10).join(
        [
            "[project]",
            'name = "consumer"',
            "dependencies = [",
            f'    "{OLD_PIN}",',
            "]",
            "",
        ]
    )
    checkout, patch = _proposal_of(tmp_path, body)
    applied = _applied(tmp_path, checkout, patch)
    pin = consumers.derive_pin(applied, "process-kit")
    assert pin is not None
    assert pin.version == "0.4.0"
    assert pin.url.endswith("process_kit-0.4.0-py3-none-any.whl")


def test_the_checkout_of_the_consumer_is_untouched_by_the_proposal(tmp_path: Path) -> None:
    """The proposal is a patch, and the checkout it was made of is whole."""
    body = chr(10).join(
        [
            "[project]",
            'name = "consumer"',
            "dependencies = [",
            f'    "{OLD_PIN}",',
            "]",
            "",
        ]
    )
    checkout, patch = _proposal_of(tmp_path, body)
    assert OLD_PIN in (checkout / "pyproject.toml").read_text(encoding="utf-8")
    assert "+" in patch


def test_the_lock_file_follows_a_dependency_in_single_quotes(tmp_path: Path, monkeypatch) -> None:
    """The lock file is brought into agreement with the metadata that was written.

    A dependency in single quotes is moved like a dependency in double
    quotes, and the lock file of the consumer ends up naming the
    artifact that the metadata names.
    """
    _resolver(tmp_path, monkeypatch)
    body = chr(10).join(
        [
            "[project]",
            'name = "consumer"',
            "dependencies = [",
            f"    '{OLD_PIN}',",
            "]",
            "",
        ]
    )
    checkout = _consumer_of(tmp_path, body)
    (checkout / "uv.lock").write_text(_lock_text(), encoding="utf-8")
    published = _published(tmp_path)
    manifest = load_text(_release_manifest(tmp_path, "0.4.0", artifact.describe(published).sha256))
    wheel = _wheel(tmp_path)
    patch = propose.propose(manifest, "chatgpt-use", wheel, checkout)
    applied = _applied(tmp_path, checkout, patch)
    pin = consumers.derive_pin(applied, "process-kit")
    assert pin is not None
    assert pin.version == "0.4.0"
    assert pin.source == "pyproject.toml and uv.lock"


def test_the_command_line_reports_two_pins_of_one_package(tmp_path: Path, capsys) -> None:
    """A snapshot that states two pins of one package is a failure."""
    checkout = _consumer_of_the_snapshot(tmp_path)
    body = (checkout / "pyproject.toml").read_text(encoding="utf-8")
    body = (
        body.rstrip()
        + chr(10)
        + chr(10).join(
            [
                "",
                "[dependency-groups]",
                "dev = [",
                f'    "{OTHER_PIN}",',
                "]",
                "",
            ]
        )
    )
    (checkout / "pyproject.toml").write_text(body, encoding="utf-8")
    code = main(
        [
            "--manifest",
            str(MANIFEST),
            "check",
            "--consumer",
            f"chatgpt-use={checkout}",
        ]
    )
    said = capsys.readouterr().out
    assert code == 1
    assert "two pins of process-kit" in said
