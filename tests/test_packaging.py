"""The package's own promises about itself.

The package is a separate project that two other projects will depend on,
so the things it claims about itself are checked here rather than assumed:
it pulls in nothing, it imports nothing of a consumer, and it publishes one
small API.
"""

from __future__ import annotations

import ast
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import process_kit

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src" / "process_kit"


def _config() -> dict[str, object]:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _imported_names(path: Path) -> set[str]:
    """Every module the file imports, absolute or relative, as a dotted name."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    package = path.parent.name
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = package if node.level == 1 else f"{package}.{node.module or ''}"
                names.add(base.rstrip("."))
            elif node.module:
                names.add(node.module)
    return names


def test_the_package_has_no_runtime_dependencies() -> None:
    project = _config()["project"]
    assert isinstance(project, dict)
    assert project["dependencies"] == []


def test_the_package_imports_nothing_but_the_standard_library() -> None:
    """A library that imported a consumer would import it twice, badly."""
    for path in sorted(SOURCE.glob("*.py")):
        for name in _imported_names(path):
            root = name.split(".")[0]
            assert root in sys.stdlib_module_names or root == "process_kit", (
                f"{path.name} imports {name}, which is neither the standard library nor the package"
            )


def test_the_package_does_not_import_a_consumer() -> None:
    for path in sorted(SOURCE.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        assert "chatgpt_use" not in text
        assert "agent_isolation" not in text


def test_the_version_is_pinned_and_immutable() -> None:
    project = _config()["project"]
    assert isinstance(project, dict)
    assert project["version"] == "0.4.0"
    assert "0.4.0" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


def test_the_classifiers_match_the_range_the_package_claims() -> None:
    project = _config()["project"]
    assert isinstance(project, dict)
    assert project["requires-python"] == ">=3.12,<3.16"
    for minor in (12, 13, 14, 15):
        assert f"Programming Language :: Python :: 3.{minor}" in project["classifiers"]
    assert "Operating System :: POSIX :: Linux" in project["classifiers"]


def test_the_sdist_carries_the_sources_and_the_metadata() -> None:
    """A consumer who has no git installs the source distribution.

    So the sdist has to carry the sources and the metadata, and nothing in
    the build configuration may leave them behind. The build itself is
    proved by the wheel smoke script: it builds the sdist, checks its
    contents, installs it into a clean environment and runs a real child
    from there.
    """
    config = _config()
    assert isinstance(config, dict)
    tool = config.get("tool")
    assert isinstance(tool, dict)
    hatch = tool.get("hatch")
    assert isinstance(hatch, dict)
    build = hatch.get("build")
    assert isinstance(build, dict)
    targets = build.get("targets")
    assert isinstance(targets, dict)
    # No sdist target of its own: the default is the whole project tree,
    # which is where the sources and the metadata are.
    assert "sdist" not in targets
    for name in ("README.md", "LICENSE", "pyproject.toml"):
        assert (ROOT / name).is_file(), name
    for source in sorted(SOURCE.glob("*.py")):
        assert source.is_file(), source.name


def test_the_public_api_is_small() -> None:
    assert process_kit.__all__ == [
        "Cancellation",
        "Cancelled",
        "Capabilities",
        "Capped",
        "CaptureFailed",
        "CommandSpec",
        "DirectChildOnly",
        "Exited",
        "IncompleteCapture",
        "LeftRunning",
        "Outcome",
        "OwnedProcessGroup",
        "ProcessPolicy",
        "RawResult",
        "SpawnFailed",
        "SpawnFailureKind",
        "StreamMode",
        "TimedOut",
        "UnsupportedHost",
        "capabilities",
        "left_running_of",
        "run",
        "run_command",
        "stop_left_running",
    ]


def _holder(text: str) -> str:
    """The copyright line the licence names."""
    for line in text.splitlines():
        if line.startswith("Copyright"):
            return line
    raise AssertionError("the licence names no copyright holder")


def test_the_package_ships_the_licence_the_code_was_cut_out_with() -> None:
    """THE LICENCE TRAVELS WITH THE CODE.

    The package was cut out of another repository, and the code carries the
    notice of the author it was written by. The licence that names that
    author is the one the wheel ships, and the metadata points at it: a
    wheel that shipped another file would ship a notice that is not the one
    the code came with.
    """
    licence = (SOURCE / "LICENSE").read_text(encoding="utf-8")
    assert "MIT License" in licence
    project = _config()["project"]
    assert isinstance(project, dict)
    assert project["license"] == "MIT"
    assert project["license-files"] == ["src/process_kit/LICENSE"]


def test_the_readme_names_the_holder_the_licence_names() -> None:
    """The README, the licence and the metadata agree on the holder.

    The licence names the author of the code. The README says who that is,
    and the two may not drift: a package that claims a different holder
    than its licence names is a licensing question nobody answered on
    purpose.
    """
    licence = (SOURCE / "LICENSE").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert _holder(licence) in readme


CHECKER = ROOT / "scripts" / "check-wheel.py"
VERSION = "0.4.0"


def _metadata(**overrides: str | list[str]) -> str:
    classifiers = overrides.pop(
        "classifiers",
        [
            "Operating System :: POSIX :: Linux",
            "Programming Language :: Python :: 3.12",
            "Programming Language :: Python :: 3.13",
            "Programming Language :: Python :: 3.14",
            "Programming Language :: Python :: 3.15",
        ],
    )
    requires_python = overrides.pop("requires_python", ">=3.12,<3.16")
    name = overrides.pop("name", "process-kit")
    version = overrides.pop("version", VERSION)
    license_expression = overrides.pop("license_expression", "MIT")
    license_files = overrides.pop("license_files", ["src/process_kit/LICENSE"])

    lines = [
        "Metadata-Version: 2.4",
        f"Name: {name}",
        f"Version: {version}",
        f"Requires-Python: {requires_python}",
        f"License-Expression: {license_expression}",
    ]
    for classifier in classifiers:
        lines.append(f"Classifier: {classifier}")
    for license_file in license_files:
        lines.append(f"License-File: {license_file}")
    return "\n".join(lines) + "\n"


def _make_wheel(
    tmp_path: Path,
    *,
    metadata: str | None = None,
    filename: str = f"process_kit-{VERSION}-py3-none-any.whl",
    metadata_count: int = 1,
    corrupt: bool = False,
) -> Path:
    wheel = tmp_path / filename
    with zipfile.ZipFile(wheel, "w") as archive:
        if corrupt:
            archive.writestr("broken", "not a valid zip trailing data")
            wheel.write_bytes(wheel.read_bytes() + b"garbage")
            return wheel
        if metadata is not None:
            paths = [f"process_kit-{VERSION}.dist-info/METADATA"]
            if metadata_count > 1:
                paths.append("other.dist-info/METADATA")
            for path in paths[:metadata_count]:
                archive.writestr(path, metadata)
    if metadata is None:
        # An empty wheel has no METADATA at all.
        pass
    return wheel


def _run(wheel: Path, version: str = VERSION) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CHECKER), str(wheel), version],
        text=True,
        capture_output=True,
        check=False,
    )


def test_accepts_a_valid_wheel(tmp_path: Path) -> None:
    wheel = _make_wheel(tmp_path, metadata=_metadata())
    result = _run(wheel)
    assert result.returncode == 0, result.stderr


def test_rejects_missing_metadata(tmp_path: Path) -> None:
    wheel = _make_wheel(tmp_path, metadata=None)
    result = _run(wheel)
    assert result.returncode != 0


def test_rejects_multiple_metadata_files(tmp_path: Path) -> None:
    wheel = _make_wheel(tmp_path, metadata=_metadata(), metadata_count=2)
    result = _run(wheel)
    assert result.returncode != 0


def test_rejects_wrong_name(tmp_path: Path) -> None:
    wheel = _make_wheel(tmp_path, metadata=_metadata(name="other"))
    result = _run(wheel)
    assert result.returncode != 0


def test_rejects_wrong_version(tmp_path: Path) -> None:
    wheel = _make_wheel(tmp_path, metadata=_metadata(version="0.3.9"))
    result = _run(wheel)
    assert result.returncode != 0


def test_rejects_wrong_requires_python(tmp_path: Path) -> None:
    for value in (">=3.12", ">=3.12,<3.15", ">=3.13,<3.16", ">=3.12, <3.16"):
        wheel = _make_wheel(tmp_path, metadata=_metadata(requires_python=value))
        result = _run(wheel)
        assert result.returncode != 0, value


def test_rejects_missing_classifier(tmp_path: Path) -> None:
    classifiers = [
        "Operating System :: POSIX :: Linux",
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Programming Language :: Python :: 3.14",
    ]
    wheel = _make_wheel(tmp_path, metadata=_metadata(classifiers=classifiers))
    result = _run(wheel)
    assert result.returncode != 0


def test_rejects_excluded_minor_version(tmp_path: Path) -> None:
    # A range that excludes 3.14 but keeps the substring checks happy.
    wheel = _make_wheel(
        tmp_path,
        metadata=_metadata(
            requires_python=">=3.12,<3.14",
            classifiers=[
                "Operating System :: POSIX :: Linux",
                "Programming Language :: Python :: 3.12",
                "Programming Language :: Python :: 3.13",
            ],
        ),
    )
    result = _run(wheel)
    assert result.returncode != 0


def test_rejects_missing_linux_classifier(tmp_path: Path) -> None:
    classifiers = [
        "Programming Language :: Python :: 3.12",
        "Programming Language :: Python :: 3.13",
        "Programming Language :: Python :: 3.14",
        "Programming Language :: Python :: 3.15",
    ]
    wheel = _make_wheel(tmp_path, metadata=_metadata(classifiers=classifiers))
    result = _run(wheel)
    assert result.returncode != 0


def test_rejects_wrong_license_expression(tmp_path: Path) -> None:
    wheel = _make_wheel(tmp_path, metadata=_metadata(license_expression="Apache-2.0"))
    result = _run(wheel)
    assert result.returncode != 0


def test_rejects_missing_license_file(tmp_path: Path) -> None:
    wheel = _make_wheel(tmp_path, metadata=_metadata(license_files=[]))
    result = _run(wheel)
    assert result.returncode != 0


def test_rejects_wrong_license_file(tmp_path: Path) -> None:
    wheel = _make_wheel(tmp_path, metadata=_metadata(license_files=["LICENSE"]))
    result = _run(wheel)
    assert result.returncode != 0


def test_rejects_inconsistent_filename(tmp_path: Path) -> None:
    wheel = _make_wheel(
        tmp_path,
        metadata=_metadata(),
        filename="process_kit-0.3.9-py3-none-any.whl",
    )
    result = _run(wheel)
    assert result.returncode != 0


def test_rejects_malformed_zip(tmp_path: Path) -> None:
    wheel = _make_wheel(tmp_path, corrupt=True)
    result = _run(wheel)
    assert result.returncode != 0


def test_rejects_unparseable_metadata(tmp_path: Path) -> None:
    wheel = _make_wheel(tmp_path, metadata="this is not: valid\n:::\n")
    result = _run(wheel)
    assert result.returncode != 0


def test_rejects_wrong_argument_count() -> None:
    result = subprocess.run(
        [sys.executable, str(CHECKER)],
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode != 0
