#!/usr/bin/env bash
# Install the built wheel into an isolated environment and run it from there -
# the way a consumer gets it, not the way the source tree runs it.
#
# The package pulls in nothing, so the environment stays empty: the import
# and the run below must work with the standard library alone. The wheel is
# built from the checkout and installed outside it, so a missing file or a
# stray relative path fails here instead of on a consumer's machine.
#
# The SDIST is checked too: a consumer who has no git installs the source
# distribution, so a package that cannot be built out of it cannot be
# installed at all. The sdist is checked for the sources and the metadata
# it has to carry, installed into a second and separate environment, and a
# real child is run from there.
set -euo pipefail

cd "$(dirname "$0")/.."

export TMPDIR="${TMPDIR:-${XDG_CACHE_HOME:-$HOME/.cache}/process-kit-tmp}"
mkdir -p "$TMPDIR"
work="$(mktemp -d "$TMPDIR/smoke-wheel.XXXXXX")"
# Leave the directory before it is removed: some shells refuse to delete the
# working directory.
trap 'cd / && rm -rf "$work"' EXIT

echo "building the wheel and the sdist"
uv build --out-dir "$work/dist" >/dev/null
wheel="$(ls "$work"/dist/*.whl)"
sdist="$(ls "$work"/dist/*.tar.gz)"

echo "the wheel carries no runtime dependency"
python3 - "$wheel" <<'PYEOF'
import sys
import zipfile

with zipfile.ZipFile(sys.argv[1]) as archive:
    metadata = next(
        name for name in archive.namelist() if name.endswith(".dist-info/METADATA")
    )
    text = archive.read(metadata).decode()

requires = [line for line in text.splitlines() if line.startswith("Requires-Dist")]
assert not requires, requires
print("the wheel depends on nothing at runtime")
PYEOF

echo "installing the wheel into an isolated environment"
uv venv "$work/venv" >/dev/null
export VIRTUAL_ENV="$work/venv"
uv pip install --offline --no-deps "$wheel" >/dev/null

# Outside the checkout: the package must not need the source tree.
# The venv's own interpreter is used directly, not `uv run --active`: on a
# host whose default `python` is a different version than the venv's,
# `uv run` can resolve to that default interpreter and the installed
# package (in the venv's site-packages) is not importable from it.
cd "$work"
echo "importing the installed package"
"$work/venv/bin/python" -c '
import process_kit

assert process_kit.__all__, process_kit.__all__
assert "run_command" in process_kit.__all__, process_kit.__all__
print(process_kit.CommandSpec("true").argv)
'

echo "importing the optional isolation backend from the installed package"
"$VIRTUAL_ENV/bin/python" -c '
from process_kit.isolation import BindMount, Bubblewrap, IsolationProfile, NamespaceSet
from process_kit.seccomp import SeccompProfile, SeccompUnavailable, available, compile_to_fd

profile = IsolationProfile(namespaces=NamespaceSet(mount=True), mounts=(BindMount("/", "/x"),))
assert profile.namespaces.asked() == ("mount",)
assert SeccompProfile(default=0x7FFF0000).deny == ()
print("isolation and seccomp import")
'

echo "running a real child from the installed package"
"$work/venv/bin/python" -c '
import sys

from process_kit import CommandSpec, OwnedProcessGroup, ProcessPolicy, StreamMode, run

result = run(
    CommandSpec(sys.executable, ("-c", "import sys; sys.stdout.write(sys.argv[1])", "installed")),
    ProcessPolicy(
        strategy=OwnedProcessGroup(drain_grace=0.5),
        timeout=30.0,
        streams=StreamMode.CAPTURED,
    ),
)
assert result.stdout == b"installed", result
assert result.complete, result
print("the wheel installs and runs")
'

echo "running the convenience entry point from the installed package"
"$work/venv/bin/python" -c '
import sys

from process_kit import OwnedProcessGroup, run_command

result = run_command(
    [sys.executable, "-c", "import sys; sys.stdout.write(sys.argv[1])", "convenience"],
    strategy=OwnedProcessGroup(drain_grace=0.5),
    timeout=30.0,
)
assert result.stdout == b"convenience", result
assert result.complete, result
print("the convenience entry point installs and runs")
'

echo "checking the sdist carries the sources and the metadata"
"$VIRTUAL_ENV/bin/python" - "$sdist" <<'PY'
import sys
import tarfile

with tarfile.open(sys.argv[1]) as archive:
    names = archive.getnames()

for wanted in ("PKG-INFO", "pyproject.toml", "README.md", "LICENSE"):
    assert any(name.endswith(wanted) for name in names), wanted

for source in (
    "__init__.py",
    "backend.py",
    "budgets.py",
    "capture.py",
    "command.py",
    "isolation.py",
    "lifecycle.py",
    "result.py",
    "runner.py",
    "seccomp.py",
    "supervision.py",
):
    assert any(name.endswith("src/process_kit/" + source) for name in names), source
PY

echo "installing the sdist into another isolated environment"
uv venv "$work/venv-sdist" >/dev/null
VIRTUAL_ENV="$work/venv-sdist" uv pip install --offline --no-deps "$sdist" >/dev/null

echo "running a real child from the package built out of the sdist"
"$work/venv-sdist/bin/python" -c '
import sys

from process_kit import (
    CommandSpec,
    OwnedProcessGroup,
    ProcessPolicy,
    StreamMode,
    run,
    run_command,
)

result = run(
    CommandSpec(sys.executable, ("-c", "import sys; sys.stdout.write(sys.argv[1])", "sdist")),
    ProcessPolicy(
        strategy=OwnedProcessGroup(drain_grace=0.5),
        timeout=30.0,
        streams=StreamMode.CAPTURED,
    ),
)
assert result.stdout == b"sdist", result
assert result.complete, result

convenience = run_command(
    [sys.executable, "-c", "import sys; sys.stdout.write(\"convenience\")"],
    strategy=OwnedProcessGroup(drain_grace=0.5),
    timeout=30.0,
)
assert convenience.stdout == b"convenience", convenience
assert convenience.complete, convenience
print("the sdist installs and runs")
'
