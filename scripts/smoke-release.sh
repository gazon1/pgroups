#!/usr/bin/env bash
set -euo pipefail

tag="${1:?the release tag, e.g. v0.4.0}"
python_version="${2:-3.12}"
repo="${PROCESS_KIT_REPO:-gazon1/pgroups}"
version="${tag#v}"
wheel_name="process_kit-${version}-py3-none-any.whl"
sdist_name="process_kit-${version}.tar.gz"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

gh release download "$tag" --repo "$repo" -p "$wheel_name" -p "$sdist_name" -p "SHA256SUMS" -D "$work"

for artifact in "$wheel_name" "$sdist_name"; do
  expected="$(awk -v file="$artifact" '$2 == file { print $1 }' "$work/SHA256SUMS")"
  count="$(printf '%s\n' "$expected" | grep -c . || true)"
  if [ "$count" -ne 1 ]; then
    echo "error: $artifact has $count checksum entries" >&2
    exit 1
  fi
  actual="$(sha256sum "$work/$artifact" | awk '{ print $1 }')"
  if [ "$expected" != "$actual" ]; then
    echo "error: checksum mismatch for $artifact" >&2
    exit 1
  fi
done

uv venv "$work/venv" --python "$python_version" >/dev/null
VIRTUAL_ENV="$work/venv" uv pip install --no-deps "$work/${wheel_name}" >/dev/null

cd "$work"
"$work/venv/bin/python" - <<'PY'
import sys

import process_kit
from process_kit import (
    CommandSpec,
    OwnedProcessGroup,
    ProcessPolicy,
    StreamMode,
    TimedOut,
    run,
)

result = run(
    CommandSpec(
        sys.executable,
        ("-c", "import sys; sys.stdout.write(sys.argv[1])", "released"),
    ),
    ProcessPolicy(
        strategy=OwnedProcessGroup(drain_grace=0.5),
        timeout=30.0,
        streams=StreamMode.CAPTURED,
    ),
)
assert result.stdout == b"released", result.stdout
assert result.complete, result

bounded = run(
    CommandSpec(sys.executable, ("-c", "import time; time.sleep(30)")),
    ProcessPolicy(
        strategy=OwnedProcessGroup(drain_grace=0.5),
        timeout=0.5,
        streams=StreamMode.CAPTURED,
    ),
)
assert isinstance(bounded.outcome, TimedOut), bounded.outcome
assert bounded.stopped, bounded
assert bounded.returncode is None, bounded.returncode
print("the published wheel installs and runs, and the timeout is verified")
PY
