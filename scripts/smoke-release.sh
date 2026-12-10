#!/usr/bin/env bash
# Install the PUBLISHED wheel - the artifact a consumer pins - into a clean
# environment and run a real child from it.
#
# The argument is the release tag: the wheel is taken from the release of
# that tag, so the check proves the RELEASE and not a build of the checkout.
set -euo pipefail

tag="${1:?the release tag, e.g. v0.3.0}"
repo="${PROCESS_KIT_REPO:-gazon1/pgroups}"
version="${tag#v}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

url="https://github.com/${repo}/releases/download/${tag}/process_kit-${version}-py3-none-any.whl"

uv venv "$work/venv" >/dev/null

# GitHub serves a published asset a moment after the release is published,
# so the check waits for it instead of racing it.
for attempt in $(seq 1 30); do
  if VIRTUAL_ENV="$work/venv" uv pip install --no-deps "$url" >/dev/null 2>&1; then
    break
  fi
  if [ "$attempt" = 30 ]; then
    echo "error: the published wheel never arrived at $url" >&2
    exit 1
  fi
  sleep 10
done

# Outside the checkout: the published package must not need the source tree.
cd "$work"
"$work/venv/bin/python" - <<'PY'
import sys

from process_kit import CommandSpec, OwnedProcessGroup, ProcessPolicy, StreamMode, run

result = run(
    CommandSpec(sys.executable, ("-c", "import sys; sys.stdout.write(sys.argv[1])", "released")),
    ProcessPolicy(
        strategy=OwnedProcessGroup(drain_grace=0.5),
        timeout=30.0,
        streams=StreamMode.CAPTURED,
    ),
)
assert result.stdout == b"released", result
assert result.complete, result
print("the published wheel installs and runs")
PY
