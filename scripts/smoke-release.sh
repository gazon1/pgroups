#!/usr/bin/env bash
# Install the PUBLISHED wheel into a clean virtualenv and run from it.
#
# The argument is the release tag; the optional second argument is the
# Python version to use for the clean virtualenv. The check proves the
# RELEASE, not a build of the checkout.
set -euo pipefail

tag="${1:?the release tag, e.g. v0.4.0}"
python_version="${2:-3.12}"
repo="${PROCESS_KIT_REPO:-gazon1/pgroups}"
version="${tag#v}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

url="https://github.com/${repo}/releases/download/${tag}/process_kit-${version}-py3-none-any.whl"
uv venv "$work/venv" --python "$python_version" >/dev/null

# GitHub serves a published asset a moment after the release is published.
for attempt in $(seq 1 30); do
  if VIRTUAL_ENV="$work/venv" uv pip install --no-deps "$url" >/dev/null 2>&1; then
    break
  fi
  if [ "$attempt" = 30 ]; then
    echo "error: the published wheel never arrived at $url" >&2
    exit 1
  fi
  sleep 1
done

# Outside the checkout: the published package must not need the source tree.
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
