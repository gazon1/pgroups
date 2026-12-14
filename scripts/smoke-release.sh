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
wheel_name="process_kit-${version}-py3-none-any.whl"
max_attempts=30

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

base_url="https://github.com/${repo}/releases/download/${tag}"
wheel_url="${base_url}/${wheel_name}"
sums_url="${base_url}/SHA256SUMS"

uv venv "$work/venv" --python "$python_version" >/dev/null

download_asset() {
    local url="$1"
    local destination="$2"
    local label="$3"
    local attempt=1
    local http_code
    local curl_status=0
    local reason=""

    while [ "$attempt" -le "$max_attempts" ]; do
        curl_status=0
        http_code="$(curl -sS -L -o "$destination" -w '%{http_code}' "$url" 2>"$work/${label}.curl" )" || curl_status=$?
        if [ "$curl_status" -ne 0 ]; then
            reason="curl failed for ${url}: $(cat "$work/${label}.curl")"
            echo "warning: attempt ${attempt}/${max_attempts}: ${reason}" >&2
            attempt=$((attempt + 1))
            sleep 1
            continue
        fi

        case "$http_code" in
            200)
                return 0
                ;;
            404|429|500|502|503|504)
                reason="HTTP ${http_code} while downloading ${url}"
                echo "warning: attempt ${attempt}/${max_attempts}: ${reason}" >&2
                attempt=$((attempt + 1))
                sleep 1
                ;;
            *)
                echo "error: permanent download failure for ${url}: HTTP ${http_code}" >&2
                if [ -s "$work/${label}.curl" ]; then
                    cat "$work/${label}.curl" >&2
                fi
                return 1
                ;;
        esac
    done

    echo "error: ${label} never became available after ${max_attempts} attempts: ${reason}" >&2
    return 1
}

download_asset "$sums_url" "$work/SHA256SUMS" "checksums" || exit 1
download_asset "$wheel_url" "$work/${wheel_name}" "wheel" || exit 1

expected_hashes="$(awk -v file="$wheel_name" '$2 == file { print $1 }' "$work/SHA256SUMS")"
expected_count="$(printf '%s\n' "$expected_hashes" | grep -c . || true)"
if [ "$expected_count" -ne 1 ]; then
    if [ "$expected_count" -eq 0 ]; then
        echo "error: ${wheel_name} has no entry in SHA256SUMS" >&2
    else
        echo "error: ${wheel_name} has ${expected_count} entries in SHA256SUMS" >&2
    fi
    exit 1
fi

actual_hash="$(sha256sum "$work/${wheel_name}" | awk '{ print $1 }')"
if [ "$expected_hashes" != "$actual_hash" ]; then
    echo "error: checksum mismatch for ${wheel_name}" >&2
    echo "expected: ${expected_hashes}" >&2
    echo "actual:   ${actual_hash}" >&2
    exit 1
fi

# Install only the verified local wheel.
if ! VIRTUAL_ENV="$work/venv" uv pip install --no-deps "$work/${wheel_name}" >/dev/null; then
    echo "error: failed to install the verified wheel" >&2
    exit 1
fi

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
