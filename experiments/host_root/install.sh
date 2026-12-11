#!/usr/bin/env bash
# Prepare the host for the experiment: the workload identity and the unit.
#
# The experiment is a proof, not a daemon: it needs an unprivileged
# identity that belongs to nobody else and a unit that delegates its
# subtree to the supervisor.  Both are made here, and both are named.
#
# Usage: install.sh [workload-user-name]

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PYTHON="${PYTHON:-$(command -v python3)}"
WORKLOAD_USER="${1:-poc-workload}"

if [ "$(id -u)" -ne 0 ]; then
    echo "install.sh must run as root: the unit delegates a subtree and the" >&2
    echo "workload identity must be a real host identity." >&2
    exit 1
fi

if ! id -u "$WORKLOAD_USER" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "$WORKLOAD_USER"
    echo "the workload identity $WORKLOAD_USER was created"
else
    # An account that is ALREADY there is accepted only when it is the
    # kind of account this experiment needs: an identity that belongs
    # to nobody else.  An account with a login shell, or with
    # processes of its own, is a SHARED identity, and then the
    # premise of the experiment - that the workload identity is
    # dedicated - would be a claim about the experiment instead of a
    # fact about the host.  The check fails closed.
    existing_uid="$(id -u "$WORKLOAD_USER")"
    existing_shell="$(getent passwd "$WORKLOAD_USER" | cut -d: -f7)"
    case "$existing_shell" in
        */nologin|*/false) ;;
        *)
            echo "the account $WORKLOAD_USER already exists and its shell is" >&2
            echo "$existing_shell: it is not a dedicated identity, and the" >&2
            echo "experiment needs an account that belongs to nobody else." >&2
            exit 1
            ;;
    esac
    if [ "$existing_uid" -eq 0 ]; then
        echo "the account $WORKLOAD_USER is root: the experiment needs an" >&2
        echo "unprivileged identity of its own." >&2
        exit 1
    fi
    running="$(pgrep -u "$existing_uid" 2>/dev/null | wc -l)"
    if [ "$running" -ne 0 ]; then
        echo "the account $WORKLOAD_USER already exists and $running processes" >&2
        echo "run as it: it is a shared identity, not a dedicated one." >&2
        exit 1
    fi
    echo "the workload identity $WORKLOAD_USER is already there, and it is dedicated"
fi

WORKLOAD_UID="$(id -u "$WORKLOAD_USER")"
WORKLOAD_GID="$(id -g "$WORKLOAD_USER")"

"$PYTHON" - "$ROOT" <<'PYTHON'
import sys
from pathlib import Path

root = Path(sys.argv[1])
sys.path.insert(0, str(root / "experiments" / "host_root"))
import driver

print("the unit is installed at", driver.install_unit(sys.executable, root))
PYTHON

cat <<EOF

The experiment is ready.  Run it as root:

    sudo $PYTHON -I $ROOT/experiments/host_root/driver.py \
        --uid $WORKLOAD_UID --gid $WORKLOAD_GID

The workload identity is $WORKLOAD_USER ($WORKLOAD_UID:$WORKLOAD_GID).
EOF
