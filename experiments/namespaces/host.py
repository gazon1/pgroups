"""Host capability detection for the namespace experiment.

This module owns the question "what does this host provide?"  It is kept
separate from the syscall wrappers and from the scenario logic so that a
scenario never has to re-derive the host's capabilities.

The implementation lives in ``layers`` for historical reasons; this module
re-exports the public surface so callers can depend on a stable name.
"""

from __future__ import annotations

from layers import (  # noqa: F401
    CLONE,
    ENTER_ORDER,
    Host,
    Layer,
    LayerUnavailable,
    PR_SET_NO_NEW_PRIVS,
    detect,
)
