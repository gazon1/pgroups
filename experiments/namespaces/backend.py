"""Backend execution helpers for the namespace experiment.

A backend is responsible for *applying* a chosen isolation configuration and
reporting what the kernel actually did.  It does not decide policy and it does
not interpret results; those belong to the scenarios and to ``results``.

The implementation lives in ``layers``; this module re-exports the public
surface under a stable name.
"""

from __future__ import annotations

from layers import (  # noqa: F401
    LayerBroken,
    Profile,
    SeccompRefused,
    reap,
    spawn,
)
