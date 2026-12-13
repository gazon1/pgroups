"""Unified result states for the experiment.

Every layer, probe and scenario ends in one of four states.  The states are
deliberately not booleans: "the host cannot do it" is not the same as "it
worked", and "we could not tell" is not the same as "it failed".

    supported   - the mechanism works for this scenario on this host
    unsupported - the host does not provide it (kernel/sysctl/privilege)
    failed      - the mechanism was provided and did not work, or the probe
                  itself broke
    not-tested  - the scenario did not run (prerequisite missing, skipped)

A scenario that reports ``supported`` must have MEASURED it.  A scenario
that reports ``unsupported`` must give a reason.  ``not-tested`` is the
only state that may appear without a measurement, and it never counts as
success.
"""

from __future__ import annotations

SUPPORTED = "supported"
UNSUPPORTED = "unsupported"
FAILED = "failed"
NOT_TESTED = "not-tested"

ALL_STATES = (SUPPORTED, UNSUPPORTED, FAILED, NOT_TESTED)


def is_success(state: str) -> bool:
    return state == SUPPORTED


def classify(available: bool, worked: bool | None, reason: str = "") -> tuple[str, str]:
    """Turn (available, worked) into (state, reason).

    ``worked`` is ``None`` when the scenario did not run.
    """
    if not available:
        return UNSUPPORTED, reason or "not available on this host"
    if worked is None:
        return NOT_TESTED, reason or "not tested"
    if worked:
        return SUPPORTED, reason
    return FAILED, reason or "did not work"
PY