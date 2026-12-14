"""Unified result states for the namespace/security experiment.

This module is the ONE place that classifies outcomes (I8). The states are
not booleans: "the host cannot do it" is not "it worked", and "we could not
tell" is not "it failed".

    supported   - measured and the public contract held
    unsupported - a CONFIRMED platform/backend refusal (a kernel errno, a
                  missing kernel feature) - never a crashed measurement
    failed      - the measurement broke, or the contract was violated
    not-tested  - the measurement did not happen (a prerequisite is absent)

``not-tested`` and ``unsupported`` are never successes. In required mode a
missing prerequisite is `failed` (see `missing_prerequisite`), and a
required check that ends unmeasured must exit non-zero (`exit_code_for`).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SUPPORTED = "supported"
UNSUPPORTED = "unsupported"
FAILED = "failed"
NOT_TESTED = "not-tested"

ALL_STATES = (SUPPORTED, UNSUPPORTED, FAILED, NOT_TESTED)


@dataclass
class Result:
    state: str
    reason: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.state not in ALL_STATES:
            raise ValueError(f"unknown result state: {self.state!r}")

    @property
    def ok(self) -> bool:
        return self.state == SUPPORTED

    def record(self) -> dict[str, Any]:
        record = {"state": self.state}
        if self.reason:
            record["reason"] = self.reason
        if self.evidence:
            record["evidence"] = self.evidence
        return record


def supported(reason: str = "", **evidence: Any) -> Result:
    return Result(SUPPORTED, reason, evidence)


def unsupported(reason: str = "", **evidence: Any) -> Result:
    return Result(UNSUPPORTED, reason, evidence)


def failed(reason: str = "", **evidence: Any) -> Result:
    return Result(FAILED, reason, evidence)


def not_tested(reason: str = "", **evidence: Any) -> Result:
    return Result(NOT_TESTED, reason, evidence)


def is_required() -> bool:
    """Whether missing prerequisites/consumer must fail instead of skip."""

    import os

    value = os.environ.get("NAMESPACE_EXPERIMENT_REQUIRED", "")
    return value.lower() in {"1", "true", "yes", "required"}


def is_parity_required() -> bool:
    """Whether consumer parity specifically must not become a silent skip."""

    import os

    value = os.environ.get("NAMESPACE_PARITY_REQUIRED", "")
    return value.lower() in {"1", "true", "yes", "required"} or is_required()


# The exit-code contract shared by every scenario entry point (scenarios.py,
# integration.py, parity via scenarios): 0 = supported/measured, 1 = failed,
# 3 = unsupported or not-tested (the measurement did not happen). A required
# run must treat 3 as an error; a local run may skip only on `unsupported`,
# never on `not-tested` silently read as success.
EXIT_OK = 0
EXIT_FAILED = 1
EXIT_NOT_MEASURED = 3


def exit_code_for(record: dict[str, Any]) -> int:
    """The process exit code for a result record. The one mapping, everywhere."""

    state = record.get("state")
    if state == SUPPORTED:
        return EXIT_OK
    if state in (UNSUPPORTED, NOT_TESTED):
        return EXIT_NOT_MEASURED
    return EXIT_FAILED


def missing_prerequisite(reason: str, *, required: bool | None = None, **evidence: Any) -> Result:
    """A prerequisite that is absent.

    In required mode the measurement was owed, so this is `failed`; locally
    it is `not-tested`. It is never `unsupported`: unsupported is reserved
    for a confirmed platform refusal, and a missing checkout/binary is not
    one.
    """

    owed = is_required() if required is None else required
    return Result(FAILED if owed else NOT_TESTED, reason, evidence)
