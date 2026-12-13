"""Unified result states for the namespace/security experiment.

Every probe, scenario and integration check ends in one of four states.
The states are not booleans: "the host cannot do it" is not "it worked",
and "we could not tell" is not "it failed".

    supported   - measured and the mechanism works for this scenario
    unsupported - the host/backend does not provide it
    failed      - it was provided/required and did not work, or the
                  measurement itself broke
    not-tested  - the scenario did not run / was not measured

``not-tested`` is never a success. A required CI check must not return it.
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
