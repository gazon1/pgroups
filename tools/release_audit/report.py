"""The report: what every check said, and in which category.

THE FOUR ANSWERS ARE FOUR ANSWERS: a check passed, a check failed, a
check was skipped because a prerequisite was not there, and a check was
unavailable because the thing it needs does not exist. A check that did
not run is NEVER rendered as a pass, and a check that ran is never
rendered as an inventory.

THE EVIDENCE LEVEL IS PART OF THE ANSWER: a static inventory, a library
unit test, a consumer parity test and a privileged host test are four
different proofs, and a report that mixes them is a report nobody can
read.
"""

from __future__ import annotations

from dataclasses import dataclass

PASS = "pass"
FAIL = "fail"
SKIPPED = "skipped"
UNAVAILABLE = "unavailable"
STALE = "stale"


@dataclass(frozen=True)
class Result:
    """One check, its answer and the evidence level it carries."""

    name: str
    evidence: str
    status: str
    detail: str = ""
    required: bool = True

    @property
    def failed(self) -> bool:
        """Whether this answer is a red one."""
        return self.status in (FAIL, STALE)

    @property
    def blocking(self) -> bool:
        """Whether this answer keeps the gate from being green."""
        return self.failed or (self.required and self.status in (SKIPPED, UNAVAILABLE))


def format_results(results: list[Result]) -> str:
    """The report, one line per check."""
    if not results:
        return "no check ran"
    width = max(len(result.name) for result in results)
    evidence_width = max(len(result.evidence) for result in results)
    lines = []
    for result in results:
        lines.append(
            f"{result.status.upper():<12} {result.evidence:<{evidence_width}}  "
            f"{result.name:<{width}}  {result.detail}".rstrip()
        )
    return "\n".join(lines)
