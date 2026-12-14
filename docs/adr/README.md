# The ADRs of this repository

An ADR here is a DECISION that is written down before the code is written,
and it says what the decision is, what it rejects and what it does not
claim.  The ADRs of this repository are:

| ADR | The decision | The issue |
| --- | --- | --- |
| [0001](0001-invocation-boundary.md) | the invocation boundary: how an unprivileged caller asks the root Supervisor for a workload | #15 |
| [0002](0002-workload-supervisor.md) | the architecture and the API of the production workload Supervisor | #18 |

Neither ADR is an implementation.  There is no daemon, no endpoint, no
polkit rule, no sudoers edit and no setuid helper in this repository, and
the ADRs say so where it matters.
