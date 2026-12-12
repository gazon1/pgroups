"""The compatibility matrix is checked against what it maps.

docs/compatibility-matrix.md maps the contracts of the two consumers
against the workload Supervisor of #5, #14 and #19.  A map that names a
test that is not there is a map of nothing, and a map that quietly drops
a contract is a map that hides a blocker.  So the map is checked:

1. THE THREE TABLES ARE THERE, and every row of them is well formed.
   A row that is malformed is refused and not dropped.
2. THE VERDICT IS ONE OF SIX, and the six are closed.  A verdict nobody
   can read is a verdict nobody can argue with.
3. NO CONTRACT IS SILENTLY DROPPED.  Every contract of #16 is a row of
   the contract matrix, and every scenario the issue of #17 names is
   covered by a row of the table of its consumer.
4. NOTHING THAT IS NOT SUPPORTED IS FORGOTTEN.  A row that is
   incompatible, that needs a profile or that is not yet proven names a
   blocker, every blocker it names is in the list of blockers, and every
   blocker of the list is named by a row.
5. THE NAMES ARE THE NAMES.  A consumer test is fetched from the PINNED
   commit of its repository and the declaration has to be there, and the
   test of this repository's own experiment has to be there too.
6. NOTHING HERE PROMISES MORE THAN THE MATRIX PROVES.  The map says
   where a contract lives and what a verdict rests on; it does not prove
   that a test means what the row says, and it does not pretend that the
   Supervisor exists.
"""

from __future__ import annotations

import re

import pytest

from contract_matrix import checker, discovery, transport
from contract_matrix.config import CONTRACT_TESTS, ROOT

MATRIX = ROOT / "docs" / "compatibility-matrix.md"

VERDICTS = (
    "supported as-is",
    "supported by an adapter",
    "needs a separate capability or profile",
    "incompatible: it stays where it is",
    "not yet proven",
    "answered elsewhere",
)

BLOCKING = (
    "incompatible: it stays where it is",
    "needs a separate capability or profile",
    "not yet proven",
)

VERDICT_CELL = re.compile(
    r"^(?P<verdict>"
    + "|".join(re.escape(verdict) for verdict in VERDICTS)
    + r")( \(blocker (?P<blocker>\d+)\))?$"
)

CHATGPT_USE_TABLE = "## The ownership contracts of `chatgpt-use`"
AGENT_ISOLATION_TABLE = "## The ownership contracts of `agent-isolation`"
CONTRACT_TABLE = "## The contract matrix: the thirty contracts of #16"

# The scenarios of issue #17, in the words of the issue.  They are the
# rows the map may not be without, and they are written down HERE and not
# in the document: a document that checks itself against itself proves
# nothing.
CHATGPT_USE_SCENARIOS = (
    "one invocation owns only",
    "reusable session daemon",
    "the stop of one invocation is bounded",
    "no other invocation",
    "ambiguous submission",
    "named session",
    "the uncertainty of the cleanup",
)

AGENT_ISOLATION_SCENARIOS = (
    "the agent's own user manager",
    "no second manager",
    "per-command run",
    "host pid",
    "bubblewrap",
)

# The measurement this issue added, in this repository.  The name is the
# name of a declaration in it, and a name that is not there is a name of
# nothing.
EXPERIMENT = ROOT / "experiments" / "cgroup_v2" / "test_experiment.py"
EXPERIMENT_TEST = (
    "test_the_daemon_that_left_the_group_is_reached_by_the_cgroup_and_not_by_the_group"
)


def _document() -> str:
    return MATRIX.read_text(encoding="utf-8")


def _rows(text: str, heading: str, columns: int) -> list[list[str]]:
    """The rows of the table of one section.

    A table that is not there is an ERROR and not an empty table: an
    empty table would turn a check into a success that checked nothing.
    """

    lines = [
        line
        for line in discovery.section(text, heading).splitlines()
        if line.strip().startswith("|")
    ]
    assert len(lines) >= 3, f"the table of {heading} has no rows"
    separator = discovery.cells(lines[1], 0)
    assert len(separator) == columns, f"the table of {heading} has {len(separator)} columns"
    assert all(re.fullmatch(r"-+", cell) for cell in separator), separator
    rows = []
    for line in lines[2:]:
        row = discovery.cells(line, 0)
        assert len(row) == columns, f"a row of {heading} has {len(row)} cells: {line}"
        assert all(cell for cell in row), f"a row of {heading} has an empty cell: {line}"
        rows.append(row)
    assert rows, f"the table of {heading} has no rows"
    return rows


def _the_blockers(text: str) -> list[int]:
    """The numbers of the blockers of the document."""

    found = []
    for line in discovery.section(text, "## The blockers").splitlines():
        match = re.match(r"^(\d+)\. ", line)
        if match:
            found.append(int(match.group(1)))
    assert found, "the blockers section names no blocker"
    assert found == list(range(1, len(found) + 1)), found
    return found


def test_the_three_tables_are_there_and_well_formed() -> None:
    text = _document()

    for heading, columns in (
        (CHATGPT_USE_TABLE, 5),
        (AGENT_ISOLATION_TABLE, 5),
        (CONTRACT_TABLE, 4),
    ):
        rows = _rows(text, heading, columns)
        assert len(rows) > 1, f"the table of {heading} has one row"


def test_every_verdict_is_one_of_the_six() -> None:
    """The verdict is closed, and a row without one is refused."""

    text = _document()
    for row in _rows(text, CHATGPT_USE_TABLE, 5) + _rows(text, AGENT_ISOLATION_TABLE, 5):
        match = VERDICT_CELL.match(row[1])
        assert match, f"the verdict {row[1]!r} is not one of the six"
        assert match.group("verdict") in VERDICTS, row[1]
    for row in _rows(text, CONTRACT_TABLE, 4):
        for cell in (row[1], row[2]):
            match = VERDICT_CELL.match(cell)
            assert match, f"the verdict {cell!r} is not one of the six"
            assert match.group("verdict") in VERDICTS, cell


def test_no_contract_of_the_inventory_is_dropped() -> None:
    """Every contract of #16 is a row, and every scenario of #17 is covered."""

    text = _document()
    contracts = [row[0] for row in _rows(text, CONTRACT_TABLE, 4)]
    assert set(contracts) == set(CONTRACT_TESTS), (
        f"the map and the inventory differ by {sorted(set(contracts) ^ set(CONTRACT_TESTS))}"
    )

    chatgpt_use = " ".join(" ".join(row).lower() for row in _rows(text, CHATGPT_USE_TABLE, 5))
    for scenario in CHATGPT_USE_SCENARIOS:
        assert scenario in chatgpt_use, f"the scenario {scenario!r} is not covered"

    agent_isolation = " ".join(
        " ".join(row).lower() for row in _rows(text, AGENT_ISOLATION_TABLE, 5)
    )
    for scenario in AGENT_ISOLATION_SCENARIOS:
        assert scenario in agent_isolation, f"the scenario {scenario!r} is not covered"


def test_nothing_that_is_not_supported_is_forgotten() -> None:
    """A row that is not supported names a blocker, and every blocker is named."""

    text = _document()
    blockers = _the_blockers(text)
    named: set[int] = set()
    for heading, columns in (
        (CHATGPT_USE_TABLE, 5),
        (AGENT_ISOLATION_TABLE, 5),
        (CONTRACT_TABLE, 4),
    ):
        for row in _rows(text, heading, columns):
            verdicts = (row[1],) if columns == 5 else (row[1], row[2])
            for verdict in verdicts:
                match = VERDICT_CELL.match(verdict)
                assert match, verdict
                if match.group("verdict") not in BLOCKING:
                    continue
                number = match.group("blocker")
                assert number, f"the verdict {verdict!r} names no blocker"
                named.add(int(number))
    assert named, "no row names a blocker"
    assert named == set(blockers), f"the blockers {blockers} and the named {sorted(named)}"


def test_the_consumer_names_are_there_at_the_pinned_commit() -> None:
    """A consumer test is fetched from the pinned commit, and it has to be there.

    The rules of the network are the rules of the other gate: a network
    that is not there is a skip on a developer's own machine and a
    failure in CI, and an answer of any kind is never a skip.
    """

    references = discovery.prose_references(_document())
    assert references["chatgpt-use"], "the map names no chatgpt-use test at all"
    assert references["agent-isolation"], "the map names no agent-isolation test at all"
    try:
        checker.verify_consumers(references)
    except transport.HttpStatusError as error:
        pytest.fail(f"the consumer sources are NOT there: {error}")
    except (transport.TlsError, transport.UnknownSourceError) as error:
        pytest.fail(f"the consumer sources could not be fetched: {error}")
    except transport.ServiceUnavailable as error:
        pytest.fail(f"the consumer sources are not available and the server answered: {error}")
    except transport.NetworkUnavailable as error:
        if transport.in_ci():
            pytest.fail(f"the consumer sources are not there and this is CI: {error}")
        pytest.skip(f"the consumer sources are not available: {error}")
    except discovery.MissingReference as error:
        pytest.fail(str(error))
    except discovery.MatrixError as error:
        pytest.fail(str(error))


def test_the_measurement_of_this_issue_is_a_test_that_is_there() -> None:
    """The one measurement this issue added is a real test of this repository."""

    names = discovery.declared_tests(EXPERIMENT.read_text(encoding="utf-8"))
    assert EXPERIMENT_TEST in names, f"{EXPERIMENT.name} has no {EXPERIMENT_TEST}"


def test_the_map_does_not_promise_a_supervisor_that_is_not_there() -> None:
    """The map is a compatibility matrix, and it says what it is.

    It is not a migration, not an implementation and not a promise that
    the Supervisor exists: the Supervisor is the ADR of #18 away.
    """

    text = _document().lower()
    for claim in (
        "nothing here is a migration",
        "not an implementation",
        "the supervisor is not written yet",
    ):
        assert claim in text, f"the map does not say {claim!r}"
