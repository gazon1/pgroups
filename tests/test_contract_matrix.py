"""The contract matrix is checked against the contracts it maps.

The matrix in `docs/contract-matrix.md` names the library's own contract
tests and the two consumers' test names. A name that does not exist is a
map of nothing, so every name is checked: the library's names against THIS
repository, the consumers' names against the pinned commits of the two
consumer repositories.

THE RULES OF THIS GATE, in one place:

1. COMMIT IDENTITY. A consumer file is fetched from the PINNED commit and
   from nothing else. A branch, a default branch and another SHA are not
   answers to the question the matrix asks.
2. FAIL CLOSED IN CI. A gate that could not check what it must check may
   not call itself green. In CI an unavailable consumer source is a
   FAILURE.
3. OFFLINE DEVELOPER WORKFLOW. On a developer's own machine a network that
   is not there is an explicit SKIP. The skip may not hide an HTTP
   answer, a wrong SHA or a file that is not there.
4. BOUNDED NETWORK WORK. The number of requests, the timeout of one
   request, the number of retries and the total budget are all bounded.
   A wait may not carry the work past the budget.
5. MATRIX COMPLETENESS. Every row of the matrix is a valid row of four
   cells, every contract area of the library is named, and every contract
   test that was chosen is named in the row of its contract.
6. TEST EXISTENCE. A reference names ONE test that pytest would collect,
   and not a file, and not a function that pytest does not collect.
7. GAP ACCURACY. The gaps are an exact list, and not a list that may
   carry anything else.
8. NO SEMANTIC OVERCLAIM. The matrix says where a contract is written
   down and what checks it. It does not prove that two consumers mean the
   same thing by it.
9. NO RUNTIME COUPLING. This gate is documentation and tests. It changes
   no runtime API, no supervisor behaviour and no process ownership.

WHAT IS CHECKED AND WHAT IS NOT: the EXISTENCE of a test is checked, and
the MEANING of a test is not. A test that exists may check something else
than the contract of the row that names it, and no name in a file proves
that it does. The matrix says which test belongs to which contract, and a
human reads the two.
"""

from __future__ import annotations

import ast
import os
import re
import time
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
MATRIX = ROOT / "docs" / "contract-matrix.md"

# The commits the matrix is written against. A commit and not a branch: the
# answer of a branch is the answer of today.
PINS = {
    "chatgpt-use": "e38514acc993bdcc014143e979ce3db2d7ff2785",
    "agent-isolation": "61773d3fa53cb4159c1016f9064cc9757e1dd7f4",
}

# The seconds the whole network check may take, the seconds one fetch may
# take, how many times a TRANSIENT failure is tried again, and the seconds
# between two attempts.
BUDGET = 30.0
PER_REQUEST = 10.0
ATTEMPTS = 3
BACKOFF = 1.0

HEADERS = (
    "The contract",
    "The library's own proof",
    "`chatgpt-use`",
    "`agent-isolation`",
)

COMMIT = re.compile(r"^[0-9a-f]{40}$")

# The contract tests that were chosen, and the gaps that were measured.
# They are here and not in the document, because the document is the map
# and this is the list the map is held against.
CONTRACT_TESTS: dict[str, tuple[str, ...]] = {
    "The command is an argv and not a shell string": (
        "tests/test_command.py::test_one_string_is_not_a_sequence_of_arguments",
        "tests/test_runner.py::test_the_argv_boundaries_survive_verbatim",
    ),
    "The working directory and the environment are the ones the caller gave": (
        "tests/test_command.py::test_the_working_directory_is_kept",
        "tests/test_command.py::test_an_inherited_environment_is_not_an_empty_one",
        "tests/test_runner.py::test_the_child_runs_in_the_working_directory_it_was_given",
    ),
    "The policy carries the deadline, the caps and the strategy, and nothing else": (
        "tests/test_supervision.py::test_the_strategy_cannot_be_chosen_by_accident",
        "tests/test_supervision.py::test_a_deadline_that_is_not_a_number_of_seconds_is_refused",
    ),
    "The exit status is the child's own": (
        "tests/test_result.py::test_a_child_that_exited_is_complete_and_not_stopped",
        "tests/test_runner.py::test_a_non_zero_exit_is_reported_as_the_exit_it_is",
    ),
    "A status that another reaper took is not invented": (
        "tests/test_runner.py::test_an_exit_status_taken_by_another_reaper_is_not_invented",
        "tests/test_runner.py::test_a_run_whose_status_was_taken_does_not_say_it_succeeded",
    ),
    "A spawn failure is not an exit status": (
        "tests/test_result.py::test_a_spawn_failure_has_no_output_and_no_return_code",
        "tests/test_runner.py::test_a_missing_executable_is_not_a_non_zero_exit",
        "tests/test_runner.py::test_a_command_that_cannot_be_executed_is_not_a_missing_one",
    ),
    "A missing working directory is not a missing command": (
        "tests/test_runner.py::test_a_missing_working_directory_is_not_a_missing_command",
    ),
    "The deadline stops the child and ends the waiting": (
        "tests/test_runner.py::test_the_deadline_stops_the_child_and_ends_the_waiting",
        "tests/test_runner.py::test_the_deadline_beats_an_exit_the_runner_noticed_too_late",
    ),
    "A run that WE stopped carries no exit status": (
        "tests/test_result.py::test_a_stopped_run_carries_no_return_code",
    ),
    "The cancel flag stops the run": (
        "tests/test_runner.py::test_the_cancel_flag_stops_the_child",
        "tests/test_supervision.py::test_the_policy_carries_no_command_and_no_cancel_flag",
    ),
    "The byte cap is a cap, and it says so": (
        "tests/test_capture.py::test_the_pipe_keeps_at_most_its_cap",
        "tests/test_result.py::test_the_cap_makes_the_output_a_prefix_and_names_the_reason",
        "tests/test_runner.py::test_the_cap_stops_the_run_and_keeps_what_fits",
    ),
    "The capture that did not finish is a prefix and not a truncation": (
        "tests/test_result.py::test_a_held_pipe_is_a_prefix_but_not_a_truncation",
        "tests/test_runner.py::test_a_descendant_that_holds_the_pipe_leaves_the_capture_incomplete",
    ),
    "A failed pipe is not a cap and not a hang": (
        "tests/test_result.py::test_a_failed_capture_is_a_prefix_and_not_a_truncation",
        "tests/test_runner.py::test_a_read_error_is_not_a_cap",
    ),
    "The owned group is a group of its own, so one signal reaches the tree": (
        "tests/test_runner.py::test_the_owned_group_takes_the_descendants_with_it",
        "tests/test_backend.py::test_the_report_names_the_mechanism_each_strategy_uses",
    ),
    "The direct-child strategy never signals a group": (
        "tests/test_backend.py::test_the_direct_child_strategy_never_signals_a_group",
        "tests/test_runner.py::test_the_direct_child_strategy_never_signals_a_group",
    ),
    "The owned group takes the descendants with it": (
        "tests/test_runner.py::test_the_owned_group_takes_the_descendant_that_held_the_pipe",
        "tests/test_runner.py::test_the_owned_group_takes_the_descendant_that_closed_the_pipes",
    ),
    "A descendant that LEFT the group is not stopped: the group is not a containment": (
        "tests/test_runner.py::test_the_escape_boundary_is_pinned",
        "tests/test_runner.py::test_a_descendant_that_leaves_the_group_keeps_running",
    ),
    "No descriptor and no thread of the package outlives the run": (
        "tests/test_runner.py::test_the_readers_are_all_gone_when_the_run_returns",
        "tests/test_runner.py::test_the_run_leaves_no_thread_of_its_own_behind",
    ),
    "ONE thread owns every descriptor, and there is no reader thread": (
        "tests/test_runner.py::test_the_run_leaves_no_thread_of_its_own_behind",
        "tests/test_capture.py::test_the_drain_reads_pipes_and_never_the_writer",
    ),
    "Every ending goes through the one finalization path": (
        "tests/test_runner.py::test_every_stop_goes_through_the_one_finalization_path",
        "tests/test_runner.py::test_the_context_exit_goes_through_the_one_finalization_path",
    ),
    "A child that refused the signal is handed back and not lost": (
        "tests/test_result.py::test_a_child_that_refused_the_signal_is_handed_back",
        "tests/test_runner.py::test_the_direct_child_that_refused_the_signal_answers_at_the_deadline",
        "tests/test_ownership.py::test_a_lost_ownership_is_never_signalled_again",
    ),
    "The leader is not reaped until the cleanup is done": (
        "tests/test_runner.py::test_the_owned_group_is_signalled_while_it_is_still_ours",
        "tests/test_runner.py::test_the_leader_is_never_polled_for_its_completion",
    ),
    "A lost ownership is not a stopped group": (
        "tests/test_runner.py::test_a_lost_ownership_is_not_a_group_that_was_stopped",
        "tests/test_ownership.py::test_a_lost_ownership_is_never_signalled_again",
    ),
    "The group is looked at twice, and stopped in between": (
        "tests/test_runner.py::test_the_group_is_hard_stopped_between_the_two_looks",
        "tests/test_backend.py::test_the_look_of_the_group_is_a_fresh_snapshot_every_time",
    ),
    "The cleanup is bounded: the answer comes, and it comes in time": (
        "tests/test_budgets.py::test_the_cleanup_of_a_hostile_run_stays_inside_the_bound",
        "tests/test_budgets.py::test_the_documented_bound_is_the_bound",
    ),
    "The stdin is the caller's, or empty, or the payload - never two of them": (
        "tests/test_runner.py::test_the_child_inherits_the_callers_stdin",
        "tests/test_runner.py::test_the_payload_reaches_the_child_on_stdin",
        "tests/test_runner.py::test_a_child_without_a_payload_reads_the_empty_device",
    ),
    "The capabilities report says what the backend cannot do": (
        "tests/test_backend.py::test_the_report_says_what_the_mechanism_cannot_do",
        "tests/test_backend.py::test_the_report_names_the_limit_of_the_listing_only_where_it_is_one",
    ),
    "The result refuses the combinations that cannot come out of a run": (
        "tests/test_result.py::test_an_exited_run_without_an_exit_status_is_refused",
        "tests/test_result.py::test_a_stopped_run_with_an_exit_status_is_refused",
        "tests/test_supervision.py::test_the_policy_is_immutable",
    ),
    "The outcome vocabulary is the consumer's own": (
        "tests/test_result.py::test_the_outcomes_are_distinct_types",
    ),
    "The package is pinned, and it imports nothing but the standard library": (
        "tests/test_packaging.py::test_the_version_is_pinned_and_immutable",
        "tests/test_packaging.py::test_the_package_imports_nothing_but_the_standard_library",
        "tests/test_packaging.py::test_the_package_does_not_import_a_consumer",
    ),
}

EXPECTED_GAPS: dict[str, tuple[str, ...]] = {
    "chatgpt-use": (
        "A status that another reaper took is not invented",
        "A missing working directory is not a missing command",
        "A failed pipe is not a cap and not a hang",
        "The direct-child strategy never signals a group",
        "ONE thread owns every descriptor, and there is no reader thread",
        "The leader is not reaped until the cleanup is done",
        "A lost ownership is not a stopped group",
        "The group is looked at twice, and stopped in between",
        "The stdin is the caller's, or empty, or the payload - never two of them",
        "The capabilities report says what the backend cannot do",
        "The result refuses the combinations that cannot come out of a run",
    ),
    "agent-isolation": (
        "The policy carries the deadline, the caps and the strategy, and nothing else",
        "A status that another reaper took is not invented",
        "A missing working directory is not a missing command",
        "The cancel flag stops the run",
        "The byte cap is a cap, and it says so",
        "The capture that did not finish is a prefix and not a truncation",
        "A failed pipe is not a cap and not a hang",
        "The owned group is a group of its own, so one signal reaches the tree",
        "The owned group takes the descendants with it",
        "A descendant that LEFT the group is not stopped: the group is not a containment",
        "No descriptor and no thread of the package outlives the run",
        "ONE thread owns every descriptor, and there is no reader thread",
        "The leader is not reaped until the cleanup is done",
        "A lost ownership is not a stopped group",
        "The group is looked at twice, and stopped in between",
        "The cleanup is bounded: the answer comes, and it comes in time",
        "The capabilities report says what the backend cannot do",
        "The result refuses the combinations that cannot come out of a run",
    ),
}


class MatrixError(Exception):
    """The document is wrong."""


class MissingReference(MatrixError):
    """A named test is not there."""


class ConsumerSourceError(Exception):
    """The consumer's file could not be had."""


class HttpStatusError(ConsumerSourceError):
    """The server answered, and the answer was NO."""


class TransientHttpError(ConsumerSourceError):
    """The server answered, and the answer was 'come back later'."""

    def __init__(self, url: str, code: int, retry_after: float | None = None) -> None:
        super().__init__(f"{url} answered {code}")
        self.url = url
        self.code = code
        self.retry_after = retry_after


class ServiceUnavailable(ConsumerSourceError):
    """The server was busy or down, and it stayed that way."""


class NetworkUnavailable(ConsumerSourceError):
    """There was no network to ask."""


def _in_ci() -> bool:
    """Whether this run is a gate and not a developer's machine."""
    return os.environ.get("CI", "").strip().lower() in {"1", "true", "yes"}


def _section_lines(text: str, heading: str) -> tuple[list[str], int]:
    """The lines of one section, and the number of the first of them.

    A section that is not there, or that is there twice, is an ERROR and
    not an empty section: an empty section would turn a check into a
    success that checked nothing.
    """
    lines = text.splitlines()
    starts = [index for index, line in enumerate(lines) if line.strip() == heading]
    if len(starts) != 1:
        raise MatrixError(f"the document has {len(starts)} {heading} sections")
    start = starts[0]
    for index in range(start + 1, len(lines)):
        if lines[index].startswith("## "):
            return lines[start + 1 : index], start + 2
    return lines[start + 1 :], start + 2


def _section(text: str, heading: str) -> str:
    """The text of one section, and not a line of the next one."""
    lines, _number = _section_lines(text, heading)
    return "\n".join(lines)


def _cells(line: str, number: int) -> list[str]:
    """The cells of one table row."""
    stripped = line.strip()
    if not stripped.startswith("|") or not stripped.endswith("|"):
        raise MatrixError(f"line {number}: a matrix row is not a row: {line}")
    return [cell.strip() for cell in stripped[1:-1].split("|")]


def _rows_with_numbers(text: str) -> list[tuple[int, list[str]]]:
    """The contract rows of the matrix, and the line of every one.

    A row that is malformed is REFUSED and not dropped: a row that is
    dropped is a contract that nobody is watching. Every non-empty line
    of the section is a row, and a line that is not a row is an error.
    """
    lines, first = _section_lines(text, "## The matrix")
    numbered = [(number, line) for number, line in enumerate(lines, start=first) if line.strip()]
    if len(numbered) < 3:
        raise MatrixError(f"line {first}: the matrix table has no rows")
    header_number, header_line = numbered[0]
    header = _cells(header_line, header_number)
    if header != list(HEADERS):
        raise MatrixError(
            f"line {header_number}: the matrix header is {header} and not {list(HEADERS)}"
        )
    separator_number, separator_line = numbered[1]
    separator = _cells(separator_line, separator_number)
    if len(separator) != 4 or any(not re.fullmatch(r"-+", cell) for cell in separator):
        raise MatrixError(f"line {separator_number}: the matrix table has no separator row")
    rows = []
    for number, line in numbered[2:]:
        cells = _cells(line, number)
        if len(cells) != 4:
            raise MatrixError(f"line {number}: a matrix row has {len(cells)} cells and not four")
        if not cells[0]:
            raise MatrixError(f"line {number}: a matrix row names no contract")
        if not cells[1]:
            raise MatrixError(f"line {number}: a matrix row names no proof")
        rows.append((number, cells))
    for number, row in rows:
        _row_references(row, number)
    return rows


def _rows(text: str) -> list[list[str]]:
    """The cells of every contract row of the matrix."""
    return [cells for _number, cells in _rows_with_numbers(text)]


def _split(reference: str) -> tuple[str | None, str, str | None]:
    """A reference into its consumer, its file and its test name."""
    left, separator, name = reference.partition("::")
    if ":" in left:
        repo, _, path = left.partition(":")
    else:
        repo, path = "", left
    if not separator:
        name = ""
    return (repo or None), path, name or None


def _check_shape(reference: str, path: str, name: str | None) -> None:
    """A reference names a collectible test file and ONE test in it.

    A reference to a file and not to a test is not a reference: a file
    may hold many tests, and the matrix says WHICH one checks the
    contract. The name of a test is the name of a function, or the name
    of a method of a collected class and then the name of the class.
    """
    if not path.startswith("tests/") or not path.endswith(".py"):
        raise MatrixError(f"a reference does not name a test file: {reference}")
    if not Path(path).name.startswith("test_"):
        raise MatrixError(f"a reference does not name a test file pytest collects: {reference}")
    if not name:
        raise MatrixError(f"a reference names a file and not a test: {reference}")
    parts = name.split("::")
    if len(parts) > 2:
        raise MatrixError(f"a reference does not name one test: {reference}")
    for part in parts:
        if not part.isidentifier():
            raise MatrixError(f"a reference does not name a test: {reference}")
    if not parts[-1].startswith("test_"):
        raise MatrixError(f"a reference does not name a test: {reference}")
    if len(parts) == 2 and not parts[0].startswith("Test"):
        raise MatrixError(f"a reference does not name a test of a collected class: {reference}")


def _cell_references(cell: str, repo: str | None, number: int | None = None) -> list[str]:
    """The references of one cell.

    A cell is a list of references in backticks, separated by a comma and
    a space, and NOTHING else: a cell with text in it is a cell that
    somebody wrote by hand, and the gate refuses it instead of reading
    the references out of it.
    """
    where = f"line {number}: " if number is not None else ""
    found = []
    for part in cell.split(", "):
        if len(part) < 2 or not part.startswith("`") or not part.endswith("`") or "`" in part[1:-1]:
            raise MatrixError(f"{where}a cell is not a list of references: {cell}")
        found.append(part[1:-1])
    if not found:
        raise MatrixError(f"{where}a cell names no test: {cell}")
    if len(set(found)) != len(found):
        raise MatrixError(f"{where}a reference is twice in one cell: {found}")
    for reference in found:
        named, path, name = _split(reference)
        if named != repo:
            raise MatrixError(f"{where}a reference of the {repo} column names {named}: {reference}")
        try:
            _check_shape(reference, path, name)
        except MatrixError as error:
            raise MatrixError(f"{where}{error}; the cell is {cell}") from error
    return found


def _row_references(
    row: list[str], number: int | None = None
) -> tuple[list[str], dict[str, list[str]]]:
    """The library's references of a row and the consumers' ones."""
    _contract, proof, chatgpt_use, agent_isolation = row
    library = _cell_references(proof, None, number)
    consumers: dict[str, list[str]] = {}
    for repo, cell in (("chatgpt-use", chatgpt_use), ("agent-isolation", agent_isolation)):
        if cell == "-":
            continue
        consumers[repo] = _cell_references(cell, repo, number)
    return library, consumers


def _collectible_tests(source: str) -> set[str]:
    """The tests of a source that PYTEST would collect.

    pytest collects a module level function whose name starts with
    `test_`, and a method whose name starts with `test_` in a class
    whose name starts with `Test` and that has no `__init__`. A
    function inside a function is not a test, and a method of a class
    that pytest does not collect is not a test either. The names are
    read with the PARSER and not with a regular expression, and no code
    of the source is run.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError as error:
        raise MatrixError(f"the source is not python: {error}") from error
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name.startswith("test_"):
                names.add(node.name)
        elif isinstance(node, ast.ClassDef):
            if not node.name.startswith("Test"):
                continue
            if any(
                isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
                and child.name == "__init__"
                for child in node.body
            ):
                continue
            for child in node.body:
                if isinstance(
                    child, (ast.FunctionDef, ast.AsyncFunctionDef)
                ) and child.name.startswith("test_"):
                    names.add(f"{node.name}::{child.name}")
    return names


def _gaps(text: str) -> dict[str, list[str]]:
    """The gaps of the document, per consumer, and every one of them once."""
    lines, first = _section_lines(text, "## The gaps")
    gaps: dict[str, list[str]] = {}
    consumer = None
    for number, line in enumerate(lines, start=first):
        stripped = line.strip()
        match = re.fullmatch(r"`([a-z0-9-]+)` checks no contract of:", stripped)
        if match:
            consumer = match.group(1)
            if consumer not in PINS:
                raise MatrixError(f"line {number}: the gaps name an unknown consumer: {consumer}")
            if consumer in gaps:
                raise MatrixError(f"line {number}: the gaps have two {consumer} sections")
            gaps[consumer] = []
            continue
        if stripped.startswith("- ") and consumer is not None:
            entry = stripped[2:].strip()
            if not entry:
                raise MatrixError(f"line {number}: the {consumer} gaps have an empty one")
            if entry in gaps[consumer]:
                raise MatrixError(f"line {number}: the {consumer} gap is twice: {entry}")
            gaps[consumer].append(entry)
    for repo in PINS:
        if repo not in gaps:
            raise MatrixError(f"the gaps have no {repo} section")
    return gaps


def _gaps_of_the_matrix(rows: list[list[str]]) -> dict[str, list[str]]:
    """The gaps the matrix itself says, read out of its rows."""
    expected: dict[str, list[str]] = {repo: [] for repo in PINS}
    for contract, _proof, chatgpt_use, agent_isolation in rows:
        for repo, cell in (("chatgpt-use", chatgpt_use), ("agent-isolation", agent_isolation)):
            if cell == "-":
                expected[repo].append(contract)
    return expected


def _check_gaps(text: str, rows: list[list[str]]) -> None:
    """The gaps of the document ARE the expected gaps and ARE the gaps of
    the matrix. Three lists, one truth: an extra entry, a missing entry,
    an entry twice and a missing section are all errors."""
    actual = _gaps(text)
    of_the_matrix = _gaps_of_the_matrix(rows)
    for repo in PINS:
        expected = sorted(EXPECTED_GAPS[repo])
        if sorted(actual[repo]) != expected:
            raise MatrixError(
                f"the {repo} gaps are not the expected ones: "
                f"{sorted(actual[repo])} and not {expected}"
            )
        if sorted(of_the_matrix[repo]) != expected:
            raise MatrixError(
                f"the gaps of the matrix and the expected gaps of {repo} differ: "
                f"{sorted(of_the_matrix[repo])} and not {expected}"
            )


def _check_contract_tests(text: str) -> None:
    """Every contract test that was chosen is named in the row of its
    contract, and the error says which one and where."""
    rows = _rows_with_numbers(text)
    by_contract = {cells[0]: (number, cells) for number, cells in rows}
    for contract, wanted in CONTRACT_TESTS.items():
        if contract not in by_contract:
            raise MatrixError(f"the matrix has no row for the contract {contract}")
        number, cells = by_contract[contract]
        named = set(_cell_references(cells[1], None, number))
        for reference in wanted:
            if reference not in named:
                raise MatrixError(
                    f"line {number}: the row of {contract} does not name the contract test "
                    f"{reference}"
                )


def _check_library_tests(rows: list[list[str]]) -> None:
    """Every library name of the matrix is a test that pytest collects."""
    library, _consumers = _all_references(rows)
    for reference in library:
        path, _, name = reference.partition("::")
        source = (ROOT / path).read_text(encoding="utf-8")
        if name not in _collectible_tests(source):
            raise MatrixError(f"{path}: {name} is not a test that pytest collects")


def _url(repo: str, path: str) -> str:
    """The file at the PINNED commit. Never a branch and never another
    commit: the answer of a branch is the answer of today."""
    return f"https://raw.githubusercontent.com/gazon1/{repo}/{PINS[repo]}/{path}"


def _is_transient_status(code: int) -> bool:
    """429 is a rate limit and 5xx is a service that is not up: both are
    worth another try. Every other code is the answer."""
    return code == 429 or 500 <= code < 600


def _retry_after(error: urllib.error.HTTPError) -> float | None:
    """The seconds the server asks for, when it says them in seconds."""
    headers = error.headers
    if headers is None:
        return None
    value = headers.get("Retry-After")
    if value is None:
        return None
    try:
        seconds = float(value.strip())
    except (AttributeError, TypeError, ValueError):
        return None
    return seconds if seconds >= 0 else None


def _classify_http(url: str, error: urllib.error.HTTPError) -> ConsumerSourceError:
    """An HTTP answer is either the answer, or an invitation to come back."""
    if _is_transient_status(error.code):
        return TransientHttpError(url, error.code, _retry_after(error))
    return HttpStatusError(f"{url} answered {error.code}")


def _fetch(url: str, timeout: float) -> str:
    """One fetch, and the CLASSIFICATION of what came back.

    An HTTP answer that says NO - a 404, a 410 - is a permanent answer
    and not a network that was not there. A 429 and a 5xx are the server
    saying that it is busy or down: they are worth another try, and only
    they are.
    """
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return response.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        raise _classify_http(url, error) from error
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise NetworkUnavailable(f"{url}: {error}") from error


def _wait(retry_after: float | None, remaining: float) -> float:
    """How long to wait before the next try: what the server asked for,
    and never more than what is left of the budget."""
    wanted = BACKOFF if retry_after is None else retry_after
    return max(0.0, min(wanted, remaining))


def _attempt(url: str, timeout: float, fetch) -> str:
    """One fetch, and the classification of what it answered.

    The transport may be a stand-in in a test, and it may answer with a
    bare `urllib.error.HTTPError`: the classification happens HERE, so
    that the stand-in and the real transport are told apart the same
    way.
    """
    try:
        return fetch(url, timeout)
    except urllib.error.HTTPError as error:
        raise _classify_http(url, error) from error
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise NetworkUnavailable(f"{url}: {error}") from error


def _consumer_sources(
    repo: str,
    paths: set[str],
    fetch=_fetch,
    sleep=time.sleep,
    now=time.monotonic,
) -> dict[str, str]:
    """The consumer files at the pinned commit.

    A TRANSIENT failure - a 429, a 5xx, a timeout, a refused connection -
    is tried again, and the wait is bounded by the budget. An HTTP
    answer that says NO is neither and is not tried again. There is no
    other commit to fall back to: a file that is not there at the pinned
    commit is not there, and that is a failure.
    """
    deadline = now() + BUDGET
    sources: dict[str, str] = {}
    for path in sorted(paths):
        url = _url(repo, path)
        for attempt in range(ATTEMPTS):
            remaining = deadline - now()
            if remaining <= 0:
                raise NetworkUnavailable(f"{url}: the network took the budget")
            try:
                sources[path] = _attempt(url, min(PER_REQUEST, remaining), fetch)
                break
            except HttpStatusError:
                raise
            except TransientHttpError as error:
                if attempt == ATTEMPTS - 1:
                    raise ServiceUnavailable(f"{url}: {error}") from error
                sleep(_wait(error.retry_after, deadline - now()))
            except NetworkUnavailable as error:
                if attempt == ATTEMPTS - 1:
                    raise NetworkUnavailable(f"{url}: {error}") from error
                sleep(min(BACKOFF, max(0.0, deadline - now())))
    return sources


def _consumer_references(rows: list[list[str]]) -> dict[str, list[str]]:
    """The consumer references of the matrix, per consumer."""
    _library, consumers = _all_references(rows)
    return consumers


def _document_references(text: str) -> dict[str, list[str]]:
    """The consumer references of the WHOLE document: the table and the
    prose around it. A reference in the prose is a reference too."""
    found: dict[str, list[str]] = {repo: [] for repo in PINS}
    for repo, rest in re.findall(r"`([a-z0-9-]+):([^`]+)`", text):
        if repo in found:
            found[repo].append(f"{repo}:{rest}")
    return found


def _verify_consumers(references: dict[str, list[str]], fetch=_fetch, sleep=time.sleep) -> None:
    """Every consumer name is a test that pytest collects at the pinned
    commit."""
    for repo, found in references.items():
        if not found:
            continue
        paths = {_split(reference)[1] for reference in found}
        sources = _consumer_sources(repo, paths, fetch=fetch, sleep=sleep)
        for reference in sorted(set(found)):
            _repo, path, name = _split(reference)
            source = sources[path]
            if name not in _collectible_tests(source):
                raise MissingReference(f"{repo}: {path}: {name} is not a test that pytest collects")


def _consumer_check(
    references: dict[str, list[str]], fetch=_fetch, ci=None, sleep=time.sleep
) -> None:
    """The consumer check, and what it does with each failure.

    A failure is a failure. A network that is not there, and a service
    that stayed down, are a skip LOCALLY and a failure in CI, where a
    gate that cannot check is not a gate. An HTTP answer that says NO is
    a failure in both.
    """
    in_ci = _in_ci() if ci is None else ci
    try:
        _verify_consumers(references, fetch=fetch, sleep=sleep)
    except HttpStatusError as error:
        pytest.fail(f"the consumer sources are NOT there: {error}")
    except (ServiceUnavailable, NetworkUnavailable) as error:
        if in_ci:
            pytest.fail(f"the consumer sources are not there and this is CI: {error}")
        pytest.skip(f"the consumer sources are not available: {error}")
    except MissingReference as error:
        pytest.fail(str(error))


NL = chr(10)


def _document() -> str:
    return MATRIX.read_text(encoding="utf-8")


def _document_with(rows: list[list[str]], gaps: dict[str, list[str]] | None = None) -> str:
    """A document with a matrix and a gaps section, for the checks that
    need a row of their own."""
    lines = [
        "# the map",
        "",
        "## What is pinned",
        "",
        "| What | Which one |",
        "|---|---|",
        "| `chatgpt-use` | commit `" + PINS["chatgpt-use"] + "` |",
        "| `agent-isolation` | commit `" + PINS["agent-isolation"] + "` |",
        "",
        "## The matrix",
        "",
        "| " + " | ".join(HEADERS) + " |",
        "|---|---|---|---|",
    ]
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")
    lines += ["", "## The gaps", ""]
    for repo in PINS:
        lines += ["`" + repo + "` checks no contract of:", ""]
        for gap in (gaps or {}).get(repo, []):
            lines.append("- " + gap)
        lines.append("")
    lines += ["## The differences", "", "- THE TREE.", "", "## What this map is not", ""]
    return NL.join(lines)


def _fake_fetch(body: str):
    def fetch(url: str, timeout: float) -> str:
        return body

    return fetch


def _failing_fetch(error: Exception):
    def fetch(url: str, timeout: float) -> str:
        raise error

    return fetch


def _http_error(code: int, headers: dict[str, str] | None = None) -> urllib.error.HTTPError:
    message = Message()
    for key, value in (headers or {}).items():
        message[key] = value
    return urllib.error.HTTPError("https://example.invalid/x", code, "no", message, None)


class _Clock:
    """A clock of the test, that the sleeps of the test move."""

    def __init__(self) -> None:
        self.moment = 0.0
        self.waits: list[float] = []

    def time(self) -> float:
        return self.moment

    def sleep(self, seconds: float) -> None:
        self.waits.append(seconds)
        self.moment += seconds


def _library_reference(name: str = "test_a_contract_is_proved") -> str:
    return "`tests/test_command.py::" + name + "`"


def _consumer_reference(repo: str, name: str) -> str:
    path = "tests/python/test_process_kit.py" if repo == "chatgpt-use" else "tests/test_proc.py"
    return f"`{repo}:{path}::{name}`"


def test_the_matrix_has_a_row_for_every_contract_area() -> None:
    rows = _rows(_document())

    assert len(rows) == 30, rows
    contracts = [row[0] for row in rows]
    assert len(set(contracts)) == len(contracts), "a contract is twice"
    for contract, proof, chatgpt_use, agent_isolation in rows:
        assert contract and proof
        assert chatgpt_use and agent_isolation


def test_the_matrix_keeps_every_contract_it_had() -> None:
    """The thirty contracts are the thirty contracts: a contract that is
    gone is a contract nobody is watching."""
    rows = _rows(_document())

    assert [row[0] for row in rows] == list(CONTRACT_TESTS)
    assert len(CONTRACT_TESTS) == 30


def test_a_malformed_row_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace(
        "| A contract | " + _library_reference() + " | - | - |",
        "| A contract | " + _library_reference() + " | - |",
    )

    with pytest.raises(MatrixError):
        _rows(broken)


def test_a_row_with_too_many_cells_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace(
        "| A contract | " + _library_reference() + " | - | - |",
        "| A contract | " + _library_reference() + " | - | - | - |",
    )

    with pytest.raises(MatrixError):
        _rows(broken)


def test_a_row_without_a_contract_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace(
        "| A contract | " + _library_reference() + " | - | - |",
        "|  | " + _library_reference() + " | - | - |",
    )

    with pytest.raises(MatrixError):
        _rows(broken)


def test_a_row_without_a_proof_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace(
        "| A contract | " + _library_reference() + " | - | - |",
        "| A contract |  | - | - |",
    )

    with pytest.raises(MatrixError):
        _rows(broken)


def test_a_matrix_with_the_wrong_header_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace("| " + " | ".join(HEADERS) + " |", "| one | two | three | four |")

    with pytest.raises(MatrixError):
        _rows(broken)


def test_a_matrix_without_a_separator_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace(
        "|---|---|---|---|", "| A contract | " + _library_reference() + " | - | - |"
    )

    with pytest.raises(MatrixError):
        _rows(broken)


def test_a_broken_separator_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace("|---|---|---|---|", "|---|---|---|x|")

    with pytest.raises(MatrixError):
        _rows(broken)


def test_a_row_that_is_not_a_row_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace(
        "| A contract | " + _library_reference() + " | - | - |",
        "A contract, a proof, -, -",
    )

    with pytest.raises(MatrixError):
        _rows(broken)


def test_the_error_names_the_line_of_the_broken_row() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace(
        "| A contract | " + _library_reference() + " | - | - |",
        "| A contract | " + _library_reference() + " | - |",
    )

    with pytest.raises(MatrixError) as failure:
        _rows(broken)

    assert "line 14" in str(failure.value), failure.value


def test_a_table_of_another_section_is_not_a_row_of_the_matrix() -> None:
    """The pinned table has rows too, and they are not contracts."""
    text = _document_with([["A contract", _library_reference(), "-", "-"]])

    rows = _rows(text)

    assert len(rows) == 1, rows


def test_a_matrix_without_a_section_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace("## The matrix", "## The maps")

    with pytest.raises(MatrixError):
        _rows(broken)


def test_two_matrix_sections_are_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    doubled = text.replace("## The gaps", "## The matrix" + NL + NL + "## The gaps")

    with pytest.raises(MatrixError):
        _rows(doubled)


def test_a_duplicate_reference_in_a_cell_is_refused() -> None:
    text = _document_with(
        [["A contract", _library_reference() + ", " + _library_reference(), "-", "-"]]
    )

    with pytest.raises(MatrixError):
        _rows(text)


def test_a_reference_of_the_wrong_consumer_is_refused() -> None:
    text = _document_with(
        [
            [
                "A contract",
                _library_reference(),
                "`agent-isolation:tests/test_x.py::test_x`",
                "-",
            ]
        ]
    )

    with pytest.raises(MatrixError):
        _rows(text)


def test_a_reference_that_is_not_a_test_is_refused() -> None:
    text = _document_with([["A contract", "`tests/test_command.py::not a name`", "-", "-"]])

    with pytest.raises(MatrixError):
        _rows(text)


def test_a_reference_that_is_not_a_test_file_is_refused() -> None:
    text = _document_with([["A contract", "`src/process_kit/runner.py::test_x`", "-", "-"]])

    with pytest.raises(MatrixError):
        _rows(text)


def test_a_reference_to_a_file_and_not_to_a_test_is_refused() -> None:
    """A file may hold many tests: a reference that names a file names
    nothing that checks the contract."""
    text = _document_with([["A contract", "`tests/test_command.py`", "-", "-"]])

    with pytest.raises(MatrixError):
        _rows(text)


def test_a_consumer_reference_to_a_file_and_not_to_a_test_is_refused() -> None:
    text = _document_with(
        [
            [
                "A contract",
                _library_reference(),
                "`chatgpt-use:tests/python/test_process_kit.py`",
                "-",
            ]
        ]
    )

    with pytest.raises(MatrixError):
        _rows(text)


def test_a_consumer_cell_that_names_no_test_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "", "-"]])

    with pytest.raises(MatrixError):
        _rows(text)


def test_the_error_names_the_line_and_the_cell_of_a_broken_cell() -> None:
    text = _document_with([["A contract", _library_reference(), "`chatgpt-use:x`", "-"]])

    with pytest.raises(MatrixError) as failure:
        _rows(text)

    assert "line 14" in str(failure.value), failure.value
    assert "`chatgpt-use:x`" in str(failure.value), failure.value


def test_text_before_a_reference_in_a_cell_is_refused() -> None:
    text = _document_with(
        [["A contract", _library_reference(), "see `chatgpt-use:tests/test_x.py::test_x`", "-"]]
    )

    with pytest.raises(MatrixError):
        _rows(text)


def test_text_after_a_reference_in_a_cell_is_refused() -> None:
    text = _document_with(
        [
            [
                "A contract",
                _library_reference(),
                "`chatgpt-use:tests/test_x.py::test_x` and more",
                "-",
            ]
        ]
    )

    with pytest.raises(MatrixError):
        _rows(text)


def test_text_between_two_references_in_a_cell_is_refused() -> None:
    text = _document_with(
        [
            [
                "A contract",
                _library_reference(),
                "`chatgpt-use:tests/test_x.py::test_x` and `chatgpt-use:tests/y.py::test_y`",
                "-",
            ]
        ]
    )

    with pytest.raises(MatrixError):
        _rows(text)


def test_an_unclosed_backtick_in_a_cell_is_refused() -> None:
    text = _document_with(
        [["A contract", _library_reference(), "`chatgpt-use:tests/test_x.py::test_x", "-"]]
    )

    with pytest.raises(MatrixError):
        _rows(text)


def test_an_empty_item_in_a_cell_is_refused() -> None:
    text = _document_with(
        [
            [
                "A contract",
                _library_reference(),
                "`chatgpt-use:tests/test_x.py::test_x`, , `chatgpt-use:tests/y.py::test_y`",
                "-",
            ]
        ]
    )

    with pytest.raises(MatrixError):
        _rows(text)


def test_a_wrong_separator_in_a_cell_is_refused() -> None:
    text = _document_with(
        [
            [
                "A contract",
                _library_reference(),
                "`chatgpt-use:tests/test_x.py::test_x`,`chatgpt-use:tests/y.py::test_y`",
                "-",
            ]
        ]
    )

    with pytest.raises(MatrixError):
        _rows(text)


def test_a_reference_to_a_test_that_is_not_there_is_refused() -> None:
    rows = _rows(
        _document_with(
            [
                [
                    "A contract",
                    _library_reference(),
                    "`chatgpt-use:tests/python/test_process_kit.py::test_a_thing`",
                    "-",
                ]
            ]
        )
    )

    with pytest.raises(MissingReference):
        _verify_consumers(
            _consumer_references(rows),
            fetch=_fake_fetch("def another_test():\n    pass\n"),
        )


def test_a_consumer_reference_that_is_there_is_accepted() -> None:
    rows = _rows(
        _document_with(
            [
                [
                    "A contract",
                    _library_reference(),
                    "`chatgpt-use:tests/python/test_process_kit.py::test_a_thing`",
                    "`agent-isolation:tests/test_proc.py::test_another_thing`",
                ]
            ]
        )
    )

    _verify_consumers(
        _consumer_references(rows),
        fetch=_fake_fetch("def test_a_thing():\n    pass\n\ndef test_another_thing():\n    pass\n"),
    )


def test_every_library_name_in_the_matrix_exists_here() -> None:
    rows = _rows(_document())
    library, _consumers = _all_references(rows)

    assert library, "the matrix names no library test at all"
    _check_library_tests(rows)


def test_every_contract_area_of_the_library_is_in_the_matrix() -> None:
    """A contract area the library proves and the matrix does not name is a
    contract nobody is watching: the matrix has to grow with the suite.

    The FILE is named and not every test in it: a file holds the contract
    tests and the auxiliary ones, and the matrix names the contract.
    """
    library, _consumers = _all_references(_rows(_document()))
    named = {reference.partition("::")[0] for reference in library}

    for path in sorted((ROOT / "tests").glob("test_*.py")):
        if path.name == Path(__file__).name:
            continue
        assert f"tests/{path.name}" in named, path.name


def test_every_contract_test_is_named_in_the_row_of_its_contract() -> None:
    """The contract tests that were chosen are in the matrix, and in the
    row of the contract they belong to."""
    _check_contract_tests(_document())


def test_a_contract_test_the_row_does_not_name_is_refused() -> None:
    contract, wanted = next(iter(CONTRACT_TESTS.items()))
    reference = wanted[0]
    text = _document().replace(f"`{reference}`, ", "", 1)

    with pytest.raises(MatrixError) as failure:
        _check_contract_tests(text)

    assert contract in str(failure.value), failure.value
    assert reference in str(failure.value), failure.value


def test_every_contract_test_exists_in_the_library() -> None:
    for contract, wanted in CONTRACT_TESTS.items():
        for reference in wanted:
            path, _, name = reference.partition("::")
            source = (ROOT / path).read_text(encoding="utf-8")
            assert name in _collectible_tests(source), f"{contract}: {reference}"


def test_the_matrix_pins_the_commits_it_was_written_against() -> None:
    text = _document()
    section = _section(text, "## What is pinned")

    for repo, commit in PINS.items():
        rows = [line for line in section.splitlines() if line.startswith("| `" + repo + "` |")]
        assert len(rows) == 1, repo
        assert commit in rows[0], repo


def test_the_pins_are_commits_and_not_branches() -> None:
    for repo, commit in PINS.items():
        assert COMMIT.match(commit), commit
        assert commit in _url(repo, "tests/test_process_kit.py")
        assert "main" not in _url(repo, "tests/test_process_kit.py")


def test_the_consumer_source_is_fetched_from_the_pinned_commit() -> None:
    """The file is asked for at the pinned SHA, and at nothing else."""
    asked = []

    def fetch(url: str, timeout: float) -> str:
        asked.append(url)
        return "def test_a():\n    pass\n"

    sources = _consumer_sources(
        "chatgpt-use",
        {"tests/python/test_process_kit.py"},
        fetch=fetch,
        sleep=lambda seconds: None,
    )

    assert asked == [
        "https://raw.githubusercontent.com/gazon1/chatgpt-use/"
        + PINS["chatgpt-use"]
        + "/tests/python/test_process_kit.py"
    ], asked
    assert sources["tests/python/test_process_kit.py"]


def test_a_missing_consumer_file_is_not_fetched_from_another_commit() -> None:
    """A 404 at the pinned commit is not an invitation to try another one."""
    asked = []

    def fetch(url: str, timeout: float) -> str:
        asked.append(url)
        raise _http_error(404)

    with pytest.raises(HttpStatusError):
        _consumer_sources("chatgpt-use", {"tests/test_process_kit.py"}, fetch=fetch)

    assert len(asked) == 1, asked
    assert PINS["chatgpt-use"] in asked[0], asked


def test_every_consumer_name_in_the_matrix_exists_at_the_pinned_commit() -> None:
    _consumer_check(_consumer_references(_rows(_document())))


def test_every_consumer_reference_of_the_document_exists_at_the_pinned_commit() -> None:
    """A reference in the prose is a reference too: the differences
    section names tests, and those names are checked the same way."""
    references = _document_references(_document())

    assert references["chatgpt-use"], "the document names no consumer test at all"
    assert references["agent-isolation"], "the document names no consumer test at all"
    _consumer_check(references)


def test_the_gaps_are_the_contracts_no_consumer_checks() -> None:
    """The gap list is not a second opinion about the table: it IS the table."""
    _check_gaps(_document(), _rows(_document()))


def test_a_gap_that_is_not_a_gap_is_refused() -> None:
    text = _document_with(
        [["A contract", _library_reference(), "-", "-"]],
        {"chatgpt-use": ["A contract", "A contract nobody checks"]},
    )

    with pytest.raises(MatrixError):
        _check_gaps(text, _rows(text))


def test_a_missing_gap_is_refused() -> None:
    text = _document_with(
        [["A contract", _library_reference(), "-", "-"]],
        {"chatgpt-use": []},
    )

    with pytest.raises(MatrixError):
        _check_gaps(text, _rows(text))


def test_a_gap_of_a_contract_that_is_checked_is_refused() -> None:
    rows = [["A contract", _library_reference(), _consumer_reference("chatgpt-use", "t"), "-"]]
    text = _document_with(rows, {"chatgpt-use": ["A contract"]})

    with pytest.raises(MatrixError):
        _check_gaps(text, _rows(text))


def test_a_duplicate_gap_is_refused() -> None:
    text = _document_with(
        [["A contract", _library_reference(), "-", "-"]],
        {"chatgpt-use": ["A contract", "A contract"]},
    )

    with pytest.raises(MatrixError):
        _gaps(text)


def test_a_gap_of_an_unknown_consumer_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace(
        "`agent-isolation` checks no contract of:", "`someone` checks no contract of:"
    )

    with pytest.raises(MatrixError):
        _gaps(broken)


def test_a_gap_section_without_a_consumer_is_refused() -> None:
    text = _document().replace(
        "`agent-isolation` checks no contract of:", "someone checks no contract of:"
    )

    with pytest.raises(MatrixError):
        _gaps(text)


def test_a_gaps_section_that_is_not_there_is_refused() -> None:
    """A section that is not there is an error and not an empty list of
    gaps that is equal to an empty expected list."""
    text = _document().replace("## The gaps", "## The holes")

    with pytest.raises(MatrixError):
        _gaps(text)


def _all_references(rows: list[list[str]]) -> tuple[list[str], dict[str, list[str]]]:
    """Every reference of the matrix, the library's and the consumers'."""
    library: list[str] = []
    consumers: dict[str, list[str]] = {repo: [] for repo in PINS}
    for row in rows:
        here, theirs = _row_references(row)
        library += here
        for repo, found in theirs.items():
            consumers[repo] += found
    return library, consumers


def _one_row(references: str = "chatgpt-use:tests/test_x.py::test_a_thing") -> list[list[str]]:
    """A matrix of one row, with the consumer reference given."""
    return _rows(
        _document_with(
            [
                [
                    "A contract",
                    _library_reference(),
                    f"`{references}`",
                    "-",
                ]
            ]
        )
    )


def _fetch_answers(*answers: object):
    """A fetch that answers the given things, one after the other, and
    the list of the urls it was asked for."""
    asked: list[str] = []

    def fetch(url: str, timeout: float) -> str:
        asked.append(url)
        answer = answers[min(len(asked) - 1, len(answers) - 1)]
        if isinstance(answer, Exception):
            raise answer
        return str(answer)

    return fetch, asked


def test_a_404_is_a_failure_and_is_not_tried_again() -> None:
    fetch, asked = _fetch_answers(_http_error(404))

    with pytest.raises(HttpStatusError):
        _consumer_sources(
            "chatgpt-use", {"tests/test_process_kit.py"}, fetch=fetch, sleep=lambda s: None
        )

    assert len(asked) == 1, asked


def test_a_410_is_a_failure_and_is_not_tried_again() -> None:
    fetch, asked = _fetch_answers(_http_error(410))

    with pytest.raises(HttpStatusError):
        _consumer_sources(
            "chatgpt-use", {"tests/test_process_kit.py"}, fetch=fetch, sleep=lambda s: None
        )

    assert len(asked) == 1, asked


def test_a_503_is_tried_again_and_the_next_try_answers() -> None:
    fetch, asked = _fetch_answers(_http_error(503), "def test_a():\n    pass\n")

    sources = _consumer_sources(
        "chatgpt-use", {"tests/test_process_kit.py"}, fetch=fetch, sleep=lambda s: None
    )

    assert len(asked) == 2, asked
    assert sources["tests/test_process_kit.py"]


def test_a_service_that_stays_down_is_tried_a_bounded_number_of_times() -> None:
    fetch, asked = _fetch_answers(_http_error(503))

    with pytest.raises(ServiceUnavailable):
        _consumer_sources(
            "chatgpt-use", {"tests/test_process_kit.py"}, fetch=fetch, sleep=lambda s: None
        )

    assert len(asked) == ATTEMPTS, asked


def test_a_429_waits_for_what_the_server_asked_for() -> None:
    clock = _Clock()
    fetch, asked = _fetch_answers(
        _http_error(429, {"Retry-After": "2"}), "def test_a():\n    pass\n"
    )

    _consumer_sources(
        "chatgpt-use",
        {"tests/test_process_kit.py"},
        fetch=fetch,
        sleep=clock.sleep,
        now=clock.time,
    )

    assert clock.waits == [2.0], clock.waits
    assert len(asked) == 2, asked


def test_a_wait_may_not_carry_the_work_past_the_budget() -> None:
    clock = _Clock()
    fetch, asked = _fetch_answers(_http_error(429, {"Retry-After": "1000"}))

    with pytest.raises(NetworkUnavailable):
        _consumer_sources(
            "chatgpt-use",
            {"tests/test_process_kit.py"},
            fetch=fetch,
            sleep=clock.sleep,
            now=clock.time,
        )

    assert clock.waits == [BUDGET], clock.waits
    assert sum(clock.waits) <= BUDGET, clock.waits
    assert len(asked) == 1, asked


def test_a_service_that_stays_down_may_not_extend_the_budget() -> None:
    clock = _Clock()
    fetch, asked = _fetch_answers(_http_error(503))

    with pytest.raises(ServiceUnavailable):
        _consumer_sources(
            "chatgpt-use",
            {"tests/test_process_kit.py"},
            fetch=fetch,
            sleep=clock.sleep,
            now=clock.time,
        )

    assert len(asked) == ATTEMPTS, asked
    assert sum(clock.waits) <= BUDGET, clock.waits


def test_a_timeout_is_a_network_that_is_not_there() -> None:
    fetch, asked = _fetch_answers(TimeoutError("timed out"))

    with pytest.raises(NetworkUnavailable):
        _consumer_sources(
            "chatgpt-use", {"tests/test_process_kit.py"}, fetch=fetch, sleep=lambda s: None
        )

    assert len(asked) == ATTEMPTS, asked


def test_a_refused_connection_is_a_network_that_is_not_there() -> None:
    fetch, asked = _fetch_answers(urllib.error.URLError("no route to host"))

    with pytest.raises(NetworkUnavailable):
        _consumer_sources(
            "chatgpt-use", {"tests/test_process_kit.py"}, fetch=fetch, sleep=lambda s: None
        )

    assert len(asked) == ATTEMPTS, asked


def test_a_404_is_a_permanent_answer() -> None:
    assert isinstance(_classify_http("u", _http_error(404)), HttpStatusError)


def test_a_410_is_a_permanent_answer() -> None:
    assert isinstance(_classify_http("u", _http_error(410)), HttpStatusError)


def test_a_503_is_a_transient_answer() -> None:
    error = _classify_http("u", _http_error(503))

    assert isinstance(error, TransientHttpError)
    assert error.code == 503


def test_a_429_is_a_transient_answer_with_the_wait_it_asks_for() -> None:
    error = _classify_http("u", _http_error(429, {"Retry-After": "3"}))

    assert isinstance(error, TransientHttpError)
    assert error.retry_after == 3.0


def test_a_retry_after_that_is_not_a_number_is_no_wait_at_all() -> None:
    error = _classify_http("u", _http_error(429, {"Retry-After": "later"}))

    assert isinstance(error, TransientHttpError)
    assert error.retry_after is None


def test_the_real_fetch_answers_a_permanent_error_as_a_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def urlopen(url: str, timeout: float):
        raise _http_error(404)

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)

    with pytest.raises(HttpStatusError):
        _fetch("https://example.invalid/x", 1.0)


def test_the_real_fetch_answers_a_busy_server_as_a_transient_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def urlopen(url: str, timeout: float):
        raise _http_error(503)

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)

    with pytest.raises(TransientHttpError):
        _fetch("https://example.invalid/x", 1.0)


def test_the_real_fetch_answers_a_network_that_is_not_there_as_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def urlopen(url: str, timeout: float):
        raise urllib.error.URLError("no route to host")

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)

    with pytest.raises(NetworkUnavailable):
        _fetch("https://example.invalid/x", 1.0)


def test_a_network_that_is_not_there_is_a_skip_on_a_developers_machine() -> None:
    references = _consumer_references(_one_row())

    with pytest.raises(pytest.skip.Exception):
        _consumer_check(
            references,
            fetch=_failing_fetch(urllib.error.URLError("no route to host")),
            ci=False,
            sleep=lambda s: None,
        )


def test_a_network_that_is_not_there_is_a_failure_in_ci() -> None:
    references = _consumer_references(_one_row())

    with pytest.raises(pytest.fail.Exception):
        _consumer_check(
            references,
            fetch=_failing_fetch(urllib.error.URLError("no route to host")),
            ci=True,
            sleep=lambda s: None,
        )


def test_a_service_that_stays_down_is_a_failure_in_ci() -> None:
    references = _consumer_references(_one_row())

    with pytest.raises(pytest.fail.Exception):
        _consumer_check(
            references,
            fetch=_failing_fetch(_http_error(503)),
            ci=True,
            sleep=lambda s: None,
        )


def test_a_service_that_stays_down_is_a_skip_on_a_developers_machine() -> None:
    references = _consumer_references(_one_row())

    with pytest.raises(pytest.skip.Exception):
        _consumer_check(
            references,
            fetch=_failing_fetch(_http_error(503)),
            ci=False,
            sleep=lambda s: None,
        )


def test_an_http_answer_that_says_no_is_a_failure_in_ci_and_out_of_it() -> None:
    for ci in (True, False):
        references = _consumer_references(_one_row())

        with pytest.raises(pytest.fail.Exception):
            _consumer_check(
                references,
                fetch=_failing_fetch(_http_error(404)),
                ci=ci,
                sleep=lambda s: None,
            )


def test_a_consumer_test_that_is_not_there_is_a_failure_in_ci_and_out_of_it() -> None:
    for ci in (True, False):
        references = _consumer_references(_one_row())

        with pytest.raises(pytest.fail.Exception):
            _consumer_check(
                references,
                fetch=_fake_fetch("def another_test():\n    pass\n"),
                ci=ci,
                sleep=lambda s: None,
            )


def test_ci_is_read_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CI", "true")
    assert _in_ci() is True

    monkeypatch.setenv("CI", "")
    assert _in_ci() is False

    monkeypatch.setenv("CI", "1")
    assert _in_ci() is True


def test_a_function_of_the_module_is_a_test_that_pytest_collects() -> None:
    assert "test_a_thing" in _collectible_tests("def test_a_thing():\n    pass\n")


def test_a_method_of_a_collected_class_is_a_test_that_pytest_collects() -> None:
    source = "class TestThing:\n    def test_a_thing(self):\n        pass\n"

    assert "TestThing::test_a_thing" in _collectible_tests(source)


def test_a_function_inside_a_function_is_not_a_test() -> None:
    source = "def outer():\n    def test_inner():\n        pass\n"

    assert "test_inner" not in _collectible_tests(source)


def test_a_method_of_a_class_pytest_does_not_collect_is_not_a_test() -> None:
    source = "class Helper:\n    def test_it(self):\n        pass\n"

    assert "Helper::test_it" not in _collectible_tests(source)


def test_a_method_of_a_class_with_an_init_is_not_a_test() -> None:
    source = (
        "class TestThing:\n"
        "    def __init__(self):\n"
        "        pass\n"
        "    def test_it(self):\n"
        "        pass\n"
    )

    assert "TestThing::test_it" not in _collectible_tests(source)


def test_a_function_without_the_test_prefix_is_not_a_test() -> None:
    assert "helper" not in _collectible_tests("def helper():\n    pass\n")


def test_a_consumer_reference_to_a_nested_function_is_refused() -> None:
    rows = _one_row("chatgpt-use:tests/test_x.py::test_inner")

    with pytest.raises(MissingReference):
        _verify_consumers(
            _consumer_references(rows),
            fetch=_fake_fetch("def outer():\n    def test_inner():\n        pass\n"),
        )


def test_a_consumer_reference_to_a_method_of_an_uncollected_class_is_refused() -> None:
    with pytest.raises(MatrixError):
        _rows(
            _document_with(
                [
                    [
                        "A contract",
                        _library_reference(),
                        "`chatgpt-use:tests/test_x.py::Helper::test_it`",
                        "-",
                    ]
                ]
            )
        )


def test_a_consumer_reference_to_a_method_of_a_class_with_an_init_is_refused() -> None:
    rows = _one_row("chatgpt-use:tests/test_x.py::TestThing::test_it")
    source = (
        "class TestThing:\n"
        "    def __init__(self):\n"
        "        pass\n"
        "    def test_it(self):\n"
        "        pass\n"
    )

    with pytest.raises(MissingReference):
        _verify_consumers(_consumer_references(rows), fetch=_fake_fetch(source))


def test_a_consumer_reference_to_a_function_without_the_prefix_is_refused() -> None:
    with pytest.raises(MatrixError):
        _rows(
            _document_with(
                [
                    [
                        "A contract",
                        _library_reference(),
                        "`chatgpt-use:tests/test_x.py::helper`",
                        "-",
                    ]
                ]
            )
        )


def test_the_error_of_a_missing_consumer_test_names_the_repository_the_path_and_the_test() -> None:
    rows = _one_row("chatgpt-use:tests/test_x.py::test_a_thing")

    with pytest.raises(MissingReference) as failure:
        _verify_consumers(
            _consumer_references(rows),
            fetch=_fake_fetch("def another_test():\n    pass\n"),
        )

    message = str(failure.value)
    assert "chatgpt-use" in message, message
    assert "tests/test_x.py" in message, message
    assert "test_a_thing" in message, message
