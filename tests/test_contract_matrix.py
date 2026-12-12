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
   answer, a wrong SHA or a file that is not there, and it may not hide a
   TLS that is not right or an error this checker does not know.
4. BOUNDED NETWORK WORK. The number of requests, the timeout of one
   request, the number of retries and ONE budget for the whole check are
   all bounded, and the two consumers share that budget. A wait may not
   carry the work past the budget. The budget bounds the WAITING, and not
   the clock of the machine: a request that is already running is not cut
   short, and the budget stops the next one.
   Every file of a consumer - its tests, its `pyproject.toml` and every
   other file that may hold the configuration of pytest beside it - is
   asked for with that one budget, and none of them starts a request
   after the budget is spent.
5. MATRIX COMPLETENESS. Every row of the matrix is a valid row of four
   cells, every contract area of the library is named, and every contract
   test that was chosen is named in the row of its contract.
6. TEST EXISTENCE. A reference names ONE test under the naming convention
   of the two repositories: a function of the module whose name starts
   with `test_`, or a method of a class whose name starts with `Test` and
   that pytest does not collect as a class, and not a file, and not a name
   of a function inside a function. This is the convention and not a
   simulation of pytest, and the settings of the collection of each
   consumer are read at its pinned commit: from the file PYTEST reads at
   the root of the consumer - the first of `pytest.toml`,
   `.pytest.toml`, `pytest.ini`, `.pytest.ini`, `pyproject.toml`,
   `tox.ini` and `setup.cfg` that matches, in that order - and with the
   version of pytest that consumer may be using.
7. GAP ACCURACY. The gaps are an exact list, and not a list that may
   carry anything else.
8. NO SEMANTIC OVERCLAIM. The matrix says where a contract is written
   down and what checks it. It does not prove that two consumers mean the
   same thing by it, and it does not prove that the test it names runs this
   library at all.
9. NO RUNTIME COUPLING. This gate is documentation and tests. It changes
   no runtime API, no supervisor behaviour and no process ownership.

THE CHECKER IS NOT A SIMULATOR OF PYTEST. It reads a LIMITED subset of the
settings of the collection - the files, the classes and the functions
pytest collects - and it refuses everything else it cannot read
faithfully. It imports no code of a consumer and runs none, and it
reproduces neither the plugins nor the hooks nor the `conftest.py` nor
the arbitrary ways of collecting that a consumer may have. A
configuration it cannot read is a FAILURE and not a guess.

WHAT IS CHECKED AND WHAT IS NOT: the EXISTENCE of a test is checked, and
the MEANING of a test is not. A test that exists may check something else
than the contract of the row that names it, and no name in a file proves
that it does. The matrix says which test belongs to which contract, and a
human reads the two. And the matrix is an INVENTORY and not yet a
cross-repository compatibility gate: the consumers pin a RELEASED wheel,
so a change made here reaches a consumer when it is released and the
consumer bumps its pin. The enforcement is the work of `chatgpt-use` #85
and `agent-isolation` #86.
"""

from __future__ import annotations

import ast
import configparser
import datetime
import email.utils
import fnmatch
import os
import re
import shlex
import socket
import ssl
import time
import tomllib
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path
from typing import NamedTuple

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
#
# The budget is a MINUTE and not half a minute: the check asks for the seven
# files that may hold the configuration of pytest beside EVERY consumer, and
# the same work with more files to ask for needs the room. The budget is
# still ONE budget for the whole check, and it still bounds the waiting and
# not the clock of the machine.
BUDGET = 60.0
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

# The CONVENTION of the names of tests, and not a simulation of pytest:
# a function of a module is a test when its name starts with `test_`, and
# a method of a class is a test when the name of the class starts with
# `Test`. pytest's own default prefix is `test`, and the convention of
# this repository and of the two consumers is the stricter `test_`, so a
# name the checker accepts is a name pytest collects under the default
# settings - and a name it refuses may still be collected by pytest.
TEST_FUNCTION_PREFIX = "test_"
TEST_CLASS_PREFIX = "Test"
TEST_FILE_PATTERN = "test_*.py"

# How pytest collects tests when a repository says nothing about it. A
# consumer that says nothing is a consumer that collects the way pytest
# does, and the checker has to know that the names of the matrix are
# names under THESE rules.
PYTEST_DEFAULTS: dict[str, list[str]] = {
    "python_files": ["test_*.py"],
    "python_classes": ["Test"],
    "python_functions": ["test*"],
}

# The file that says how a consumer collects its tests, read at the pinned
# commit: the checker has to know that the names of the matrix are names
# that consumer collects.
PYPROJECT = "pyproject.toml"


class _PytestConfig(NamedTuple):
    """One file that may hold the configuration of pytest.

    `kind` says how the file is read: an INI file with a `[pytest]`
    section, a `setup.cfg` with a `[tool:pytest]` section, a TOML file with
    a `[pytest]` table, or a `pyproject.toml` with a `[tool.pytest]` table.
    `known_from` is the pytest version that knows the file at all, and
    `empty_from` the pytest version from which the file is the
    configuration even when it holds no section of its own.
    """

    name: str
    kind: str
    known_from: tuple[int, int] | None
    empty_from: tuple[int, int] | None
    matches_empty: bool


# The files pytest reads at the root of a repository, in the order pytest
# reads them: the FIRST one that matches is the configuration, and the
# files beside it are NOT read at all - pytest never merges two
# configuration files.
#
# pytest 9 added `pytest.toml` and `.pytest.toml`, and a pytest before 9
# does not look at them at all. `pytest.ini` is the configuration even when
# it is empty, and `.pytest.ini` became one in pytest 9: before 9 it was a
# configuration only with a `[pytest]` section in it. A `tox.ini` without
# a `[pytest]` section and a `setup.cfg` without a `[tool:pytest]` section
# are not configurations at all, and pytest reads the file beside them.
#
# This table is the ONE place where the names and the priorities of the
# configuration files of pytest live: the code, the tests and the documents
# are held against it.
PYTEST_CONFIGS: tuple[_PytestConfig, ...] = (
    _PytestConfig("pytest.toml", "toml", (9, 0), (9, 0), True),
    _PytestConfig(".pytest.toml", "toml", (9, 0), (9, 0), True),
    _PytestConfig("pytest.ini", "ini", None, None, True),
    _PytestConfig(".pytest.ini", "ini", None, (9, 0), True),
    _PytestConfig("pyproject.toml", "pyproject", None, None, False),
    _PytestConfig("tox.ini", "ini", None, None, False),
    _PytestConfig("setup.cfg", "cfg", None, None, False),
)

# The files that may hold the configuration of a consumer. Every one of them
# is asked for at the pinned commit, and the absence of one is an answer.
CONFIG_FILES: tuple[str, ...] = tuple(config.name for config in PYTEST_CONFIGS)

# The pytest that reads the NATIVE TOML configuration - the `[tool.pytest]`
# table of a `pyproject.toml` and the `[pytest]` table of a `pytest.toml` -
# is pytest 9. A consumer that runs an older pytest does not read them.
NATIVE_TOML_PYTEST = (9, 0)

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

    def __init__(self, message: str, code: int | None = None) -> None:
        super().__init__(message)
        self.code = code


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


class TlsError(ConsumerSourceError):
    """The TLS of this machine is not right: a certificate that is not
    trusted, a handshake that does not happen. NOT a network that is not
    there, and never a skip."""


class UnknownSourceError(ConsumerSourceError):
    """Something failed that this checker does not know. A failure, and
    never a skip: a gate that does not know what happened may not skip."""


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
    """The names of the tests of a source that follow the CONVENTION.

    The convention is the one of this repository and of the two
    consumers: a function of a module whose name starts with `test_`,
    and a method whose name starts with `test_` in a class whose name
    starts with `Test` and that pytest does not collect as a class - a
    class with `__init__`, with `__new__` or with `__test__ = False` is
    not one. A function inside a function is not a test, and a method of
    a class that does not follow the convention is not a test either.

    This is NOT a simulation of pytest, and it does not claim to be: a
    plugin, a hook or a setting of the repository may collect more or
    less than this. It is the STRUCTURE of the names, read with the
    PARSER of Python and not with a regular expression, and no code of
    the source is run.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError as error:
        raise MatrixError(f"the source is not python: {error}") from error
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name.startswith(TEST_FUNCTION_PREFIX):
                names.add(node.name)
        elif isinstance(node, ast.ClassDef):
            if not node.name.startswith(TEST_CLASS_PREFIX):
                continue
            if _class_is_not_collected(node):
                continue
            for child in node.body:
                if isinstance(
                    child, (ast.FunctionDef, ast.AsyncFunctionDef)
                ) and child.name.startswith(TEST_FUNCTION_PREFIX):
                    names.add(f"{node.name}::{child.name}")
    return names


def _class_is_not_collected(node: ast.ClassDef) -> bool:
    """Whether pytest would NOT collect this class as a test class.

    A class with `__init__` or with `__new__` is not one pytest
    collects, and a class that says `__test__ = False` says so itself.
    """
    for child in node.body:
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) and child.name in {
            "__init__",
            "__new__",
        }:
            return True
        if isinstance(child, ast.Assign):
            for target in child.targets:
                if isinstance(target, ast.Name) and target.id == "__test__":
                    value = child.value
                    if isinstance(value, ast.Constant) and value.value is False:
                        return True
    return False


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
    """Every library name of the matrix is a test of THIS repository,
    under the naming convention and under the settings this repository
    collects its own tests with."""
    library, _consumers = _all_references(rows)
    settings = _collection_settings(
        "this repository", {PYPROJECT: (ROOT / PYPROJECT).read_text(encoding="utf-8")}
    )
    paths = {reference.partition("::")[0] for reference in library}
    names = {reference.partition("::")[2] for reference in library}
    _check_collection_settings("this repository", settings, paths, names)
    for reference in library:
        path, _, name = reference.partition("::")
        source = (ROOT / path).read_text(encoding="utf-8")
        if name not in _collectible_tests(source):
            raise MatrixError(f"{path}: {name} is not a test under the naming convention")


def _url(repo: str, path: str) -> str:
    """The file at the PINNED commit. Never a branch and never another
    commit: the answer of a branch is the answer of today."""
    return f"https://raw.githubusercontent.com/gazon1/{repo}/{PINS[repo]}/{path}"


def _is_transient_status(code: int) -> bool:
    """408 is a server that ran out of time, 429 is a rate limit and 5xx
    is a service that is not up: all three are worth another try. Every
    other code is the answer."""
    return code in (408, 429) or 500 <= code < 600


def _utcnow() -> datetime.datetime:
    """The wall clock of this machine, in UTC."""
    return datetime.datetime.now(datetime.UTC)


def _retry_after(error: urllib.error.HTTPError, wall=_utcnow) -> float | None:
    """The seconds the server asks for, in EITHER of the two forms the
    header may take: a number of seconds, or a date.

    A date that has passed is a wait of zero and not an error, and a value
    that is neither a number nor a date is no hint at all. The clock is
    INJECTED, so a test does not wait for a date to pass.
    """
    headers = error.headers
    if headers is None:
        return None
    value = headers.get("Retry-After")
    if value is None:
        return None
    try:
        text = value.strip()
    except AttributeError:
        return None
    try:
        seconds = float(text)
    except (TypeError, ValueError):
        pass
    else:
        return seconds if seconds >= 0 else None
    try:
        when = email.utils.parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=datetime.UTC)
    return max(0.0, (when - wall()).total_seconds())


def _classify_http(url: str, error: urllib.error.HTTPError, wall=_utcnow) -> ConsumerSourceError:
    """An HTTP answer is either the answer, or an invitation to come back."""
    if _is_transient_status(error.code):
        return TransientHttpError(url, error.code, _retry_after(error, wall))
    return HttpStatusError(f"{url} answered {error.code}", error.code)


def _classify_transport(url: str, error: BaseException) -> ConsumerSourceError:
    """A failure that is not an HTTP answer.

    A TLS failure - a certificate that is not trusted, a handshake that
    does not happen - is a FAILURE and never a skip: it says that THIS
    machine cannot talk to the server, and not that there is no server.
    The errors that really mean that there is no network to ask - the name
    does not resolve, the connection is refused, the request ran out of
    time - are the only ones that may be skipped locally. Everything else
    is a failure, because a gate that does not know what happened may not
    skip.
    """
    reason = getattr(error, "reason", None)
    if isinstance(error, ssl.SSLError) or isinstance(reason, ssl.SSLError):
        return TlsError(f"{url}: {error}")
    cause = error if reason is None else reason
    if isinstance(cause, (socket.gaierror, ConnectionError, TimeoutError)):
        return NetworkUnavailable(f"{url}: {error}")
    return UnknownSourceError(f"{url}: {error}")


def _fetch(url: str, timeout: float) -> str:
    """One fetch through urllib, and the CLASSIFICATION of what came back.

    An HTTP answer that says NO - a 404, a 410 - is a permanent answer
    and not a network that was not there. A 408, a 429 and a 5xx are the
    server saying that it is busy or down: they are worth another try,
    and only they are.
    """

    def transport(url: str, timeout: float) -> str:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return response.read().decode("utf-8")

    return _attempt(url, timeout, transport)


def _wait(retry_after: float | None, remaining: float) -> float:
    """How long to wait before the next try: what the server asked for,
    and never more than what is left of the budget."""
    wanted = BACKOFF if retry_after is None else retry_after
    return max(0.0, min(wanted, remaining))


def _attempt(url: str, timeout: float, fetch, wall=_utcnow) -> str:
    """One fetch, and the classification of what it answered.

    The transport may be a stand-in in a test, and it may answer with a
    bare `urllib.error.HTTPError`: the classification happens HERE, so
    that the stand-in and the real transport are told apart the same
    way.
    """
    try:
        return fetch(url, timeout)
    except urllib.error.HTTPError as error:
        raise _classify_http(url, error, wall) from error
    except OSError as error:
        raise _classify_transport(url, error) from error


def _consumer_sources(
    repo: str,
    paths: set[str],
    optional: frozenset[str] = frozenset(),
    fetch=_fetch,
    sleep=time.sleep,
    now=time.monotonic,
    deadline: float | None = None,
    wall=_utcnow,
) -> dict[str, str]:
    """The consumer files at the pinned commit.

    A TRANSIENT failure - a 408, a 429, a 5xx, a timeout, a refused
    connection - is tried again, and the wait is bounded by the budget. An
    HTTP answer that says NO is neither and is not tried again. There is
    no other commit to fall back to: a file that is not there at the
    pinned commit is not there, and that is a failure.

    The DEADLINE is the budget of the WHOLE check, and it is given from
    the outside: the second consumer does not get a fresh budget after
    the first one has spent it. The deadline bounds the time the check
    spends WAITING - the timeouts of the requests and the waits between
    them - and not the clock of the machine: a request that is already
    running is not cut short, and the deadline stops the NEXT one.

    A file that is OPTIONAL and that is not there - a 404, a 410 - is
    simply not in the answer: the question was whether it is there, and
    the answer was no. Every other failure of an optional file is a
    failure of the fetch and not an absence: a TLS that is not right and
    an error this checker does not know are failures, and a server that
    stays down is tried again and then fails.
    """
    if deadline is None:
        deadline = now() + BUDGET
    sources: dict[str, str] = {}
    for path in sorted(paths):
        url = _url(repo, path)
        for attempt in range(ATTEMPTS):
            remaining = deadline - now()
            if remaining <= 0:
                raise UnknownSourceError(f"{url}: the budget of the check is spent")
            try:
                sources[path] = _attempt(url, min(PER_REQUEST, remaining), fetch, wall)
                break
            except HttpStatusError as error:
                if path in optional and error.code in (404, 410):
                    break
                raise
            except (TlsError, UnknownSourceError):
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


class _PytestVersions(NamedTuple):
    """The range of the pytest versions a consumer may be using.

    The range comes from the dependency metadata of the consumer and from
    nothing else: a `minversion` in a configuration file is a property of
    the file pytest reads and not of the pytest that is installed, and the
    checker reads the files of the consumer and not the environment of the
    consumer.

    A range that is not known is not a range that is empty: it is a range
    the checker knows nothing about, and a configuration that pytest 9
    reads and a pytest 8 does not is a refusal and not a guess.
    """

    at_least: tuple[int, int] | None = None
    at_most: tuple[int, int] | None = None
    at_most_inclusive: bool = False

    def definitely_at_least(self, version: tuple[int, int]) -> bool:
        """Whether every pytest in the range is at least this version."""
        return self.at_least is not None and self.at_least >= version

    def definitely_below(self, version: tuple[int, int]) -> bool:
        """Whether every pytest in the range is below this version."""
        if self.at_most is None:
            return False
        if self.at_most < version:
            return True
        return self.at_most == version and not self.at_most_inclusive


def _version_text(version: tuple[int, int]) -> str:
    """A version as the text of an error message."""
    return f"{version[0]}.{version[1]}"


# The requirement of pytest itself, and the version it asks for. The name
# of the package is the WHOLE name: a requirement of `pytest-cov` says
# nothing about the version of pytest.
_PYTEST_REQUIREMENT = re.compile(
    r"^\s*pytest(?:\[[^\]]*\])?\s*(?P<specifiers>(?:[<>=!~^][^;]*)?)(?:;.*)?$",
    re.IGNORECASE,
)
_SPECIFIER = re.compile(r"(>=|<=|==|!=|~=|>|<)\s*([0-9][0-9.*]*)")


def _requirements(pyproject: dict) -> list[str]:
    """The requirements a consumer writes down, from its own metadata."""
    found: list[str] = []

    def collect(group: object) -> None:
        if isinstance(group, list):
            found.extend(item for item in group if isinstance(item, str))

    project = pyproject.get("project", {})
    if isinstance(project, dict):
        collect(project.get("dependencies", []))
        optional = project.get("optional-dependencies", {})
        if isinstance(optional, dict):
            for group in optional.values():
                collect(group)
    groups = pyproject.get("dependency-groups", {})
    if isinstance(groups, dict):
        for group in groups.values():
            collect(group)
    tool = pyproject.get("tool", {})
    if isinstance(tool, dict):
        uv = tool.get("uv", {})
        if isinstance(uv, dict):
            collect(uv.get("dev-dependencies", []))
    return found


def _pytest_versions(pyproject: dict) -> _PytestVersions:
    """The pytest versions a consumer may be using, from its metadata."""
    at_least: tuple[int, int] | None = None
    at_most: tuple[int, int] | None = None
    at_most_inclusive = False
    for requirement in _requirements(pyproject):
        match = _PYTEST_REQUIREMENT.match(requirement)
        if match is None:
            continue
        for operator, text in _SPECIFIER.findall(match.group("specifiers")):
            floor, ceiling, inclusive = _specifier_bounds(operator, text)
            if floor is not None:
                at_least = floor if at_least is None else max(at_least, floor)
            if ceiling is None:
                continue
            if at_most is None or ceiling < at_most:
                at_most, at_most_inclusive = ceiling, inclusive
            elif ceiling == at_most and not inclusive:
                at_most_inclusive = False
    return _PytestVersions(at_least, at_most, at_most_inclusive)


def _specifier_bounds(
    operator: str, text: str
) -> tuple[tuple[int, int] | None, tuple[int, int] | None, bool]:
    """The bounds one specifier gives: the floor, the ceiling, and
    whether the ceiling is a version of the range.

    A specifier the checker does not understand, and a specifier that
    says nothing about the range, give no bounds at all.
    """
    if operator == "!=":
        # "!=" says nothing about the range of the versions.
        return None, None, False
    wildcard = text.endswith(".*")
    head = text[:-2] if wildcard else text
    numbers = _numbers(head)
    if numbers is None:
        return None, None, False
    if operator in (">=", ">"):
        return _two_numbers(numbers), None, False
    if operator == "<":
        return None, _two_numbers(numbers), False
    if operator == "<=":
        return None, _two_numbers(numbers), True
    if operator == "==":
        if wildcard:
            return _two_numbers(numbers), _bumped(numbers), False
        return _two_numbers(numbers), _two_numbers(numbers), True
    if operator == "~=":
        # a compatible release: the last number of the version may move,
        # and the one before it is the ceiling
        if len(numbers) < 2:
            return None, None, False
        return _two_numbers(numbers), _bumped(numbers[:-1]), False
    return None, None, False


def _numbers(text: str) -> list[int] | None:
    """The numbers of a version, and None when it is not one."""
    parts = text.split(".")
    try:
        return [int(part) for part in parts]
    except ValueError:
        return None


def _two_numbers(numbers: list[int]) -> tuple[int, int]:
    """A version as the two numbers the gates of pytest need."""
    return numbers[0], numbers[1] if len(numbers) > 1 else 0


def _bumped(numbers: list[int]) -> tuple[int, int]:
    """The version above the one that is named: the ceiling a wildcard
    of that version means."""
    if len(numbers) == 1:
        return numbers[0] + 1, 0
    return numbers[0], numbers[1] + 1


def _toml_document(text: str, label: str) -> dict:
    """A TOML document, and an error that names the file."""
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise MatrixError(f"{label}: the file is not TOML: {error}") from error


def _keep_case(optionstr: str) -> str:
    """The name of an option, as it is written in the file.

    pytest reads ini files with iniconfig, which keeps the case of the
    option names, so the checker does the same instead of lowercasing
    them the way configparser does by default.
    """
    return optionstr


def _ini_options(text: str, section: str, label: str) -> dict[str, str] | None:
    """The options of one section of an INI file, and None when the file
    holds no section of that name.

    The file is read the way pytest reads it: a file that cannot be parsed
    is an error and not an empty configuration, and the names of the
    options keep their case.
    """
    # The section named DEFAULT is an ordinary section for pytest, and not
    # a set of defaults for every other section, so the parser is told
    # that the name it reserves for itself is a name no file uses.
    parser = configparser.RawConfigParser(default_section="\x00")
    parser.optionxform = _keep_case
    try:
        parser.read_string(text)
    except configparser.Error as error:
        raise MatrixError(f"{label}: the file is not a readable INI file: {error}") from error
    if not parser.has_section(section):
        return None
    return dict(parser[section])


def _empty_matches(config: _PytestConfig, versions: _PytestVersions, label: str) -> bool:
    """Whether the file is the configuration even without a section of its
    own, for the pytest the consumer may be using."""
    if config.empty_from is None:
        return True
    if versions.definitely_below(config.empty_from):
        return False
    if not versions.definitely_at_least(config.empty_from):
        raise MatrixError(
            f"{label}: only pytest {_version_text(config.empty_from)} and later read this "
            f"file as the configuration, and the pytest the consumer may be using is "
            f"not known"
        )
    return True


def _ini_table(table: object, label: str) -> dict:
    """A table of the INI flavour, and an error when it is not a table."""
    if not isinstance(table, dict):
        raise MatrixError(f"{label}: the table of the settings is not a table")
    return table


def _pyproject_values(text: str, label: str, versions: _PytestVersions) -> tuple[str, dict] | None:
    """The configuration of a `pyproject.toml`, and None when the file
    holds no pytest table at all.

    A `pyproject.toml` holds its configuration in
    `[tool.pytest.ini_options]` - the INI flavour, a string or a list of
    strings - or in `[tool.pytest]` - the native TOML flavour, of pytest
    9. pytest refuses to read both at once, and a pytest before 9 reads
    only the `ini_options`.
    """
    document = _toml_document(text, label)
    tool = document.get("tool", {})
    if not isinstance(tool, dict):
        raise MatrixError(f"{label}: the [tool] table is not a table")
    table = tool.get("pytest")
    if table is None:
        return None
    if not isinstance(table, dict):
        raise MatrixError(f"{label}: the [tool.pytest] table is not a table")
    ini_options = table.get("ini_options")
    native = {key: value for key, value in table.items() if key != "ini_options"}
    if native and ini_options:
        if versions.definitely_below(NATIVE_TOML_PYTEST):
            return "ini", _ini_table(ini_options, label)
        raise MatrixError(
            f"{label}: both [tool.pytest] and [tool.pytest.ini_options] are set, and a pytest "
            f"of {_version_text(NATIVE_TOML_PYTEST)} and later refuses to read both"
        )
    if native:
        if versions.definitely_below(NATIVE_TOML_PYTEST):
            # the pytest the consumer uses does not read the native table,
            # and the file holds nothing else for pytest to read
            return None
        if not versions.definitely_at_least(NATIVE_TOML_PYTEST):
            raise MatrixError(
                f"{label}: only pytest {_version_text(NATIVE_TOML_PYTEST)} and later read the "
                f"[tool.pytest] table, and the pytest the consumer may be using is not known"
            )
        return "toml", native
    if ini_options is not None:
        return "ini", _ini_table(ini_options, label)
    return None


def _config_values(
    config: _PytestConfig, text: str, label: str, versions: _PytestVersions
) -> tuple[str, dict] | None:
    """The settings of one file of the configuration of pytest, and None
    when the file is not a configuration at all.

    The mode is the way the values are read: "ini" for a string or a list
    of strings, and "toml" for the native types of pytest 9.
    """
    if config.kind == "ini":
        options = _ini_options(text, "pytest", label)
        if options is None:
            if not config.matches_empty:
                return None
            if not _empty_matches(config, versions, label):
                return None
            return "ini", {}
        return "ini", options
    if config.kind == "cfg":
        options = _ini_options(text, "tool:pytest", label)
        if options is None:
            if _ini_options(text, "pytest", label) is not None:
                raise MatrixError(
                    f"{label}: a [pytest] section in a setup.cfg is not a configuration of pytest"
                )
            return None
        return "ini", options
    if config.kind == "toml":
        document = _toml_document(text, label)
        table = document.get("pytest")
        if table is None:
            if any(not isinstance(value, dict) for value in document.values()):
                raise MatrixError(
                    f"{label}: the configuration of pytest must be under a [pytest] table"
                )
            if not config.matches_empty:
                return None
            if not _empty_matches(config, versions, label):
                return None
            return "toml", {}
        if not isinstance(table, dict):
            raise MatrixError(f"{label}: the [pytest] table is not a table")
        return "toml", table
    return _pyproject_values(text, label, versions)


def _config_of_consumer(
    repo: str, sources: dict[str, str], versions: _PytestVersions
) -> tuple[str, str, dict] | None:
    """The configuration pytest reads at the root of a consumer: the
    file, the mode its values are read in, and the values themselves.

    The file is the FIRST one that matches, in the order of pytest itself:
    a file that pytest would NOT read - a `tox.ini` without a
    `[pytest]` section - is not a reason to refuse, and a file that
    pytest WOULD read and the checker cannot read is a refusal.
    """
    for config in PYTEST_CONFIGS:
        if config.name not in sources:
            continue
        label = f"{repo}: {config.name}"
        if config.known_from is not None:
            if versions.definitely_below(config.known_from):
                # the pytest the consumer uses does not know this file
                continue
            if not versions.definitely_at_least(config.known_from):
                raise MatrixError(
                    f"{label}: only pytest {_version_text(config.known_from)} and later read "
                    f"this file, and the pytest the consumer may be using is not known"
                )
        found = _config_values(config, sources[config.name], label, versions)
        if found is None:
            continue
        mode, values = found
        return config.name, mode, values
    if PYPROJECT in sources:
        # pytest falls back to the `pyproject.toml` of the root when no
        # file of the configuration matches, and reads it with no settings
        # at all.
        return PYPROJECT, "ini", {}
    return None


def _option_values(label: str, value: object, mode: str) -> list[str]:
    """The patterns of one option of the collection.

    The value is read the way pytest reads it: a list of strings in the
    native TOML mode, and a string that is split into words - or a list of
    strings - in the INI mode. A value of another shape is an error and not
    a guess: pytest itself refuses it, and a string is never a list of its
    own characters.
    """
    if mode == "toml":
        if not isinstance(value, list):
            raise MatrixError(
                f"{label}: pytest wants a list of strings and not {type(value).__name__}"
            )
        if not all(isinstance(item, str) for item in value):
            raise MatrixError(f"{label}: pytest wants a list of strings")
        if not value:
            raise MatrixError(f"{label}: the list is empty and pytest would collect nothing")
        return list(value)
    if isinstance(value, list):
        if not all(isinstance(item, str) for item in value):
            raise MatrixError(f"{label}: pytest wants a list of strings")
        items = list(value)
    else:
        text = value if isinstance(value, str) else str(value)
        try:
            items = shlex.split(text)
        except ValueError as error:
            raise MatrixError(f"{label}: the value is not a list of patterns: {error}") from error
    if not items:
        raise MatrixError(f"{label}: the value is empty and pytest would collect nothing")
    return items


def _collection_settings(repo: str, sources: dict[str, str]) -> dict[str, list[str]]:
    """The collection settings of a consumer, as pytest reads them.

    A consumer may say which files, which classes and which functions it
    collects, and the checker has to know that the names of the matrix are
    names the consumer collects: a file that pytest does not collect
    is not a test file, and a name that pytest does not collect is not
    a test name.

    The settings are read from the file pytest reads at the root of the
    consumer, with the priority of pytest and with the version of pytest
    the consumer may be using: a configuration the checker cannot read
    faithfully is a REFUSAL and not a set of defaults.

    The settings a consumer does NOT say are the DEFAULTS of pytest: a
    repository that says nothing collects the way pytest collects.
    """
    versions = _pytest_versions(_toml_document(sources[PYPROJECT], f"{repo}: {PYPROJECT}"))
    config = _config_of_consumer(repo, sources, versions)
    if config is None:
        return dict(PYTEST_DEFAULTS)
    name, mode, values = config
    settings = dict(PYTEST_DEFAULTS)
    for key in PYTEST_DEFAULTS:
        if key in values:
            settings[key] = _option_values(f"{repo}: {name}: {key}", values[key], mode)
    return settings


def _matches_file(pattern: str, path: str) -> bool:
    """Whether pytest would collect this file under this pattern: a
    pattern with no slash in it is matched against the NAME of the file."""
    name = path if "/" in pattern else path.rsplit("/", 1)[-1]
    return fnmatch.fnmatch(name, pattern)


def _matches_name(option: str, name: str) -> bool:
    """Whether pytest collects this name under this option: a plain option
    is a PREFIX of the name, and an option with a wildcard is a glob."""
    if name.startswith(option):
        return True
    if any(wildcard in option for wildcard in "*?["):
        return fnmatch.fnmatch(name, option)
    return False


def _check_collection_settings(
    repo: str, settings: dict[str, list[str]], paths: set[str], names: set[str]
) -> None:
    """The consumer collects what the matrix names.

    A consumer that collects other files, other classes or other
    functions than the ones the checker assumes is a consumer whose names
    the checker would read wrong, and that is a failure and not a silent
    difference.
    """
    files = settings.get("python_files", PYTEST_DEFAULTS["python_files"])
    for path in sorted(paths):
        if not any(_matches_file(pattern, path) for pattern in files):
            raise MatrixError(f"{repo}: {path} is not a file pytest collects: {files}")
    classes = settings.get("python_classes", PYTEST_DEFAULTS["python_classes"])
    for name in sorted(names):
        if "::" not in name:
            continue
        class_name = name.split("::")[0]
        if not any(_matches_name(option, class_name) for option in classes):
            raise MatrixError(f"{repo}: {class_name} is not a class pytest collects: {classes}")
    functions = settings.get("python_functions", PYTEST_DEFAULTS["python_functions"])
    for name in sorted(names):
        function = name.split("::")[-1]
        if not any(_matches_name(option, function) for option in functions):
            raise MatrixError(f"{repo}: {function} is not a function pytest collects: {functions}")


def _document_references(text: str) -> dict[str, list[str]]:
    """The consumer references of the WHOLE document: the table and the
    prose around it. A reference in the prose is a reference too."""
    found: dict[str, list[str]] = {repo: [] for repo in PINS}
    for repo, rest in re.findall(r"`([a-z0-9-]+):([^`]+)`", text):
        if repo in found:
            found[repo].append(f"{repo}:{rest}")
    return found


def _verify_consumers(
    references: dict[str, list[str]],
    fetch=_fetch,
    sleep=time.sleep,
    now=time.monotonic,
    wall=_utcnow,
) -> None:
    """Every consumer name is a test at the pinned commit, under the
    naming convention of the two consumers.

    The budget is ONE budget for the whole check: the deadline is made
    here and given to every consumer, so the second one does not get a
    fresh budget after the first one has spent it.

    The settings of the collection of the consumer are read at the same
    pinned commit, so the names of the matrix are names the consumer
    collects under the rules it has set for itself.
    """
    deadline = now() + BUDGET
    for repo, found in references.items():
        if not found:
            continue
        paths = {_split(reference)[1] for reference in found}
        sources = _consumer_sources(
            repo,
            paths | set(CONFIG_FILES),
            optional=frozenset(CONFIG_FILES) - {PYPROJECT},
            fetch=fetch,
            sleep=sleep,
            now=now,
            deadline=deadline,
            wall=wall,
        )
        settings = _collection_settings(repo, sources)
        names = {name for reference in found if (name := _split(reference)[2])}
        _check_collection_settings(repo, settings, paths, names)
        for reference in sorted(set(found)):
            _repo, path, name = _split(reference)
            source = sources[path]
            if name not in _collectible_tests(source):
                raise MissingReference(
                    f"{repo}: {path}: {name} is not a test under the naming convention"
                )


def _consumer_check(
    references: dict[str, list[str]],
    fetch=_fetch,
    ci=None,
    sleep=time.sleep,
    now=time.monotonic,
    wall=_utcnow,
) -> None:
    """The consumer check, and what it does with each failure.

    A failure is a failure. A network that is not there, and a service
    that stayed down, are a skip LOCALLY and a failure in CI, where a
    gate that cannot check is not a gate. An HTTP answer that says NO, a
    TLS failure, an error this checker does not know and a budget that
    ran out are failures in both.
    """
    in_ci = _in_ci() if ci is None else ci
    try:
        _verify_consumers(references, fetch=fetch, sleep=sleep, now=now, wall=wall)
    except HttpStatusError as error:
        pytest.fail(f"the consumer sources are NOT there: {error}")
    except (TlsError, UnknownSourceError) as error:
        pytest.fail(f"the consumer sources could not be fetched: {error}")
    except (ServiceUnavailable, NetworkUnavailable) as error:
        if in_ci:
            pytest.fail(f"the consumer sources are not there and this is CI: {error}")
        pytest.skip(f"the consumer sources are not available: {error}")
    except MissingReference as error:
        pytest.fail(str(error))
    except MatrixError as error:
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


def _fake_fetch(
    body: str,
    pyproject: str = "[tool.pytest.ini_options]\n",
    root: dict[str, str] | None = None,
):
    """A fetch that answers the same body for every file, a pyproject
    for the settings of the consumer, and NOTHING for the other files
    that may hold the configuration of pytest."""

    def fetch(url: str, timeout: float) -> str:
        if url.endswith(PYPROJECT):
            return pyproject
        name = url.rsplit("/", 1)[-1]
        if name in CONFIG_FILES:
            if root and name in root:
                return root[name]
            raise _http_error(404)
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

    with pytest.raises(UnknownSourceError):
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
    fetch, asked = _fetch_answers(
        urllib.error.URLError(ConnectionRefusedError("connection refused"))
    )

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
        raise urllib.error.URLError(ConnectionRefusedError("connection refused"))

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)

    with pytest.raises(NetworkUnavailable):
        _fetch("https://example.invalid/x", 1.0)


def test_a_network_that_is_not_there_is_a_skip_on_a_developers_machine() -> None:
    references = _consumer_references(_one_row())

    with pytest.raises(pytest.skip.Exception):
        _consumer_check(
            references,
            fetch=_failing_fetch(
                urllib.error.URLError(ConnectionRefusedError("connection refused"))
            ),
            ci=False,
            sleep=lambda s: None,
        )


def test_a_network_that_is_not_there_is_a_failure_in_ci() -> None:
    references = _consumer_references(_one_row())

    with pytest.raises(pytest.fail.Exception):
        _consumer_check(
            references,
            fetch=_failing_fetch(
                urllib.error.URLError(ConnectionRefusedError("connection refused"))
            ),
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


# THE TWO FORMS OF THE RETRY-AFTER HEADER


def _moment() -> datetime.datetime:
    return datetime.datetime(2026, 1, 1, 12, 0, 0, tzinfo=datetime.UTC)


def _date_header(when: datetime.datetime) -> str:
    return email.utils.format_datetime(when)


def test_a_retry_after_in_seconds_is_the_wait_the_server_asks_for() -> None:
    error = _classify_http("u", _http_error(429, {"Retry-After": "5"}))

    assert isinstance(error, TransientHttpError)
    assert error.retry_after == 5.0


def test_a_retry_after_that_is_a_date_is_the_wait_until_that_date() -> None:
    now = _moment()
    header = _date_header(now + datetime.timedelta(seconds=90))

    error = _classify_http("u", _http_error(429, {"Retry-After": header}), wall=lambda: now)

    assert isinstance(error, TransientHttpError)
    assert error.retry_after == 90.0, error.retry_after


def test_a_retry_after_of_a_date_that_has_passed_is_no_wait_at_all() -> None:
    now = _moment()
    header = _date_header(now - datetime.timedelta(seconds=30))

    error = _classify_http("u", _http_error(429, {"Retry-After": header}), wall=lambda: now)

    assert isinstance(error, TransientHttpError)
    assert error.retry_after == 0.0, error.retry_after


def test_a_retry_after_that_is_neither_a_number_nor_a_date_is_no_hint() -> None:
    error = _classify_http("u", _http_error(429, {"Retry-After": "when it is ready"}))

    assert isinstance(error, TransientHttpError)
    assert error.retry_after is None, error.retry_after


def test_a_retry_after_of_a_date_beyond_the_budget_waits_no_longer_than_the_budget() -> None:
    now = _moment()
    clock = _Clock()
    fetch, asked = _fetch_answers(
        _http_error(429, {"Retry-After": _date_header(now + datetime.timedelta(days=1))})
    )

    with pytest.raises(UnknownSourceError):
        _consumer_sources(
            "chatgpt-use",
            {"tests/test_process_kit.py"},
            fetch=fetch,
            sleep=clock.sleep,
            now=clock.time,
            wall=lambda: now,
        )

    assert clock.waits == [BUDGET], clock.waits
    assert sum(clock.waits) <= BUDGET, clock.waits
    assert len(asked) == 1, asked


# THE NETWORK THAT IS NOT THERE, AND THE TLS THAT IS NOT RIGHT


def test_a_certificate_that_is_not_trusted_is_not_a_network_that_is_not_there() -> None:
    error = _classify_transport("u", ssl.SSLCertVerificationError("certificate verify failed"))

    assert isinstance(error, TlsError)
    assert not isinstance(error, NetworkUnavailable)


def test_a_tls_failure_inside_a_url_error_is_a_tls_failure() -> None:
    error = _classify_transport(
        "u", urllib.error.URLError(ssl.SSLCertVerificationError("certificate verify failed"))
    )

    assert isinstance(error, TlsError)


def test_a_tls_failure_is_a_failure_in_ci_and_out_of_it() -> None:
    for ci in (True, False):
        references = _consumer_references(_one_row())

        with pytest.raises(pytest.fail.Exception):
            _consumer_check(
                references,
                fetch=_failing_fetch(ssl.SSLCertVerificationError("certificate verify failed")),
                ci=ci,
                sleep=lambda s: None,
            )


def test_an_error_the_checker_does_not_know_is_not_a_skip() -> None:
    for ci in (True, False):
        references = _consumer_references(_one_row())

        with pytest.raises(pytest.fail.Exception):
            _consumer_check(
                references,
                fetch=_failing_fetch(urllib.error.URLError("something else entirely")),
                ci=ci,
                sleep=lambda s: None,
            )


def test_a_name_that_does_not_resolve_is_a_network_that_is_not_there() -> None:
    error = _classify_transport("u", urllib.error.URLError(socket.gaierror(-2, "no such host")))

    assert isinstance(error, NetworkUnavailable)


def test_a_refused_connection_is_a_network_that_is_not_there_and_not_a_tls_failure() -> None:
    error = _classify_transport("u", ConnectionRefusedError("connection refused"))

    assert isinstance(error, NetworkUnavailable)
    assert not isinstance(error, TlsError)


def test_a_timeout_is_classified_as_a_network_that_is_not_there() -> None:
    error = _classify_transport("u", TimeoutError("timed out"))

    assert isinstance(error, NetworkUnavailable)


def test_an_http_answer_that_says_no_is_not_a_network_that_is_not_there() -> None:
    error = _classify_http("u", _http_error(404))

    assert isinstance(error, HttpStatusError)
    assert not isinstance(error, NetworkUnavailable)


# THE SERVER THAT RAN OUT OF TIME


def test_a_408_is_a_transient_answer() -> None:
    error = _classify_http("u", _http_error(408))

    assert isinstance(error, TransientHttpError)
    assert error.code == 408


def test_a_408_is_tried_again_and_the_next_try_answers() -> None:
    fetch, asked = _fetch_answers(_http_error(408), "def test_a():\n    pass\n")

    sources = _consumer_sources(
        "chatgpt-use", {"tests/test_process_kit.py"}, fetch=fetch, sleep=lambda s: None
    )

    assert len(asked) == 2, asked
    assert sources["tests/test_process_kit.py"]


def test_a_408_that_stays_is_tried_a_bounded_number_of_times() -> None:
    fetch, asked = _fetch_answers(_http_error(408))

    with pytest.raises(ServiceUnavailable):
        _consumer_sources(
            "chatgpt-use", {"tests/test_process_kit.py"}, fetch=fetch, sleep=lambda s: None
        )

    assert len(asked) == ATTEMPTS, asked


# ONE BUDGET FOR THE WHOLE CHECK


def _budgeted_fetch(clock: _Clock, timeouts: list[float], step: float):
    def fetch(url: str, timeout: float) -> str:
        timeouts.append(timeout)
        clock.moment += step
        name = url.rsplit("/", 1)[-1]
        if name == PYPROJECT:
            return "[tool.pytest.ini_options]\n"
        if name in CONFIG_FILES:
            raise _http_error(404)
        return "def test_a_thing():\n    pass\n"

    return fetch


def _both_consumers() -> dict[str, list[str]]:
    return {
        "chatgpt-use": ["chatgpt-use:tests/test_x.py::test_a_thing"],
        "agent-isolation": ["agent-isolation:tests/test_x.py::test_a_thing"],
    }


def test_the_budget_is_one_budget_for_the_two_consumers() -> None:
    clock = _Clock()
    timeouts: list[float] = []

    _verify_consumers(
        _both_consumers(),
        fetch=_budgeted_fetch(clock, timeouts, BUDGET * 0.06),
        sleep=lambda seconds: None,
        now=clock.time,
    )

    # eight requests for each consumer: the test file and the seven files
    # that may hold the configuration of pytest
    assert len(timeouts) == 16, timeouts
    assert timeouts[:14] == [PER_REQUEST] * 14, timeouts
    assert timeouts[-1] < PER_REQUEST, timeouts


def test_the_configuration_of_a_consumer_shares_the_budget_of_the_tests() -> None:
    """The files that may hold the configuration of pytest are asked with
    the SAME budget as the test files, and not with a budget of their
    own."""
    clock = _Clock()
    timeouts: list[float] = []

    _verify_consumers(
        _both_consumers(),
        fetch=_budgeted_fetch(clock, timeouts, BUDGET * 0.06),
        sleep=lambda seconds: None,
        now=clock.time,
    )

    # the requests of the SECOND consumer are cut to what is left of the
    # ONE budget, and they are not given a budget of their own
    assert len(timeouts) == 16, timeouts
    assert timeouts[:8] == [PER_REQUEST] * 8, timeouts
    assert timeouts[14] < PER_REQUEST, timeouts
    assert timeouts[-1] < PER_REQUEST, timeouts


def test_no_request_starts_after_the_budget_is_spent() -> None:
    clock = _Clock()
    timeouts: list[float] = []

    with pytest.raises(UnknownSourceError):
        _verify_consumers(
            _both_consumers(),
            fetch=_budgeted_fetch(clock, timeouts, BUDGET * 0.45),
            sleep=lambda seconds: None,
            now=clock.time,
        )

    assert len(timeouts) == 3, timeouts
    assert timeouts[-1] < PER_REQUEST, timeouts


# THE NAMES OF THE TESTS, AND THE SETTINGS OF THE COLLECTION


def test_a_class_with_a_new_is_not_a_test() -> None:
    source = (
        "class TestThing:\n"
        "    def __new__(cls):\n"
        "        return super().__new__(cls)\n"
        "    def test_it(self):\n"
        "        pass\n"
    )

    assert "TestThing::test_it" not in _collectible_tests(source)


def test_a_class_that_says_it_is_not_a_test_is_not_a_test() -> None:
    source = "class TestThing:\n    __test__ = False\n    def test_it(self):\n        pass\n"

    assert "TestThing::test_it" not in _collectible_tests(source)


def test_a_consumer_reference_to_a_class_with_a_new_is_refused() -> None:
    rows = _one_row("chatgpt-use:tests/test_x.py::TestThing::test_it")
    source = (
        "class TestThing:\n"
        "    def __new__(cls):\n"
        "        return super().__new__(cls)\n"
        "    def test_it(self):\n"
        "        pass\n"
    )

    with pytest.raises(MissingReference):
        _verify_consumers(_consumer_references(rows), fetch=_fake_fetch(source))


def test_a_consumer_reference_to_a_class_that_is_not_a_test_is_refused() -> None:
    rows = _one_row("chatgpt-use:tests/test_x.py::TestThing::test_it")
    source = "class TestThing:\n    __test__ = False\n    def test_it(self):\n        pass\n"

    with pytest.raises(MissingReference):
        _verify_consumers(_consumer_references(rows), fetch=_fake_fetch(source))


def test_the_defaults_of_pytest_are_the_settings_of_a_consumer_that_says_nothing() -> None:
    settings = _collection_settings("chatgpt-use", {PYPROJECT: "[tool.pytest.ini_options]\n"})

    assert settings == PYTEST_DEFAULTS, settings


def test_the_library_collects_its_own_tests_the_way_the_matrix_assumes() -> None:
    settings = _collection_settings(
        "this repository", {PYPROJECT: (ROOT / PYPROJECT).read_text(encoding="utf-8")}
    )

    assert settings == PYTEST_DEFAULTS, settings


def test_the_settings_of_the_consumer_are_the_ones_it_says() -> None:
    settings = _collection_settings(
        "chatgpt-use", {PYPROJECT: '[tool.pytest.ini_options]\npython_files = ["check_*.py"]\n'}
    )

    assert settings["python_files"] == ["check_*.py"]
    assert settings["python_classes"] == PYTEST_DEFAULTS["python_classes"]
    assert settings["python_functions"] == PYTEST_DEFAULTS["python_functions"]


def test_a_consumer_that_collects_other_files_is_refused() -> None:
    settings = dict(PYTEST_DEFAULTS, python_files=["check_*.py"])

    with pytest.raises(MatrixError):
        _check_collection_settings("chatgpt-use", settings, {"tests/test_x.py"}, set())


def test_a_consumer_that_collects_other_classes_is_refused() -> None:
    settings = dict(PYTEST_DEFAULTS, python_classes=["Check"])

    with pytest.raises(MatrixError):
        _check_collection_settings(
            "chatgpt-use", settings, {"tests/test_x.py"}, {"TestThing::test_it"}
        )


def test_a_consumer_that_collects_other_functions_is_refused() -> None:
    settings = dict(PYTEST_DEFAULTS, python_functions=["check_*"])

    with pytest.raises(MatrixError):
        _check_collection_settings("chatgpt-use", settings, {"tests/test_x.py"}, {"test_it"})


def _pinned_source(
    repo: str, paths: set[str], optional: frozenset[str] = frozenset()
) -> dict[str, str]:
    try:
        return _consumer_sources(repo, paths, optional=optional)
    except (ServiceUnavailable, NetworkUnavailable) as error:
        if _in_ci():
            pytest.fail(f"the consumer sources are not there and this is CI: {error}")
        pytest.skip(f"the consumer sources are not available: {error}")


def test_the_pinned_consumers_collect_the_way_the_matrix_assumes() -> None:
    """The settings of the collection of both consumers, read at their
    pinned commits: the names of the matrix are names they collect."""
    for repo in PINS:
        sources = _pinned_source(
            repo,
            set(CONFIG_FILES),
            optional=frozenset(CONFIG_FILES) - {PYPROJECT},
        )

        settings = _collection_settings(repo, sources)

        assert settings == PYTEST_DEFAULTS, (repo, settings)


# THE CONFIGURATION OF PYTEST AT THE ROOT OF A CONSUMER


def _pyproject_of_pytest(*requirements: str) -> str:
    """A `pyproject.toml` of a consumer that asks for these pytests: the
    version of pytest a consumer uses is read from its own metadata."""
    lines = ["[dependency-groups]", "dev = ["]
    lines += [f'    "{requirement}",' for requirement in requirements]
    lines.append("]")
    return "\n".join(lines) + "\n"


# A consumer that uses pytest 9, a consumer that uses a pytest before 9,
# and a consumer whose pytest is not known: the last one says `pytest>=8`,
# which is every pytest from 8 on, and the checker cannot tell whether the
# pytest of the consumer reads the native TOML configuration.
PYTEST_NINE = _pyproject_of_pytest("pytest>=9")
PYTEST_BEFORE_NINE = _pyproject_of_pytest("pytest<9")
PYTEST_UNKNOWN = _pyproject_of_pytest("pytest>=8")

# A consumer that uses pytest 9 and says in its `pyproject.toml` that it
# collects other files: a configuration file beside it takes that job away
# from the `pyproject.toml`, and the checker has to read the file that
# pytest reads.
PYTEST_NINE_WITH_OTHER_FILES = (
    PYTEST_NINE + '[tool.pytest.ini_options]\npython_files = ["check_*.py"]\n'
)


def _configuration_of_pytest(name: str) -> str:
    """A configuration file of pytest that says it collects other files."""
    if name.endswith(".toml"):
        return '[pytest]\npython_files = ["check_*.py"]\n'
    if name == "setup.cfg":
        return "[tool:pytest]\npython_files = check_*.py\n"
    return "[pytest]\npython_files = check_*.py\n"


def test_every_file_that_may_hold_the_configuration_of_pytest_is_asked_for() -> None:
    """Every file pytest may read at the root of a consumer is asked for
    at the PINNED commit, and every request is a request for that commit."""
    asked: list[str] = []

    def fetch(url: str, timeout: float) -> str:
        asked.append(url)
        name = url.rsplit("/", 1)[-1]
        if name == PYPROJECT:
            return "[tool.pytest.ini_options]\n"
        if name in CONFIG_FILES:
            raise _http_error(404)
        return "def test_a_thing():\n    pass\n"

    _verify_consumers(_consumer_references(_one_row()), fetch=fetch)

    names = {url.rsplit("/", 1)[-1] for url in asked}
    assert set(CONFIG_FILES) <= names, names
    for url in asked:
        assert PINS["chatgpt-use"] in url, url


def test_a_configuration_of_pytest_at_the_root_of_a_consumer_is_read() -> None:
    """Every file pytest may read at the root of a consumer is a file the
    checker reads the settings from, and not a file it ignores."""
    for config in PYTEST_CONFIGS:
        if config.name == PYPROJECT:
            continue
        rows = _one_row()

        with pytest.raises(MatrixError):
            _verify_consumers(
                _consumer_references(rows),
                fetch=_fake_fetch(
                    "def test_a_thing():\n    pass\n",
                    pyproject=PYTEST_NINE,
                    root={config.name: _configuration_of_pytest(config.name)},
                ),
            )


def test_an_empty_configuration_file_is_the_configuration_of_pytest() -> None:
    """An empty `pytest.ini` is the configuration of pytest even when it
    holds nothing at all, and the settings of the `pyproject.toml` beside
    it are NOT the settings of the consumer."""
    for name in ("pytest.ini", "pytest.toml"):
        rows = _one_row()

        _verify_consumers(
            _consumer_references(rows),
            fetch=_fake_fetch(
                "def test_a_thing():\n    pass\n",
                pyproject=PYTEST_NINE_WITH_OTHER_FILES,
                root={name: ""},
            ),
        )


def test_the_priority_of_the_configuration_files_of_pytest_is_the_priority_of_pytest() -> None:
    """The FIRST file that matches is the configuration, and the files
    beside it are not read at all."""
    rows = _one_row()

    with pytest.raises(MatrixError):
        _verify_consumers(
            _consumer_references(rows),
            fetch=_fake_fetch(
                "def test_a_thing():\n    pass\n",
                pyproject=PYTEST_NINE,
                root={
                    "pytest.ini": "[pytest]\npython_files = check_*.py\n",
                    "tox.ini": "[pytest]\npython_files = test_*.py\n",
                },
            ),
        )

    with pytest.raises(MatrixError):
        _verify_consumers(
            _consumer_references(rows),
            fetch=_fake_fetch(
                "def test_a_thing():\n    pass\n",
                pyproject=PYTEST_NINE,
                root={
                    "pytest.toml": '[pytest]\npython_files = ["check_*.py"]\n',
                    "pytest.ini": "[pytest]\npython_files = test_*.py\n",
                },
            ),
        )


def test_a_file_that_is_not_the_configuration_of_pytest_is_not_read() -> None:
    """A `tox.ini` without a `[pytest]` section and a `setup.cfg`
    without a `[tool:pytest]` section are not configurations of pytest,
    and the settings of the `pyproject.toml` beside them are the settings
    of the consumer."""
    rows = _one_row()

    for name, body in (
        ("tox.ini", "[tox]\nenvlist = py\n"),
        ("setup.cfg", "[metadata]\nname = x\n"),
    ):
        with pytest.raises(MatrixError):
            _verify_consumers(
                _consumer_references(rows),
                fetch=_fake_fetch(
                    "def test_a_thing():\n    pass\n",
                    pyproject='[tool.pytest.ini_options]\npython_files = ["check_*.py"]\n',
                    root={name: body},
                ),
            )


def test_the_native_settings_of_a_pyproject_are_read() -> None:
    """The `[tool.pytest]` table of pytest 9 is read the way pytest reads
    it."""
    rows = _one_row()

    with pytest.raises(MatrixError):
        _verify_consumers(
            _consumer_references(rows),
            fetch=_fake_fetch(
                "def test_a_thing():\n    pass\n",
                pyproject=(PYTEST_NINE + '[tool.pytest]\npython_files = ["check_*.py"]\n'),
            ),
        )


def test_the_native_settings_of_a_pyproject_are_not_read_by_a_pytest_before_nine() -> None:
    """A pytest before 9 does not read the `[tool.pytest]` table, and the
    settings of such a consumer are the defaults of pytest."""
    rows = _one_row()

    _verify_consumers(
        _consumer_references(rows),
        fetch=_fake_fetch(
            "def test_a_thing():\n    pass\n",
            pyproject=(PYTEST_BEFORE_NINE + '[tool.pytest]\npython_files = ["check_*.py"]\n'),
        ),
    )


def test_the_native_settings_of_a_pyproject_of_an_unknown_pytest_are_refused() -> None:
    """The pytest of the consumer is not known, and a configuration that
    pytest 9 reads and a pytest 8 does not is a refusal and not a guess."""
    rows = _one_row()

    with pytest.raises(MatrixError):
        _verify_consumers(
            _consumer_references(rows),
            fetch=_fake_fetch(
                "def test_a_thing():\n    pass\n",
                pyproject=(PYTEST_UNKNOWN + '[tool.pytest]\npython_files = ["check_*.py"]\n'),
            ),
        )


def test_both_tables_of_a_pyproject_are_refused() -> None:
    """pytest refuses to read `[tool.pytest]` and
    `[tool.pytest.ini_options]` at once, and the checker refuses it too."""
    rows = _one_row()

    with pytest.raises(MatrixError):
        _verify_consumers(
            _consumer_references(rows),
            fetch=_fake_fetch(
                "def test_a_thing():\n    pass\n",
                pyproject=(
                    PYTEST_NINE
                    + '[tool.pytest]\npython_files = ["check_*.py"]\n'
                    + '[tool.pytest.ini_options]\npython_files = ["check_*.py"]\n'
                ),
            ),
        )


def test_a_setting_that_is_not_a_list_of_strings_is_refused() -> None:
    """A string is not a list of patterns, and a setting of another shape
    is a refusal and not a guess."""
    rows = _one_row()

    for value in ('"check_*.py"', "5", "[]", '["check_*.py", 5]'):
        with pytest.raises(MatrixError):
            _verify_consumers(
                _consumer_references(rows),
                fetch=_fake_fetch(
                    "def test_a_thing():\n    pass\n",
                    pyproject=(PYTEST_NINE + f"[tool.pytest]\npython_files = {value}\n"),
                ),
            )


def test_the_settings_of_the_ini_flavour_are_words_and_not_characters() -> None:
    """A string of the INI flavour is split into words, and never into the
    characters of the string."""
    settings = _collection_settings(
        "chatgpt-use",
        {PYPROJECT: '[tool.pytest.ini_options]\npython_files = "check_*.py test_*.py"\n'},
    )

    assert settings["python_files"] == ["check_*.py", "test_*.py"]


def test_a_default_section_of_an_ini_file_is_not_the_configuration_of_pytest() -> None:
    """pytest reads the options of the section it is looking for, and a
    DEFAULT section is an ordinary section for pytest and not a set of
    defaults for every other section."""
    settings = _collection_settings(
        "chatgpt-use",
        {
            PYPROJECT: "[tool.pytest.ini_options]\n",
            "pytest.ini": "[DEFAULT]\npython_files = check_*.py\n[pytest]\n",
        },
    )

    assert settings == PYTEST_DEFAULTS, settings


def test_the_version_of_pytest_of_a_consumer_is_read_from_its_metadata() -> None:
    """The version a consumer may be using is the one its own metadata
    says, and a requirement of another package says nothing about it."""
    assert _pytest_versions(_toml_document(PYTEST_NINE, "x")) == _PytestVersions(
        (9, 0), None, False
    )
    assert _pytest_versions(_toml_document(PYTEST_BEFORE_NINE, "x")) == _PytestVersions(
        None, (9, 0), False
    )
    assert _pytest_versions(_toml_document(PYTEST_UNKNOWN, "x")) == _PytestVersions(
        (8, 0), None, False
    )
    assert _pytest_versions(
        _toml_document('[dependency-groups]\ndev = ["pytest-cov>=3"]\n', "x")
    ) == _PytestVersions(None, None, False)


def test_a_consumer_that_pins_one_version_of_pytest_is_known() -> None:
    """A consumer that pins the version of pytest it uses does not leave
    the checker guessing, and the native table is read."""
    settings = _collection_settings(
        "chatgpt-use",
        {
            PYPROJECT: (
                '[dependency-groups]\ndev = ["pytest==9.1.0"]\n'
                + '[tool.pytest]\npython_files = ["check_*.py"]\n'
            )
        },
    )

    assert settings["python_files"] == ["check_*.py"]


def test_the_documents_name_every_file_that_may_hold_the_configuration_of_pytest() -> None:
    """The documents promise the discovery of the competing configurations,
    and they name every file pytest may read."""
    documents = {
        "docs/contract-matrix.md": _document(),
        "README.md": (ROOT / "README.md").read_text(encoding="utf-8"),
        "CHANGELOG.md": (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"),
    }
    for path, text in documents.items():
        for name in CONFIG_FILES:
            assert name in text, (path, name)


def test_the_documents_do_not_promise_an_enforcement_that_is_not_there() -> None:
    """The map is an INVENTORY, and the documents say so. A promise
    that a change made here breaks a consumer's test today is a promise
    the gate does not keep, and the gate is what these documents are
    about."""
    documents = {
        "docs/contract-matrix.md": _document(),
        "README.md": (ROOT / "README.md").read_text(encoding="utf-8"),
        "CHANGELOG.md": (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"),
    }
    for path, text in documents.items():
        # the lines of a document are wrapped, and a phrase is not
        text = " ".join(text.split())
        assert "cross-repository compatibility gate" in text, path
        assert "a broken test, in the library and in the consumer" not in text, path
        assert "has to reach them as a broken test" not in text, path


# THE FILES THAT MAY COMPETE WITH THE PYPROJECT OF A CONSUMER


def _fetch_failing_on(names: set[str], error: Exception):
    """A fetch that answers every file but the named ones, which it
    fails with, and the list of the urls it was asked for. The files that
    would compete with the `pyproject.toml` are not there."""
    asked: list[str] = []

    def fetch(url: str, timeout: float) -> str:
        asked.append(url)
        name = url.rsplit("/", 1)[-1]
        if name in names:
            raise error
        if name == PYPROJECT:
            return "[tool.pytest.ini_options]\n"
        if name in CONFIG_FILES:
            raise _http_error(404)
        return "def test_a_thing():\n    pass\n"

    return fetch, asked


def test_a_tls_failure_of_a_configuration_file_is_a_failure_and_not_a_skip() -> None:
    """A certificate that is not trusted is not a network that is not
    there, and it may never become a local skip."""
    for ci in (True, False):
        fetch, _asked = _fetch_failing_on(
            {"pytest.ini"},
            urllib.error.URLError(ssl.SSLCertVerificationError("certificate verify failed")),
        )

        with pytest.raises(pytest.fail.Exception):
            _consumer_check(
                _consumer_references(_one_row()),
                fetch=fetch,
                ci=ci,
                sleep=lambda s: None,
            )


def test_a_503_of_a_configuration_file_is_tried_again_and_the_check_passes() -> None:
    """A busy server is tried again, and the answer that comes after is
    the answer the check takes."""
    asked: list[str] = []

    def fetch(url: str, timeout: float) -> str:
        name = url.rsplit("/", 1)[-1]
        if name == "pytest.ini":
            asked.append(url)
            if len(asked) == 1:
                raise _http_error(503)
            raise _http_error(404)
        if name == PYPROJECT:
            return "[tool.pytest.ini_options]\n"
        if name in CONFIG_FILES:
            raise _http_error(404)
        return "def test_a_thing():\n    pass\n"

    _consumer_check(
        _consumer_references(_one_row()),
        fetch=fetch,
        ci=False,
        sleep=lambda s: None,
    )

    assert len(asked) == 2, asked


def test_a_404_and_a_410_mean_that_an_optional_file_is_not_there() -> None:
    """The absence of an optional file is an answer, and it is asked
    once: a permanent answer is not tried again."""
    for code in (404, 410):
        fetch, asked = _fetch_failing_on({"pytest.ini"}, _http_error(code))

        _consumer_check(
            _consumer_references(_one_row()),
            fetch=fetch,
            ci=False,
            sleep=lambda s: None,
        )

        assert len(asked) == 8, (code, asked)


def test_a_network_that_is_not_there_is_tried_again_the_ordinary_number_of_times() -> None:
    """The optional files use the retry policy of every other file: a
    refused connection is tried again, and it is a skip on a
    developer's own machine when it stays that way."""
    fetch, asked = _fetch_failing_on(
        {"pytest.ini"},
        urllib.error.URLError(ConnectionRefusedError("connection refused")),
    )

    with pytest.raises(pytest.skip.Exception):
        _consumer_check(
            _consumer_references(_one_row()),
            fetch=fetch,
            ci=False,
            sleep=lambda s: None,
        )

    assert len([url for url in asked if url.endswith("/pytest.ini")]) == ATTEMPTS, asked


def test_a_network_that_is_not_there_of_a_configuration_file_is_a_failure_in_ci() -> None:
    fetch, _asked = _fetch_failing_on(
        {"pytest.ini"},
        urllib.error.URLError(ConnectionRefusedError("connection refused")),
    )

    with pytest.raises(pytest.fail.Exception):
        _consumer_check(
            _consumer_references(_one_row()),
            fetch=fetch,
            ci=True,
            sleep=lambda s: None,
        )
