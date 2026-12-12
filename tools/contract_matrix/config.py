"""The names, the pins and the priorities of the contract matrix.

This module is the ONE place where the names live: the files pytest may
read at the root of a consumer, the order pytest reads them in, the
commits the two consumers are pinned to, the contracts of the library and
the gaps that were measured. The code, the tests and the documents are
held against this table, and a name that is not in it is not a name.

NOTHING HERE EXECUTES ANYTHING. The table is data: the checker reads the
files of a consumer and the names of the map, and it runs no code of a
consumer.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import NamedTuple

# The repository the check runs in, and the document that holds the map.
ROOT = Path(__file__).resolve().parents[2]
MATRIX = ROOT / "docs" / "contract-matrix.md"

# The commits the matrix is written against. A commit and not a branch:
# the answer of a branch is the answer of today.
PINS = {
    "chatgpt-use": "e38514acc993bdcc014143e979ce3db2d7ff2785",
    "agent-isolation": "61773d3fa53cb4159c1016f9064cc9757e1dd7f4",
}

# The seconds the whole network check may take, the seconds one fetch may
# take, how many times a TRANSIENT failure is tried again, and the seconds
# between two attempts.
#
# The budget is a MINUTE and not half a minute: the check asks for the
# seven files that may hold the configuration of pytest AND the lock file
# that says which pytest the consumer runs beside EVERY consumer, and the
# same work with more files to ask for needs the room. The budget is
# still ONE budget for the whole check, and it still bounds the waiting
# and not the clock of the machine.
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


class PytestConfig(NamedTuple):
    """One file that may hold the configuration of pytest.

    `kind` says how the file is read: an INI file with a `[pytest]`
    section, a `setup.cfg` with a `[tool:pytest]` section, a TOML file
    with a `[pytest]` table, or a `pyproject.toml` with a
    `[tool.pytest]` table. `known_from` is the pytest version that knows
    the file at all, and `empty_from` the pytest version from which the
    file is the configuration even when it holds no section of its own.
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
# configuration only with a `[pytest]` section in it. A `tox.ini` without a
# `[pytest]` section and a `setup.cfg` without a `[tool:pytest]` section are
# not configurations at all, and pytest reads the file beside them.
#
# This table is the ONE place where the names and the priorities of the
# configuration files of pytest live: the code, the tests and the documents
# are held against it.
PYTEST_CONFIGS: tuple[PytestConfig, ...] = (
    PytestConfig("pytest.toml", "toml", (9, 0), (9, 0), True),
    PytestConfig(".pytest.toml", "toml", (9, 0), (9, 0), True),
    PytestConfig("pytest.ini", "ini", None, None, True),
    PytestConfig(".pytest.ini", "ini", None, (9, 0), True),
    PytestConfig("pyproject.toml", "pyproject", None, None, False),
    PytestConfig("tox.ini", "ini", None, None, False),
    PytestConfig("setup.cfg", "cfg", None, None, False),
)

# The files that may hold the configuration of a consumer. Every one of them
# is asked for at the pinned commit, and the absence of one is an answer.
CONFIG_FILES: tuple[str, ...] = tuple(config.name for config in PYTEST_CONFIGS)

# The lock files the checker reads to learn WHICH pytest a consumer runs.
#
# The version of pytest a consumer uses is not a range of versions its
# metadata mentions: the metadata of a consumer says a range, a range that
# optional dependencies and dependency groups do not even install
# together, and the version the CI of that consumer runs is the one its
# LOCK FILE pins. The lock file is the answer, and it is a file at the
# pinned commit like every other file the checker reads.
#
# A lock file of another ecosystem is read the same way: it is a TOML file
# with a `[[package]]` table, and the entry of pytest in it says the
# version.
LOCK_FILES: tuple[str, ...] = ("uv.lock", "poetry.lock", "pdm.lock")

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
