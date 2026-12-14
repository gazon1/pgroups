# The contract matrix: the library's contracts and the two consumers' tests

This file is the MAP between the contracts of `process-kit` and the tests of
the two consumers, `chatgpt-use` and `agent-isolation`. Every row is one
contract, the library's own proof of it, and the consumer test that checks
the same promise on the consumer's side.

The map exists because the library is pinned by both consumers as a RELEASED
WHEEL: the consumers' own mechanics are still the ones that run, and the
library's answers are checked against them. A change to a contract is a
change to the answer a consumer gets, and without this map the change shows
up as a surprise in a consumer that nobody connected to it.

WHAT THE MAP IS, AND WHAT IT IS NOT. The map is an INVENTORY: it says where
a contract is written down and which test of which repository checks it, and
the checker proves that every name in it is still there. The map is NOT yet
a cross-repository compatibility gate. Both consumers pin a RELEASED wheel,
so a change made in THIS repository reaches a consumer when it is released
and the consumer bumps its pin, and not before: the consumer's own test
runs against the wheel it pins, and this branch is not that wheel. The
enforcement across the repositories is the work of `chatgpt-use` #85 and
`agent-isolation` #86, which wire the consumers' own mechanics to the
library. Until those land, this map keeps the promises and their proofs
from going stale, and it does NOT claim that a change here breaks a
consumer's test today.

## What is pinned

| What | Which one |
|---|---|
| the library | `process-kit` `0.4.0`, the wheel of the `v0.4.0` release, with its digest |
| `chatgpt-use` | commit `e38514acc993bdcc014143e979ce3db2d7ff2785`, the `v0.3.0` release |
| `agent-isolation` | commit `61773d3fa53cb4159c1016f9064cc9757e1dd7f4`, the `v0.3.0` release |
| the reasoning | ADR 0010 of `chatgpt-use`, "The synchronous supervisor and no cgroup", and ADR 0007 of the same repository, "The shared process library" |

The pins are written down in ONE place, `compatibility.toml`, and the rows
above are RENDERED out of it: `python -m release_audit render --check`
fails when they are stale. The snapshot of the release, the evidence level
of every suite and the freshness of the consumers are in
`docs/release-matrix.md`.

A broken consumer test shows up in the CONSUMER's own gate: `chatgpt-use`
runs its whole suite in `mise run check`, and `agent-isolation` runs
`pytest` in its `tests` job, and the parity tests are part of both. This
matrix says WHICH test of a consumer belongs to WHICH contract, so the red
test that a change to the library brings has a name and a place - when the
change is RELEASED and the consumer bumps its pin, which is the work of #85
and #86. Today both consumers pin the `v0.3.0` release, and the branch
that carries a change is not that wheel.

The pins are commits, and not branches: the answer of a branch is the answer
of today, and the answer of a commit is the answer of that commit.

## How to read a row

- The FIRST cell is the contract, in one sentence, in the words of the
  README's "The rules".
- The SECOND cell is the library's own proof: the contract test in THIS
  repository that fails when the contract is broken.
- The THIRD and FOURTH cells are the consumer's proof: the test in the
  consumer's repository that checks the same promise, or a dash when that
  consumer checks nothing about it TODAY.
- A reference names ONE test, and never a file: it is `path::test_name` in
  this repository, and `repository:path::test_name` - or
  `repository:path::TestClass::test_method` for a test that lives in a
  class - in a consumer's one. A reference to a file and not to a test is
  refused: a file holds many tests, and the map says WHICH one checks the
  contract.
- The path of a reference names a file OF THE TESTS, and it is read by its
  SEGMENTS and not by its first characters: a path that may leave the
  directory of the tests - a `..` in it, an absolute path, a backslash, an
  empty segment or a character that says "this is a URL and not a path" -
  is refused, and it is refused BEFORE anything is asked of a server.
- A cell is a list of references in backticks, separated by a comma and a
  space, or a single dash in a consumer's cell. Nothing else is in a cell:
  text before, after or between the references, an unclosed backtick and an
  empty item are all refused, so that a cell cannot hide a reference in a
  sentence.
- A dash in a consumer's cell is a GAP, and the gaps are listed again below
  the table, so a gap is a thing to close and not a thing to forget.

The consumer test names are the names of the DECLARATIONS as they are at
the pinned commit. `tests/test_contract_matrix.py` checks every name of
this table: a library name that does not exist fails the library's own
suite, and a consumer name that does not exist at the pinned commit fails
it too.

The names of the consumers are read under the CONVENTION of the two
repositories: a function of a module whose name starts with `test_`, a
method of a class whose name starts with `Test`, and never a name of a
function inside a function. The checker reads the structure with the
parser of Python and runs no code of a consumer.

THE CHECKER PROVES THAT A DECLARATION IS THERE, AND NOT THAT PYTEST
COLLECTS IT. What pytest collects is the business of the pytest of the
consumer, in the environment of the consumer: a `conftest.py`, a plugin,
a hook, a decorator, a `testpaths`, a `norecursedirs` and the command
line of the consumer all take part in it, and none of them is knowable
from a static reading of another repository. A checker that reproduced
the settings of pytest would be a simulator of pytest that is wrong in
the next version of it, and a name that such a checker accepted would be
a name it GUESSED. So the checker reads the configuration of pytest of
NOBODY: there is no `pytest.ini` to read, no lock file to open and no
version of pytest to compare, and a file of a consumer that the matrix
does not name is not fetched at all. Proving that a consumer collects a
test is the work of the CI of that consumer, with its own pytest and its
own environment, and it is the work of `chatgpt-use` #85 and
`agent-isolation` #86.

The checker is STRICT, and it fails where it cannot answer. A row that is
malformed is refused and not dropped, a reference that is twice in one cell
is refused, a gap list that is not the gap list of the table is refused, and
a reference that names a test that does not exist is refused. The rules of
the check are the nine of "The invariants" below, and the checker's own
docstring says the same.

WHAT THE CHECK DOES NOT PROVE: it proves that a name EXISTS, and not that
the name MEANS what the row says it means. A test that exists may check
something else than the contract of the row that names it, and no name in a
file proves that it does. The matrix says which test belongs to which
contract, and a human reads the two. A name that exists proves neither
that the test checks the contract of the row nor that the test runs this
library at all.

THE LAST ROW is the one row where the two consumers are named by a PARITY
test and not by a test of the pin: at the pinned commit neither consumer has
a test that checks the digest of the wheel or the rule that the package
imports nothing but the standard library. What the references name is the
test that runs the pinned release against the consumer's own shell - which
is what would break first if the pin were not the release the map says. The
pin itself is the consumer's own business, and this map does not claim that
it is checked here.

## The network of the check

The consumer files are fetched from the pinned commit, and the fetching has
its own rules, because a gate that cannot tell a wrong answer from a busy
server is a gate that answers wrongly.

- A PERMANENT answer - a 404, a 410 - is a FAILURE, at once, with no second
  try. The file is not there at the pinned commit, and no other commit is
  asked about it.
- A TRANSIENT answer - a 408, a 429, a 5xx - is tried again, and the number
  of the tries is bounded. A 429 that says how long to wait is waited for,
  and the wait is cut to what is left of the budget. The `Retry-After`
  header is read in BOTH of its forms - a number of seconds and a date - and
  a date that has passed is a wait of zero. A value that is neither a number
  nor a date is no hint at all, and the ordinary backoff is used instead. A
  server that stays down is a FAILURE in both, locally and in CI: the
  server ANSWERED, and an answer is never an absence of a network.
- A network that is NOT THERE - no route, a refused connection, a timeout -
  is tried again too, and when it stays that way it is an explicit SKIP on a
  developer's own machine and a FAILURE in CI.
- A TLS that is NOT RIGHT - a certificate that is not trusted - is a
  FAILURE and never a skip: it says that THIS machine cannot talk to the
  server, and not that there is no server. An error the checker does not
  know is a failure too, because a gate that does not know what happened
  may not skip. An HTTP answer is never a skip either.
- A file that is NOT THERE - a 404, a 410 - is a FAILURE, at once. The
  document names the file and the commit, and a file that is not there at
  that commit is a name of the map that points at nothing. There is no
  file that MAY be missing: only the files the document NAMES are asked
  for, and every one of them must be there.
- The whole check is bounded: the requests, the timeout of one request, the
  number of the tries and ONE budget for the whole check - the two
  consumers share that budget, and the second one does not get a fresh one
  after the first has spent it. A wait may not carry the work past the
  budget, and no request starts after the budget is spent. The budget is a
  MINUTE, and the check asks for the files the document NAMES and for no
  other file at all.
- WHAT THE BUDGET IS, PRECISELY: it bounds the WAITING - the timeouts of
  the requests and the waits between them. It is not an absolute deadline
  of the machine: `urllib` limits the time of a blocking network operation,
  so a request that is already running is not cut short, and the budget
  stops the NEXT one.

## The matrix

| The contract | The library's own proof | `chatgpt-use` | `agent-isolation` |
|---|---|---|---|
| The command is an argv and not a shell string | `tests/test_command.py::test_one_string_is_not_a_sequence_of_arguments`, `tests/test_runner.py::test_the_argv_boundaries_survive_verbatim` | `chatgpt-use:tests/python/test_process_lifecycle.py::test_a_command_string_is_refused`, `chatgpt-use:tests/python/test_process_lifecycle.py::test_the_arguments_are_not_read_as_shell_syntax` | `agent-isolation:tests/test_proc.py::TestTheHelper::test_the_command_is_an_argv_and_not_a_shell_string` |
| The working directory and the environment are the ones the caller gave | `tests/test_command.py::test_the_working_directory_is_kept`, `tests/test_command.py::test_an_inherited_environment_is_not_an_empty_one`, `tests/test_runner.py::test_the_child_runs_in_the_working_directory_it_was_given` | `chatgpt-use:tests/python/test_process_kit.py::test_the_child_gets_the_environment_the_shell_builds` | `agent-isolation:tests/test_process_kit.py::test_the_child_gets_exactly_the_environment_it_was_given`, `agent-isolation:tests/test_runner.py::TestRun::test_the_command_is_handed_over_with_a_built_environment` |
| The policy carries the deadline, the caps and the strategy, and nothing else | `tests/test_supervision.py::test_the_strategy_cannot_be_chosen_by_accident`, `tests/test_supervision.py::test_a_deadline_that_is_not_a_number_of_seconds_is_refused` | `chatgpt-use:tests/python/test_process_lifecycle.py::test_a_deadline_that_is_not_a_number_of_seconds_is_refused` | - |
| The exit status is the child's own | `tests/test_result.py::test_a_child_that_exited_is_complete_and_not_stopped`, `tests/test_runner.py::test_a_non_zero_exit_is_reported_as_the_exit_it_is` | `chatgpt-use:tests/python/test_process_kit.py::test_the_library_answers_a_command_the_way_the_shell_does`, `chatgpt-use:tests/python/test_process_output.py::test_a_nonzero_exit_is_still_the_processes_own_end` | `agent-isolation:tests/test_process_kit.py::test_the_library_answers_a_real_command_the_way_the_runner_does` |
| A status that another reaper took is not invented | `tests/test_runner.py::test_an_exit_status_taken_by_another_reaper_is_not_invented`, `tests/test_runner.py::test_a_run_whose_status_was_taken_does_not_say_it_succeeded` | - | - |
| A spawn failure is not an exit status | `tests/test_result.py::test_a_spawn_failure_has_no_output_and_no_return_code`, `tests/test_runner.py::test_a_missing_executable_is_not_a_non_zero_exit`, `tests/test_runner.py::test_a_command_that_cannot_be_executed_is_not_a_missing_one` | `chatgpt-use:tests/python/test_process_output.py::test_a_missing_executable_is_its_own_error`, `chatgpt-use:tests/python/test_process_lifecycle.py::test_a_child_that_cannot_be_started_is_its_own_error` | `agent-isolation:tests/test_process_kit.py::test_a_missing_executable_is_a_spawn_failure_and_not_an_exit_status`, `agent-isolation:tests/test_runner.py::TestACommandThatCannotStart::test_the_bounded_path_reports_a_command_that_could_not_be_started` |
| A missing working directory is not a missing command | `tests/test_runner.py::test_a_missing_working_directory_is_not_a_missing_command` | - | - |
| The deadline stops the child and ends the waiting | `tests/test_runner.py::test_the_deadline_stops_the_child_and_ends_the_waiting`, `tests/test_runner.py::test_the_deadline_beats_an_exit_the_runner_noticed_too_late` | `chatgpt-use:tests/python/test_process_lifecycle.py::test_a_hung_child_times_out_within_the_deadline_plus_the_grace`, `chatgpt-use:tests/python/test_process_lifecycle.py::test_a_result_that_arrives_after_the_deadline_is_a_timeout` | `agent-isolation:tests/test_process_kit.py::test_a_deadline_ends_the_waiting_and_carries_no_exit_status`, `agent-isolation:tests/test_runner.py::TestADeadlineIsAQuestionWithAnAnswer::test_the_deadline_is_spent_once`, `agent-isolation:tests/test_runner.py::TestADeadlineIsAQuestionWithAnAnswer::test_a_descendant_that_holds_the_pipes_does_not_hold_the_tool` |
| A run that WE stopped carries no exit status | `tests/test_result.py::test_a_stopped_run_carries_no_return_code` | `chatgpt-use:tests/python/test_process_output.py::test_the_deadline_is_reported_as_a_timeout_not_as_an_exit_code` | `agent-isolation:tests/test_process_kit.py::test_a_deadline_ends_the_waiting_and_carries_no_exit_status` |
| The cancel flag stops the run | `tests/test_runner.py::test_the_cancel_flag_stops_the_child`, `tests/test_supervision.py::test_the_policy_carries_no_command_and_no_cancel_flag` | `chatgpt-use:tests/python/test_process_output.py::test_a_cancel_during_the_run_stops_the_child`, `chatgpt-use:tests/python/test_process_lifecycle.py::test_the_cancel_flag_stops_a_running_child` | - |
| The byte cap is a cap, and it says so | `tests/test_capture.py::test_the_pipe_keeps_at_most_its_cap`, `tests/test_result.py::test_the_cap_makes_the_output_a_prefix_and_names_the_reason`, `tests/test_runner.py::test_the_cap_stops_the_run_and_keeps_what_fits` | `chatgpt-use:tests/python/test_process_kit.py::test_the_cap_is_the_same_number_of_bytes`, `chatgpt-use:tests/python/test_process_output.py::test_the_cap_is_reported_as_a_cap_and_the_text_is_a_prefix`, `chatgpt-use:tests/python/test_process_output.py::test_the_cap_counts_bytes_not_characters` | - |
| The capture that did not finish is a prefix and not a truncation | `tests/test_result.py::test_a_held_pipe_is_a_prefix_but_not_a_truncation`, `tests/test_runner.py::test_a_descendant_that_holds_the_pipe_leaves_the_capture_incomplete` | `chatgpt-use:tests/python/test_process_output.py::test_a_grandchild_holding_the_pipe_does_not_hang_the_runner` | - |
| A failed pipe is not a cap and not a hang | `tests/test_result.py::test_a_failed_capture_is_a_prefix_and_not_a_truncation`, `tests/test_runner.py::test_a_read_error_is_not_a_cap` | - | - |
| The owned group is a group of its own, so one signal reaches the tree | `tests/test_runner.py::test_the_owned_group_takes_the_descendants_with_it`, `tests/test_backend.py::test_the_report_names_the_mechanism_each_strategy_uses` | `chatgpt-use:tests/python/test_process_kit.py::test_the_command_runs_in_a_group_of_its_own` | - |
| The direct-child strategy never signals a group | `tests/test_backend.py::test_the_direct_child_strategy_never_signals_a_group`, `tests/test_runner.py::test_the_direct_child_strategy_never_signals_a_group` | - | `agent-isolation:tests/test_process_kit.py::test_the_direct_child_is_a_plain_child_and_not_a_group_of_its_own` |
| The owned group takes the descendants with it | `tests/test_runner.py::test_the_owned_group_takes_the_descendant_that_held_the_pipe`, `tests/test_runner.py::test_the_owned_group_takes_the_descendant_that_closed_the_pipes` | `chatgpt-use:tests/python/test_process_output.py::test_a_grandchild_holding_the_pipe_does_not_hang_the_runner` | - |
| A descendant that LEFT the group is not stopped: the group is not a containment | `tests/test_runner.py::test_the_escape_boundary_is_pinned`, `tests/test_runner.py::test_a_descendant_that_leaves_the_group_keeps_running` | `chatgpt-use:tests/python/test_process_output.py::test_a_descendant_that_leaves_the_process_group_does_not_hang_the_runner` | - |
| No descriptor and no thread of the package outlives the run | `tests/test_runner.py::test_the_readers_are_all_gone_when_the_run_returns`, `tests/test_runner.py::test_the_run_leaves_no_thread_of_its_own_behind` | `chatgpt-use:tests/python/test_process_output.py::test_the_reader_closes_the_pipe_it_read`, `chatgpt-use:tests/python/test_process_output.py::test_closing_a_reader_that_is_waiting_in_poll_ends_it` | - |
| ONE thread owns every descriptor, and there is no reader thread | `tests/test_runner.py::test_the_run_leaves_no_thread_of_its_own_behind`, `tests/test_capture.py::test_the_drain_reads_pipes_and_never_the_writer` | - | - |
| Every ending goes through the one finalization path | `tests/test_runner.py::test_every_stop_goes_through_the_one_finalization_path`, `tests/test_runner.py::test_the_context_exit_goes_through_the_one_finalization_path` | `chatgpt-use:tests/python/test_process_lifecycle.py::test_the_cleanup_can_run_twice`, `chatgpt-use:tests/python/test_process_lifecycle.py::test_a_keyboard_interrupt_stops_the_child` | `agent-isolation:tests/test_proc.py::TestTheProcessTree::test_a_timeout_leaves_no_zombie_behind` |
| A child that refused the signal is handed back and not lost | `tests/test_result.py::test_a_child_that_refused_the_signal_is_handed_back`, `tests/test_runner.py::test_the_direct_child_that_refused_the_signal_answers_at_the_deadline`, `tests/test_ownership.py::test_a_lost_ownership_is_never_signalled_again` | `chatgpt-use:tests/python/test_process_lifecycle.py::test_a_child_that_cannot_be_confirmed_reaped_is_said_so` | `agent-isolation:tests/test_runner.py::TestADeadlineIsAQuestionWithAnAnswer::test_a_command_this_user_cannot_signal_is_still_a_failed_command`, `agent-isolation:tests/test_proc.py::TestTheProcessTree::test_a_command_that_could_not_be_ended_is_reported` |
| The leader is not reaped until the cleanup is done | `tests/test_runner.py::test_the_owned_group_is_signalled_while_it_is_still_ours`, `tests/test_runner.py::test_the_leader_is_never_polled_for_its_completion` | - | - |
| A lost ownership is not a stopped group | `tests/test_runner.py::test_a_lost_ownership_is_not_a_group_that_was_stopped`, `tests/test_ownership.py::test_a_lost_ownership_is_never_signalled_again` | - | - |
| The group is looked at twice, and stopped in between | `tests/test_runner.py::test_the_group_is_hard_stopped_between_the_two_looks`, `tests/test_backend.py::test_the_look_of_the_group_is_a_fresh_snapshot_every_time` | - | - |
| The cleanup is bounded: the answer comes, and it comes in time | `tests/test_budgets.py::test_the_cleanup_of_a_hostile_run_stays_inside_the_bound`, `tests/test_budgets.py::test_the_documented_bound_is_the_bound` | `chatgpt-use:tests/python/test_process_lifecycle.py::test_a_hung_child_times_out_within_the_deadline_plus_the_grace` | - |
| The stdin is the caller's, or empty, or the payload - never two of them | `tests/test_runner.py::test_the_child_inherits_the_callers_stdin`, `tests/test_runner.py::test_the_payload_reaches_the_child_on_stdin`, `tests/test_runner.py::test_a_child_without_a_payload_reads_the_empty_device` | - | `agent-isolation:tests/test_proc.py::TestTheHelper::test_stdin_and_input_cannot_be_used_together` |
| The capabilities report says what the backend cannot do | `tests/test_backend.py::test_the_report_says_what_the_mechanism_cannot_do`, `tests/test_backend.py::test_the_report_names_the_limit_of_the_listing_only_where_it_is_one` | - | - |
| The result refuses the combinations that cannot come out of a run | `tests/test_result.py::test_an_exited_run_without_an_exit_status_is_refused`, `tests/test_result.py::test_a_stopped_run_with_an_exit_status_is_refused`, `tests/test_supervision.py::test_the_policy_is_immutable` | - | - |
| The outcome vocabulary is the consumer's own | `tests/test_result.py::test_the_outcomes_are_distinct_types` | `chatgpt-use:tests/python/test_process_output.py::test_a_clean_run_is_its_own_end`, `chatgpt-use:tests/python/test_process_output.py::test_the_deadline_is_reported_as_a_timeout_not_as_an_exit_code` | `agent-isolation:tests/test_process_kit.py::test_the_library_answers_a_real_command_the_way_the_runner_does` |
| The package is pinned, and it imports nothing but the standard library | `tests/test_packaging.py::test_the_version_is_pinned_and_immutable`, `tests/test_packaging.py::test_the_package_imports_nothing_but_the_standard_library`, `tests/test_packaging.py::test_the_package_does_not_import_a_consumer` | `chatgpt-use:tests/python/test_process_kit.py::test_the_library_answers_a_command_the_way_the_shell_does` | `agent-isolation:tests/test_process_kit.py::test_the_library_answers_a_real_command_the_way_the_runner_does` |

## The gaps

A gap is a contract that one of the two consumers does not check. The gap is
not a defect of that consumer - each consumer checks the contracts its OWN
mechanics make - but a change to such a contract reaches that consumer
without a test of its own failing, and that is exactly the surprise this map
is here to NAME. Naming it is what this map does; closing it is the
consumer's own next step, and this map does not pretend that a gap is
already closed by being written down here.

`chatgpt-use` checks no contract of:

- A status that another reaper took is not invented
- A missing working directory is not a missing command
- A failed pipe is not a cap and not a hang
- The direct-child strategy never signals a group
- ONE thread owns every descriptor, and there is no reader thread
- The leader is not reaped until the cleanup is done
- A lost ownership is not a stopped group
- The group is looked at twice, and stopped in between
- The stdin is the caller's, or empty, or the payload - never two of them
- The capabilities report says what the backend cannot do
- The result refuses the combinations that cannot come out of a run

`agent-isolation` checks no contract of:

- The policy carries the deadline, the caps and the strategy, and nothing else
- A status that another reaper took is not invented
- A missing working directory is not a missing command
- The cancel flag stops the run
- The byte cap is a cap, and it says so
- The capture that did not finish is a prefix and not a truncation
- A failed pipe is not a cap and not a hang
- The owned group is a group of its own, so one signal reaches the tree
- The owned group takes the descendants with it
- A descendant that LEFT the group is not stopped: the group is not a containment
- No descriptor and no thread of the package outlives the run
- ONE thread owns every descriptor, and there is no reader thread
- The leader is not reaped until the cleanup is done
- A lost ownership is not a stopped group
- The group is looked at twice, and stopped in between
- The cleanup is bounded: the answer comes, and it comes in time
- The capabilities report says what the backend cannot do
- The result refuses the combinations that cannot come out of a run

The gap lists are EXACT. A gap that is not in the table, a table row that
is not in a gap list, a gap that is written twice and a consumer that has
no gap section at all are all failures of the check: the gap list is the
gap list of the table, and not a second opinion about it.

The gaps that BOTH consumers have are the ones about the library's own
machinery: the status another reaper took, the missing working directory,
the failed pipe, the leader that is not reaped, the lost ownership, the
group that is looked at twice, the capabilities report and the refusals of
the result. A consumer whose own mechanics own no group and no reaper has
nothing of its own for these to be wrong about.

## The differences

A gap is a contract nobody checks. A DIFFERENCE is a contract the two sides
check on purpose and answer in two ways, and both answers are named, so that
a port that changes one of them is a port that breaks a promise.

- THE TREE. The library's owned group takes the descendants with it.
  `chatgpt-use`'s shell facade kills the tree too, and
  `agent-isolation` does NOT: it stops the direct child and
  the tree lives on, which is what its own contract says -
  `agent-isolation:tests/test_proc.py::TestTheProcessTree::test_a_timeout_leaves_the_processes_that_command_spawned`.
- THE THREADS. The library has ONE thread and it owns every descriptor.
  `chatgpt-use` drains every pipe on its own thread -
  `chatgpt-use:tests/python/test_process_output.py::test_the_reader_closes_the_pipe_it_read` -
  and that is its own promise, not a mistake to be fixed here.
- THE CAP. The library caps the bytes it reads while it reads them.
  `agent-isolation`'s own capture is uncapped and reads to
  the end, and a port that caps it would change a promise it never made.
- THE OUTPUT OF A TIMEOUT. `agent-isolation` answers a
  timeout with 124 and NO captured output. The library's partial bytes must
  not turn that into one: the consumer maps the outcome and keeps its own
  promise.
- THE STRATEGY. `agent-isolation` keeps the direct child -
  `agent-isolation:tests/test_process_kit.py::test_the_direct_child_is_a_plain_child_and_not_a_group_of_its_own` -
  and a port that turned it into a group kill would reach more processes than
  the consumer ever promised to stop.

The references of this section are references like the ones of the table,
and they are checked the same way: a name here is a DECLARATION under the
naming convention of the consumer, at the pinned commit.

## The invariants

The gate that checks this map is a gate, and a gate has rules. These nine
are the rules, and `tests/test_contract_matrix.py` holds every one of
them.

1. COMMIT IDENTITY. A consumer file is read from the PINNED commit and from
   nothing else: no branch, no default branch, no other SHA. The answer of
   a commit is the answer of that commit.
2. FAIL CLOSED IN CI. CI may not call this gate green when a consumer source
   was not checked. A gate that could not check what it must check is not a
   gate.
3. OFFLINE DEVELOPER WORKFLOW. A developer without a network may run the
   suite with an explicit SKIP of the consumer half of the check. The skip
   may not cover an HTTP answer of any kind - a permanent one, a transient
   one that stayed down, a wrong SHA or a file that is not there: those are
   failures here and there. Nor may it cover a TLS that is not right or an
   error the checker does not know: a skip says that there is no network to
   ask, and nothing else.
4. BOUNDED NETWORK WORK. The number of the requests, the timeout of one
   request, the number of the tries and ONE budget for the whole check are
   all bounded, and the two consumers share that budget. A transient answer
   is tried again, and the wait may not carry the work past the budget. The
   budget bounds the waiting, and not the clock of the machine. Every file
   the document NAMES is asked for with that one budget, and none of them
   starts a request after the budget is spent.
5. MATRIX COMPLETENESS. Every row of the matrix is a row of four cells with
   a contract and a proof in it, a broken row is refused and not dropped,
   every contract area of the library is named, and every contract test that
   was chosen is named in the row of its contract. The contracts of the
   table ARE the contracts that were chosen: a contract that is twice, a
   contract that was not chosen and a contract that is missing are all
   failures, and the error says which line and which contract.
6. REFERENCE IDENTITY. A reference names ONE file and ONE declaration in
   it, under the naming convention of the two repositories: a function of
   the module whose name starts with `test_`, or a method of a class whose
   name starts with `Test` - and not a file, and not a nested function.
   The path of the reference names a file OF THE TESTS and stays inside
   it: the path is read by its segments, and a `..`, an absolute path, a
   backslash, an empty segment and a character that says "this is a URL"
   are all refusals, made before any request. The names are read with the
   parser of Python and no code of a consumer is run. The checker proves
   that the DECLARATION EXISTS, under the
   naming convention of the repository, and it does not prove that pytest
   COLLECTS it: the configuration of pytest, the `conftest.py` of a
   consumer, its plugins, its hooks, its `testpaths` and its
   `norecursedirs` are the business of the pytest of the consumer, in the
   environment of the consumer. A reference that names a file and not a
   declaration is refused, and so is a name that is not there.
7. GAP ACCURACY. The gaps are an exact list, not a list that may carry
   anything else. A gap that is not a gap, a gap that is missing, a gap that
   is twice and a missing consumer section are all failures.
8. NO SEMANTIC OVERCLAIM. The matrix says where a contract is written down
   and what checks it. It does not prove that the two consumers mean the
   same thing by it, and the check that the names exist does not prove it
   either: a name that exists proves neither what the test means nor that
   the test runs this library.
9. NO RUNTIME COUPLING. This map and its checker are documentation and
   tests. They change no runtime API, no supervisor behaviour, no process
   ownership model and no isolation.

## What this map is not

It is not a second copy of the contract: the contract is the README's "The
rules" and the reasoning is ADR 0010, and this file says where each rule is
proved. A change to a rule changes this file too, and `tests/test_contract_matrix.py`
is what notices that a name in here no longer exists.

It is not a claim that the consumers use the library: they pin it and check
it, and their own mechanics still run. The wiring is `chatgpt-use` #85 and
`agent-isolation` #86, and until those land the map is the parity between
the two answers and not between two call sites.

It is not a cross-repository compatibility gate, and it does not pretend to
be one. The map proves that a promise and its proof are still written down;
it does not run a consumer's test against this branch, and it does not prove
that a consumer's test MEANS what the row says. A change made here reaches
a consumer when it is released and the consumer bumps its pin, and the
consumers pin a released wheel - so the enforcement of the contract
across the repositories is the work of `chatgpt-use` #85 and
`agent-isolation` #86. Those two are the necessary NEXT steps and not a
guarantee this map already gives: this map is the inventory they are built
on, and it keeps every promise, every proof and every gap from going stale.

The compatibility of the two consumers with the proposed workload
Supervisor is a SEPARATE map, and it is not here: `docs/compatibility-matrix.md`
maps every contract of the table above onto that model, with a verdict and
with the measurement each verdict rests on. Its own gate is
`tests/test_compatibility_matrix.py`, and it holds the SAME names of the
consumers against the SAME pinned commits.
