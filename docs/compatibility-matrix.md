# The compatibility matrix: the two consumers against the workload Supervisor

This file answers issue #17 of this repository: **which of the contracts the
two consumers already keep can the proposed workload Supervisor carry, and
which of them it must not touch.**

It is a MEASUREMENT and a JUDGEMENT, not an implementation.  Nothing here
changes a runtime, a consumer or a unit, and nothing here is a migration
plan: the migration of a consumer is its own issue (`chatgpt-use` #20 and
`agent-isolation` #21), and this file is the evidence those two issues are
built on.

WHAT IT IS BUILT ON.  The contracts are the ones of #16, and the inventory
of #16 is `docs/contract-matrix.md` - the thirty contracts of the library,
the test of each consumer that checks the same promise, the gaps and the
differences.  The model of the Supervisor is the one of #5, #14 and #19: a
root Supervisor inside a systemd SYSTEM unit that delegated its subtree,
owning one workload per cgroup below the delegation boundary, running the workload
under a fixed unprivileged host identity.  The pins are the same as the pins
of the other map: `chatgpt-use` at `e38514acc993bdcc014143e979ce3db2d7ff2785`
and `agent-isolation` at `61773d3fa53cb4159c1016f9064cc9757e1dd7f4`.

WHAT IS NOT IN IT.  No verdict here is inferred from the shape of an API.
Every verdict that rests on a mechanism of the operating system names the
measurement it rests on, and the measurements of this file are the ones of
the experiments in this repository - the cgroup v2 experiment of #7 and the
host-root experiment of #14 - and the new `daemon` scenario of the cgroup
experiment, which is the one measurement the two consumers' promises
needed and that no other scenario made.

## The model this file compares the consumers against

The Supervisor is not written yet (#19 waits for the ADR of #18), so the
model is written down here as the thing the verdicts are about.  A verdict
is a verdict about THIS model, and a model that changes changes the
verdicts.

- The request carries an argument VECTOR, a working directory, an
  environment, a stdio policy and a deadline.  It never carries a shell
  string, and it never carries a unit property, a cgroup path, a uid or a
  privilege policy: those are the Supervisor's own configuration (#15).
- The answer is a HANDLE: the workload's identity, its state and the way
  to stop it.  The state is one of a closed set - running, ended with a
  status, stopped, stopped with a status nobody could take, or unknown -
  and an unknown is never read as a stop.
- The STOP is one write to `cgroup.kill` and an INDEPENDENT confirmation
  that the cgroup is empty (`cgroup.events: populated 0` and an empty
  `cgroup.procs`).  The stop is bounded, idempotent and truthful: a stop
  that could not be confirmed is an unknown, and never a success.
- The WORKLOAD is the cgroup: every descendant stays in it after
  `setsid()`, after a change of process group, after the reparenting and
  after the leader's exit.  A stop of the workload reaches all of them.
- The IDENTITY of the workload is fixed by the configuration of the
  Supervisor and is not a request field, and the workload runs with no
  capability, no supplementary group and `no_new_privs`.
- The Supervisor is the ONLY manager of the subtree below the delegation
  boundary, and the cgroup files stay root-owned: a workload of the
  Supervisor's own uid cannot write them, and the kernel refuses the
  attempt with `EACCES`.

## How to read a row

The verdict is one of six words, and the six are closed:

| The verdict | What it means |
|---|---|
| supported as-is | the model answers the contract as the consumer states it, with no adapter and no new capability |
| supported by an adapter | the model answers it, but the consumer needs a thin layer that maps the model's answer onto its own promise |
| needs a separate capability or profile | the model can answer it, but only in a mode that is not the model itself - a named profile, a different identity, a different owner |
| incompatible: it stays where it is | the model answers it DIFFERENTLY, and the difference is a broken promise; the contract stays with the consumer |
| not yet proven | the model does not answer it yet, and nobody may say it does |
| answered elsewhere | the model has nothing to say about it: the library or the consumer answers it, and the model does not touch it |

A row that says "incompatible" is a BLOCKER and not a remark: it is in the
list of blockers below, and the ADR of #18 has to answer it.  A row that
says "not yet proven" is a blocker too - a promise nobody may make yet.

The columns of the ownership tables are: the contract in the words of the
consumer; the verdict; where the contract lives TODAY (a file of the
consumer, at the pinned commit); the test of the consumer that checks the
promise today; and the REAL regression test that the Supervisor would have
to pass - a test that starts real processes, or a real systemd unit, and
that is written down before the ADR rather than after the implementation.

The regression test column names tests that DO NOT EXIST YET.  A name of a
test that does not exist is not a reference: it is the test the ADR has to
promise, and the map of the names that DO exist is the other document.

## The ownership contracts of `chatgpt-use`

The consumer is the one that runs a `chrome-use` command line and drives
the user's own browser through it.  Its own account of the ownership is
`docs/browser-ownership.md`, and the promises below are its own words.

| The contract | The verdict | Where it lives today | The consumer's own proof | The regression test the Supervisor needs |
|---|---|---|---|---|
| One invocation owns only the `chrome-use` CLI process it started | incompatible: it stays where it is (blocker 1) | `src/chatgpt_use/adapters/browser/process.py` (`_spawn`, `_stop`) and `docs/browser-ownership.md` §1.1 | `chatgpt-use:tests/python/test_browser_boundary.py::test_the_cleanup_stops_only_the_child_this_invocation_started` | a real invocation that leaves a daemon behind and is cancelled at its deadline: the CLI is stopped and reaped, the daemon is still running, and the next invocation of the same `--session` still finds the daemon. A cgroup Supervisor cannot pass this test: its stop is a stop of the workload, and the daemon is a member of the workload |
| The shared Chrome and the reusable session daemon are never stopped by an invocation | incompatible: it stays where it is (blocker 1) | `docs/browser-ownership.md` §1.1 - the daemon is started by the first command of a `--session` and outlives it | `chatgpt-use:tests/python/test_browser_boundary.py::test_the_cleanup_stops_only_the_child_this_invocation_started` | the same test, against a real `chrome-use`: the daemon of the session must survive the stop of the invocation. MEASURED in the `daemon` scenario: a helper that left the process group is still a member of the cgroup, and the stop of the cgroup reaches it - the group stop has no member left and the helper runs on |
| The stop of one invocation is bounded and the answer comes in time | supported as-is | `src/chatgpt_use/adapters/browser/process.py` (`TERM_GRACE`, `REAP_WAIT`) | `chatgpt-use:tests/python/test_process_lifecycle.py::test_a_hung_child_times_out_within_the_deadline_plus_the_grace` | a workload that ignores `SIGTERM` and one that cannot be reaped: the stop returns inside the bound, and the answer says what it knows. The bound of the LIBRARY's cleanup is measured by the library's own test (`tests/test_budgets.py`), and #14 measured the STOP of the root Supervisor on a real host - one write, an empty cgroup read out of the kernel, a second stop that is safe - and NOT the DURATION of that stop: the bound of the Supervisor's cleanup is a thing this test has to prove |
| The stop of one invocation reaches no other invocation | incompatible: it stays where it is (blocker 1) | `docs/browser-ownership.md` §1 - the daemon belongs to the session, and the session is shared by other invocations and by other agents | `chatgpt-use:tests/python/test_browser_boundary.py::test_the_cleanup_stops_only_the_child_this_invocation_started` | two invocations of the same `--session` at the same time, one cancelled: the other one keeps its daemon. The daemon of a session is a descendant of the CLI that started it, so it is a member of the invocation's cgroup, and the cgroup stop of one invocation takes the daemon of the other. The `daemon` scenario is the measurement of that fact |
| An ambiguous submission is never resolved by sending again | answered elsewhere | `src/chatgpt_use/adapters/browser/process.py` (`ProcessCancelled`) and `src/chatgpt_use/domain/errors.py` (`Submitted`) | `chatgpt-use:tests/python/test_browser_boundary.py::test_a_cancellation_during_the_enter_says_the_submission_is_unknown`, `chatgpt-use:tests/python/test_browser_boundary.py::test_a_submit_that_cannot_be_confirmed_says_unknown_in_words_too` | nothing to add: the Supervisor knows nothing of a submission, and the promise is the consumer's own. The regression test of the adapter is that a stopped workload still reports `submitted: unknown` and never `submitted: no` |
| A named session selects a tab and never a parallel turn | answered elsewhere | `src/chatgpt_use/adapters/browser/chrome_use.py` (`build_argv`) and `docs/browser-ownership.md` §1 | `chatgpt-use:tests/python/test_named_conversations.py::test_execute_reuses_named_conversation_after_restart`, `chatgpt-use:tests/python/test_named_conversations.py::test_different_names_get_independent_ids` | nothing to add: the name lives in the daemon and in the tab, and the Supervisor owns neither. A Supervisor that owned the daemon would break this row instead of keeping it |
| The output, the exit status and the uncertainty of the cleanup are told the truth | supported by an adapter | `src/chatgpt_use/adapters/browser/process.py` (`_stop`, `_stopped`) | `chatgpt-use:tests/python/test_process_lifecycle.py::test_a_child_that_cannot_be_confirmed_reaped_is_said_so` | a workload whose emptiness cannot be confirmed: the adapter answers `unknown` and not `stopped`, and the consumer says that a child that could not be confirmed reaped may still be running. The mapping of the Supervisor's closed states onto the consumer's four outcomes is the whole of the adapter |
| The unprivileged developer may ask for a workload at all | not yet proven (blocker 5) | nothing yet: the invocation boundary is the design of #15 | - | an unprivileged caller asks a Supervisor for a workload with an argv, and the request may carry nothing else: no unit property, no cgroup path, no uid, no privilege policy. #15 has not chosen the channel, and nobody may promise this row before it has |
| The library keeps the mechanics of the run: the capture, the cap, the threads and the finalization | answered elsewhere | `src/process_kit` in this repository, pinned by the consumer as a released wheel | `chatgpt-use:tests/python/test_process_output.py::test_the_cap_is_reported_as_a_cap_and_the_text_is_a_prefix`, `chatgpt-use:tests/python/test_process_output.py::test_a_descendant_that_leaves_the_process_group_does_not_hang_the_runner` | nothing to add: the Supervisor is not a process runner, and a port that moved the capture into the Supervisor would move a promise the consumer made about its own bytes |

## The ownership contracts of `agent-isolation`

The consumer is the one that runs a coding agent as a dedicated
unprivileged account, under a systemd scope of the AGENT's own user
manager, inside a Bubblewrap view, with an ACL layout and a shared heavy
pool.  Its scope is the unit that owns the agent's tree, and its own
account of that is the README of the consumer.

| The contract | The verdict | Where it lives today | The consumer's own proof | The regression test the Supervisor needs |
|---|---|---|---|---|
| The scope of the agent's own user manager is the only owner of the agent's tree | incompatible: it stays where it is (blocker 2) | `src/agent_isolation/launcher.py` (`_in_scope`) and `src/agent_isolation/systemd.py` (`scope_argv`) | `agent-isolation:tests/test_session_lifecycle.py::TestTheSessionLifecycle::test_the_state_is_asked_of_the_agents_own_manager`, `agent-isolation:tests/test_session_lifecycle.py::TestTheName::test_the_scope_is_named_after_the_id` | a real `agent-session-<id>.scope` in the agent's own manager: the state, the stop and the kill are asked of THAT manager, and the scope holds the whole tree. #14 measured the same property on the other side of the tree: the root Supervisor owns the subtree that systemd delegated to it and nothing else. A second manager over the same subtree is what the parent issue forbids |
| No second manager is introduced over the user-manager-owned cgroup subtree | incompatible: it stays where it is (blocker 2) | the same scope, and the subtree it owns | `agent-isolation:tests/test_session_lifecycle.py::TestTheSessionLifecycle::test_stopping_one_session_leaves_another_alone` | a real scope of the agent's manager with a Supervisor below it: the answer must be that this is refused, and not that the two owners may both act. The kernel does not refuse it - a root Supervisor may write into any cgroup - so the refusal has to be the design's own |
| A per-command run stops the direct child and leaves the tree that the command spawned | incompatible: it stays where it is (blocker 3) | `src/agent_isolation/runner.py` (`_give_up`) | `agent-isolation:tests/test_proc.py::TestTheProcessTree::test_a_timeout_leaves_the_processes_that_command_spawned` | a command that spawns a tree and is stopped at its deadline: the tree is still running afterwards. A cgroup stop reaches the tree, so this promise and the Supervisor are two different answers to the same question, and only one of them may be the consumer's |
| The session-wide cleanup is a unit: the scope goes away with the cgroup in it | answered elsewhere | `src/agent_isolation/systemd.py`, and the `session` verb of the CLI | `agent-isolation:tests/test_session_lifecycle.py::TestTheHardStop::test_the_kill_signals_every_process_in_the_scope` | nothing to add for the Supervisor: the agent's own manager already does this, and a Supervisor that took it over would have to own the subtree the manager owns |
| The host pid is the identity: the holder records, the diagnostics, the stop and the systemd lookup all use the host pid | supported as-is | `src/agent_isolation/heavy.py` (`_starttime`, `holds_open`) and `src/agent_isolation/systemd.py` | `agent-isolation:tests/test_heavy.py::TestTheProcRaces::test_a_pid_that_changed_hands_is_not_our_reservation`, `agent-isolation:tests/test_heavy.py::TestTheReservationThatCannotBeChecked::test_a_holder_that_opens_the_slot_is_a_proven_reservation` | the pid the Supervisor reports is the pid `/proc` names, and the start time tells a reused pid from the process that held the lock. MEASURED in the `daemon` scenario: the pid in `cgroup.procs` is the host pid, and #14 checked the identity of the child from the HOST side, out of `/proc/<pid>/status`, before the gate was opened |
| The heavy pool counts holders by the host pid and its start time, and never by a name | supported as-is | `src/agent_isolation/heavy.py` | `agent-isolation:tests/test_heavy.py::TestTheProcRaces::test_a_pid_that_stayed_is_our_reservation` | a holder that is gone and whose pid was given to another process: it is not a reservation any more. A Supervisor does not change this - it does not change the pid of anything - and the test that proves it is the consumer's own |
| The Bubblewrap view, the ACL layout, the built environment and the refusals stay as they are | incompatible: it stays where it is (blocker 4) | `src/agent_isolation/namespace.py`, `src/agent_isolation/acl.py`, `src/agent_isolation/launcher.py` (the `env -i` transition) | `agent-isolation:tests/test_launcher_live.py::TestTheProductionHandOff::test_the_launcher_built_environment_is_what_the_agent_gets`, `agent-isolation:tests/test_namespace.py::TestTheShapeOfTheNamespace::test_the_developers_home_is_hidden_and_the_approved_resources_come_back` | a launch as the agent: the identity is the agent's, the environment is the built one, the home is hidden and the refusals are the launcher's. The Supervisor's workload identity is its OWN and not the agent's, so a workload it owns would be a second identity in a view whose ACLs are granted to the first one |
| The scope's resource limits are the policy's, and they are enforced by the manager that owns the scope | needs a separate capability or profile (blocker 6) | `src/agent_isolation/systemd.py` (the limit properties) and `src/agent_isolation/policy.py` | `agent-isolation:tests/test_systemd.py::TestTheScope::test_the_limits_ride_along_as_properties`, `agent-isolation:tests/test_systemd.py::TestTheCgroupSpelling::test_the_memory_sizes_are_binary` | the limits of a scope are read back out of the cgroup of the scope, and the answer is about the manager that owns it. A root Supervisor may set limits on a cgroup of its own - #5 keeps the controllers out of the first version - but the limits of the agent's scope belong to the agent's own manager, and a second authority over them is the thing this row refuses |
| The agent's uid is the isolation from the developer | incompatible: it stays where it is (blocker 4) | `src/agent_isolation/accounts.py` and the launcher | `agent-isolation:tests/test_launcher_live.py::TestTheProductionHandOff::test_the_descendant_is_the_agent_account` | the descendant of the launch is the agent's account and not the developer's. The Supervisor's workload uid is a third identity, and a workload it owns is neither the developer nor the agent |
| The unprivileged agent may ask for a workload at all | not yet proven (blocker 5) | nothing yet: the invocation boundary is the design of #15 | - | an unprivileged caller asks for a workload with an argv and nothing else. The caller of the Supervisor here would be the agent's own manager, and #15 has not said how that works |

## The contract matrix: the thirty contracts of #16

These are the contracts of the library, and the question of every row is
what the Supervisor does to them.  A contract that the Supervisor does not
answer is not a contract it breaks, and the last column says who answers
it.  The proofs of these contracts - the library's own test and the test of
each consumer - are in `docs/contract-matrix.md`, and that document is the
one that holds them against the two pinned commits.

| The contract | `chatgpt-use` | `agent-isolation` | Who answers it |
|---|---|---|---|
| The command is an argv and not a shell string | supported as-is | supported as-is | the Supervisor's request carries an argv, and a shell string is refused by the root component (#15) |
| The working directory and the environment are the ones the caller gave | supported by an adapter | supported by an adapter | the adapter: the environment policy of the Supervisor is its own configuration, and the consumer builds the environment its command needs |
| The policy carries the deadline, the caps and the strategy, and nothing else | supported as-is | supported as-is | the Supervisor's request carries the deadline and nothing else; the caps and the strategy are the library's |
| The exit status is the child's own | supported as-is | supported as-is | the Supervisor: it reports the status the workload ended with |
| A status that another reaper took is not invented | answered elsewhere | answered elsewhere | the library: the Supervisor reaps its own child, and the consumer never reaps it |
| A spawn failure is not an exit status | supported as-is | supported as-is | the Supervisor: a workload that could not be started is a refusal with its own reason |
| A missing working directory is not a missing command | supported by an adapter | supported by an adapter | the adapter: the Supervisor resolves the directory itself and refuses a missing one with its own reason |
| The deadline stops the child and ends the waiting | incompatible: it stays where it is (blocker 3) | incompatible: it stays where it is (blocker 3) | the library: a deadline of the Supervisor stops the WORKLOAD, and both consumers promise a narrower stop - the one process, or the direct child |
| A run that WE stopped carries no exit status | supported by an adapter | supported by an adapter | the adapter: the Supervisor's stopped state maps onto the consumer's own outcome, and a stopped run carries no status |
| The cancel flag stops the run | supported by an adapter | supported by an adapter | the adapter: the cancel of a request is the stop of that workload, and the bound of it is the Supervisor's |
| The byte cap is a cap, and it says so | answered elsewhere | answered elsewhere | the library: the Supervisor does not read the output of the workload |
| The capture that did not finish is a prefix and not a truncation | answered elsewhere | answered elsewhere | the library, as above |
| A failed pipe is not a cap and not a hang | answered elsewhere | answered elsewhere | the library, as above |
| The owned group is a group of its own, so one signal reaches the tree | incompatible: it stays where it is (blocker 3) | incompatible: it stays where it is (blocker 3) | the library: the Supervisor's unit of ownership is a cgroup, and the group of the library stays the group's |
| The direct-child strategy never signals a group | answered elsewhere | answered elsewhere | the library: the direct child is the consumer's own promise, and the Supervisor never signals a group |
| The owned group takes the descendants with it | supported as-is | supported as-is | the Supervisor, and MORE than the group: MEASURED in the `daemon` scenario, the descendants that left the group are still members of the cgroup |
| A descendant that LEFT the group is not stopped: the group is not a containment | incompatible: it stays where it is (blocker 3) | incompatible: it stays where it is (blocker 3) | the library, and this is the row that decides the two consumers: the Supervisor's stop DOES reach a descendant that left the group, and both consumers promise that it does not |
| No descriptor and no thread of the package outlives the run | answered elsewhere | answered elsewhere | the library: the Supervisor is not the package, and it has no capture to leak |
| ONE thread owns every descriptor, and there is no reader thread | answered elsewhere | answered elsewhere | the library, as above |
| Every ending goes through the one finalization path | answered elsewhere | answered elsewhere | the library, as above |
| A child that refused the signal is handed back and not lost | supported by an adapter | supported by an adapter | the adapter: a workload the Supervisor could not confirm empty comes back as an unknown, and the consumer says so |
| The leader is not reaped until the cleanup is done | answered elsewhere | answered elsewhere | the library: the Supervisor has no leader of its own to reap |
| A lost ownership is not a stopped group | supported by an adapter | supported by an adapter | the adapter: the state that says the ownership is unproven is not read as a stop |
| The group is looked at twice, and stopped in between | supported as-is | supported as-is | the Supervisor: the emptiness of a cgroup is read out of the kernel and not out of the exit of a leader |
| The cleanup is bounded: the answer comes, and it comes in time | supported as-is | supported as-is | the Supervisor: the bound of the LIBRARY's cleanup is measured by `tests/test_budgets.py`, and #14 measured the STOP of the root Supervisor on a real host - one write, an empty cgroup read out of the kernel, a second stop that is safe - and NOT the DURATION of that stop. The bound of the cleanup of the Supervisor is not measured yet, and the regression test of the ownership tables above has to prove it |
| The stdin is the caller's, or empty, or the payload - never two of them | supported by an adapter | supported by an adapter | the adapter: the stdio policy of the Supervisor is its own configuration (#15), and the consumer's stdin states stay the consumer's |
| The capabilities report says what the backend cannot do | supported as-is | supported as-is | the Supervisor: a host without cgroup v2, without the delegation or without `cgroup.kill` is refused, and the refusal says which |
| The result refuses the combinations that cannot come out of a run | supported by an adapter | supported by an adapter | the adapter: the closed set of the Supervisor's states is mapped onto the closed set of the consumer's outcomes |
| The outcome vocabulary is the consumer's own | supported by an adapter | supported by an adapter | the adapter: the four outcomes of the consumer stay the consumer's, and the Supervisor's states are mapped onto them and not over them |
| The package is pinned, and it imports nothing but the standard library | answered elsewhere | answered elsewhere | the package: the Supervisor is a different thing, and it does not go into the package |

## The blockers

Every row that is incompatible, that needs a profile of its own or that is
not yet proven names a blocker HERE, and a row that names no blocker is
refused by the gate that reads this file.  There is no third kind: a
contract that nobody may promise is named here, and a contract that may
not be broken is named here as a non-goal.

BLOCKERS - the ADR of #18 has to answer these, and a GO that ignores them
is not a GO:

1. **\`chatgpt-use\` cannot be moved under a cgroup Supervisor as it stands.**
   The daemon of a \`--session\` is a descendant of the CLI that started it,
   and the stop of a cgroup reaches it.  The consumer's promise is that the
   daemon outlives the invocation.  MEASURED: the \`daemon\` scenario - the
   group of the invocation is empty, the daemon is a member of the cgroup,
   and the cgroup stop reaches it.
2. **The ownership of the session of \`agent-isolation\` cannot be moved.**
   The scope of the agent's own user manager is the only owner of the tree,
   and a root Supervisor below it is a second manager over one subtree,
   which #5 forbids and which the kernel does NOT refuse.
3. **The stops of both consumers are narrower than a workload stop.**
   \`chatgpt-use\` stops one process and \`agent-isolation\` stops the
   direct child; a deadline of the Supervisor stops the WORKLOAD, and a
   descendant that left the group is reached by it.  The difference is not
   a detail of the API: it is the difference between two answers to the
   same question.
4. **The identity of the Supervisor is not the identity of
   \`agent-isolation\`.**  The ACLs, the Bubblewrap view and the built
   environment are granted to the \`agent\` uid, and the Supervisor's
   workload uid is another one.
5. **The invocation boundary does not exist yet (#15).**  Both consumers
   would have to reach a root Supervisor as unprivileged callers, and
   nobody may promise that before #15 has chosen the channel.
6. **The resource limits of the scope of \`agent-isolation\` belong to the
   manager that owns the scope.**  A root Supervisor may set limits on a
   cgroup of its own, but the limits of the agent's scope are the agent's
   own manager's, and a second authority over them is what this row
   refuses.

EXPLICIT NON-GOALS - the Supervisor will not do these, and the ADR should
say so in the same words:

- it will not own the shared Chrome, the session daemon or the tab of
  \`chatgpt-use\`;
- it will not be a second manager over the cgroup subtree of the agent's
  own user manager;
- it will not read the output of a workload, and it will not be a process
  runner: the capture, the cap and the finalization stay in the library;
- it will not carry the resource limits of the scope of \`agent-isolation\`
  in the first version, and it will not turn the controllers on;
- it will not replace the session scope of \`agent-isolation\` with a
  Supervisor of its own.

## What was measured here, and how to measure it again

The verdicts above that rest on a mechanism of the operating system rest
on these measurements.  They are the measurements of the experiments of this
repository, and they can be repeated on any host that allows them.

| The measurement | What it answers | Where it is |
|---|---|---|
| The descendants stay owned after `setsid()`, the reparenting and the leader's end | the cgroup owns the workload, and the group does not | the `ownership` scenario of #7 |
| The helper that left the group is a member of the cgroup, the group of the invocation is empty, and the cgroup stop reaches the helper | the two stops are two sets of processes, and this is what decides `chatgpt-use` | the `daemon` scenario of #7: `experiments/cgroup_v2/test_experiment.py::test_the_daemon_that_left_the_group_is_reached_by_the_cgroup_and_not_by_the_group` |
| The workload of the SAME uid walks out of the subtree; the workload of ANOTHER uid is refused with `EACCES` | the containment of the Supervisor is a permission boundary of root-owned files, and not a property of a cgroup | the `migration` and `containment` scenarios of #7 |
| The stop is one write, the empty state is read out of the kernel, and the stop is idempotent | the stop of the Supervisor is one write and it is idempotent, and the empty state is read out of the kernel and not out of the exit of a leader | the `kill` scenario of #7 and the host-root experiment of #14 |
| The identity of the child is checked by the HOST, out of `/proc/<pid>/status`, before the gate is opened | the pid of the Supervisor is the host pid | the host-root experiment of #14 |
| The workload of the root Supervisor cannot migrate itself out, and it cannot get root back | the containment of the model of #5 is real and not a promise | the host-root experiment of #14 |

WHAT IS NOT MEASURED HERE: the DURATION of the stop of the Supervisor.  #7
and #14 measured that the stop is one write, that the empty state is read
out of the kernel and that a second stop is safe, and neither of them
measured how long that stop takes.  The bound of the cleanup of the
LIBRARY is measured by the library's own test
(`tests/test_budgets.py`), and the bound of the cleanup of the SUPERVISOR is
a thing the ADR of #18 has to promise and a regression test has to prove.

The `daemon` scenario is the only measurement that this issue added, and
it is here because no other measurement said what the two consumers'
promises needed: that a helper which leaves the process group of the
invocation is still a member of the cgroup of the invocation, and that the
stop of the cgroup reaches it.  #7 measured the two halves of that - the
descendants that stay owned and the stop that reaches the workload - and
this issue needed the two halves in ONE process.

To measure it again:

```sh
uv run pytest experiments/cgroup_v2            # the proofs, including the new scenario
uv run python experiments/cgroup_v2/scenarios.py daemon   # one scenario, one line of JSON
```

The host-root experiment of #14 needs root and a real booted host, and it
SKIPS itself with the reason when the session is not root:

```sh
sudo python3 -m pytest experiments/host_root -v
```

## What this feeds into the ADR of #18

The ADR is `docs/adr/0002-workload-supervisor.md`, and the invocation
boundary it names is `docs/adr/0001-invocation-boundary.md`.

The ADR has to decide these, and this file is the evidence for each of
them:

1. **The unit of ownership is the cgroup, and the consequences of that are
   named.**  A stop reaches the descendants that left the group, and that
   is what makes `chatgpt-use` incompatible with the model as it stands.
   The ADR either accepts the incompatibility and says that `chatgpt-use`
   stays where it is, or it designs a profile whose workload excludes the
   daemon - and the measurement says that a descendant cannot be excluded by
   the Supervisor.
2. **The scope of `agent-isolation` stays with the agent's own user
   manager**, and the ADR says so in the words of the non-goals above.
3. **The invocation boundary of #15 is a prerequisite of any consumer
   migration**, and it is not written yet.
4. **The identity of the workload is a fixed configuration**, and it is
   not the identity of either consumer.
5. **The `not yet proven` rows stay `not yet proven`** until the ADR and
   #15 have answered them; nothing here promotes them.
