# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## The version policy

- The version is IMMUTABLE. A released version is never changed, and a
  consumer pins a released version: `process-kit==0.1.0`.
- A release never depends on a moving branch. The tag is the source of the
  release, and the package is built from that tag.
- A CHANGE in the public API - a new outcome, a changed field, a changed
  rule - is a MINOR or a MAJOR release, and the changelog says which.
- A change that only fixes a bug, or only rewrites what the docs said, is a
  PATCH.

## [Unreleased]

### Added

- THE ADR OF THE WORKLOAD SUPERVISOR, AND THE ADR OF ITS INVOCATION
  BOUNDARY.  `docs/adr/0002-workload-supervisor.md` is the decision of
  #18: a root Supervisor in a systemd system service with `Delegate=yes`,
  written in Python 3.12 with the standard library only, talking the
  cgroup v2 filesystem interface directly, owning one root-owned cgroup per
  workload below the delegation boundary, launching every workload through
  the fork + private gate + attach + independent verification protocol that
  #14 measured, running it under one fixed unprivileged uid/gid with the
  measured credential drop, and reporting a closed set of states in which an
  unknown is never read as a stop.  It records the evidence it stands on
  (#7, #8, #14, #16, #17) and what that evidence does NOT establish, the
  host matrix, the rejected alternatives, the consumer-by-consumer GO/NO-GO
  and the conditions that are still missing.  `docs/adr/0001-invocation-
  boundary.md` is the decision of #15: the threat model of the unprivileged
  and potentially malicious caller, the four candidates, the three that are
  rejected (transient systemd units with polkit, sudoers, a setuid
  launcher), and the channel that is chosen - a fixed root-owned unit with a
  UNIX domain socket, the peer's uid from `SO_PEERCRED` as the identity, a
  closed set of request fields, a root-owned policy file for everything
  else, in-memory state and no restart policy - and the connection and the
  invocation are two lifecycles, so a disconnect does not destroy the
  record that resolves an ambiguous submit.  Neither ADR is an
  implementation: there is no daemon, no endpoint, no polkit rule, no
  sudoers edit and no setuid helper in this repository, and the two
  consumers are NO-GO in both of them.
- THE COMPATIBILITY SNAPSHOT LIVES IN ONE MACHINE-READABLE FILE.
  `compatibility.toml` holds the facts that cannot be discovered at
  runtime: the identifiers of the consumers, the immutable commits they
  are audited at, the releases they pin, the named suites and the evidence
  level of each. A version, a digest and a pin are DERIVED - from the
  package metadata, from the bytes of the artifact and from the metadata
  of the consumer - and the manifest holds the EXPECTATION of them. THE
  RELEASES ARE MANY: the consumers do not advance together, and each of
  them names the release it pins; every release is downloaded and hashed
  by the check.
  `tools/release_audit` reads the manifest and does four things with it:
  `check` compares the snapshot with the facts and answers PASS, FAIL,
  SKIPPED or UNAVAILABLE for every check, `render` writes
  `docs/release-matrix.md` and the rows of the pins of the contract
  matrix, `verify-artifact` hashes a wheel and compares the digest with
  the one that is expected, and `propose-updates` prints the patch that
  moves a consumer's pin to the candidate - and prints it, and touches
  nothing. The digest it writes is the digest of the PUBLISHED artifact -
  the bytes that the URL of the release serves - and not the digest of a
  local build, which is a pin that no consumer could install; a release
  that is not published yet, and a release that carries other code than
  the candidate, are refused. THE PYPROJECT OF A CONSUMER AND ITS LOCK
  FILE ARE ONE DEPENDENCY SNAPSHOT: the check reads both and holds them
  against each other - two files that name two different artifacts are a
  FAIL, and not a source that is read first and believed - and the
  proposal updates BOTH of them. The lock file is resolved with the
  resolver of the consumer itself, in a copy of the checkout, and the
  result is checked with `uv lock --check` before the patch is printed: a
  lock file that did not come out ends the proposal, and a half updated
  dependency snapshot is not published at all.
- THE COMPATIBILITY MATRIX IS GENERATED, AND THE CI REJECTS A STALE ONE.
  `docs/release-matrix.md` is written out of the manifest, and
  `python -m release_audit render --check` fails with a diff when the
  checked-in document is not the one that is rendered.
- THE CANDIDATE WHEEL IS BUILT ONCE, AND EVERY CONSUMER IS CHECKED
  AGAINST THAT WHEEL. `.github/workflows/compatibility.yml` builds the
  wheel of the branch, installs THAT wheel in the environment of each
  consumer, checks out the consumer at the immutable commit of the
  manifest and runs the consumer's own parity tests against it. The
  every release of the snapshot is verified by its digest, the privileged
  suites are NOT run by that workflow and are reported as UNAVAILABLE -
  with the reason - until a separately verified infrastructure runs them
  on a host that is proven disposable: a runner label proves nothing. A
  value of the manifest never reaches the shell of a workflow as code, and
  the freshness job reports that the default branch of a consumer moved
  beyond the commit it was audited at.

### Changed

- THE COMMITS OF THE CONSUMERS COME OUT OF THE MANIFEST. The pins of the
  contract matrix lived in `tools/contract_matrix/config.py` and in the
  document and in the workflow, and they were written down three times.
  They come out of `compatibility.toml` now: the checker reads them from
  there, the rows of the document are RENDERED out of them, and the
  workflow checks the consumer out at the commit the manifest names.

- THE CHECKER OF THE CONTRACT MATRIX IS A STATIC INVENTORY, AND NOT A
  SIMULATOR OF PYTEST. The checker used to read the configuration of
  pytest of a consumer - the `pytest.ini`, the `tox.ini`, the
  `setup.cfg`, the `pyproject.toml` and the newer `pytest.toml` files -
  and to work out the version of pytest the consumer RUNS out of its lock
  file, so that it could refuse a name that the consumer would not
  collect. That promise was not kept and could not be: a `conftest.py`,
  a plugin, a hook, a decorator, a `testpaths`, a `norecursedirs` and the
  command line of the consumer take part in the collection, and none of
  them is knowable from a static reading of another repository. The
  checker now proves what it CAN prove: that the row of the matrix is well
  formed, that a reference names ONE file and ONE declaration in it, that
  a DECLARATION with that name is in that file at the pinned commit under
  the naming convention of the two repositories, that the contract tests
  of the library are named in the rows of their contracts, that the gap
  lists are the gap lists of the table, and that the references of the
  table and of the differences are not stale. It reads NO configuration
  of pytest, it opens NO lock file, it parses nothing but Python, and it
  runs no code of a consumer. The naming convention of the repository is
  the convention and not a promise: a class with an `__init__` or a
  `__test__ = False` still holds a declaration, and the checker does not
  pretend to know what pytest would do with it. The proving of the
  collection is the work of the CI of the consumers themselves, with their
  own pytest and their own environment, and it is the work of
  `chatgpt-use` #85 and `agent-isolation` #86.
- THE NETWORK OF THE CHECK IS SMALLER. Only the files the matrix NAMES
  are asked for, and no other file of a consumer is fetched at all: no
  configuration file of pytest and no lock file. Every file that is asked
  for must be there, and its absence - a 404, a 410 - is a FAILURE and
  not an answer, because a file that is not there at the pinned commit is
  a name of the map that points at nothing. The rules of the transport
  are the same: the pinned SHA and no other, a permanent answer without a
  second try, a transient answer with a bounded number of tries and the
  `Retry-After` in both of its forms, a network that is not there a skip
  on a developer's machine and a failure in CI, a server that answered and
  stayed down a failure in both, a TLS failure and an error the checker
  does not know always failures, and ONE budget that the two consumers
  share and that no request starts after.

- A SERVER THAT ANSWERED IS NOT A NETWORK THAT IS NOT THERE. The checker
  of the contract matrix turned a 503 that stayed down into a local SKIP,
  next to a network that is not there: the server WAS there and said no,
  and a skip hid an unwell GitHub behind an offline run. A service that
  stayed down is a FAILURE now, locally and in CI, and the offline skip
  is for a network and for nothing else - a name that does not resolve, a
  refused connection, a timeout.

- THE PATH OF A REFERENCE STAYS INSIDE THE TESTS. The path of a reference
  was checked with a prefix, so `tests/../../src/test_fake.py` was a path
  of the tests: the checker proved that a declaration was there and named
  a file that is not one. The path is now read by its SEGMENTS: a `..`,
  an absolute path, a backslash, an empty segment and a character that
  says "this is a URL and not a path" are all refusals, and they are
  refused BEFORE anything is asked of a server. The references of the
  library, of the consumers and of the prose of the document go through
  the same check.

- THE MATRIX IS THE SET OF CONTRACTS THAT WAS CHOSEN. A contract that was
  twice in the table overwrote the first one silently, and a row that was
  added by hand was a contract nobody watches. The contracts of the table
  ARE now the contracts that were chosen: a contract that is twice, a
  contract that was not chosen and a contract that is missing are all
  failures, and the error names the lines and the contract.

- THE REFERENCES OF THE PROSE ARE CHECKED TOO. The differences section
  named the tests of the consumers, and the checker read the names of the
  TABLE only: a name of the prose that was renamed or removed left the CI
  green, and a document that promises its references are fresh did not
  keep the promise. The document is ONE document now: the names of the
  table and the names of the prose are ONE set of names, they are read the
  same way, they are refused the same way before anything is asked of a
  server, and they are asked for of the server the same way. A file that
  is named in two places is asked for ONCE, and every name of it is looked
  for in what came back. The error about a name that is not there says
  WHERE the name stands: the section and the line of the document, the
  consumer, the path and the name.

### Added

- `run_command` - THE CONVENIENCE ENTRY POINT. `run_command(argv, *,
  strategy=..., timeout=..., cwd=..., env=..., stdin=..., inherit_stdin=...,
  streams=..., stdout_cap=.../stderr_cap=.../output_limit=..., pass_fds=...,
  cancelled=...)` builds a `CommandSpec` and a `ProcessPolicy` and delegates
  to `run()`: there is exactly one spawn/supervision/finalization
  implementation, and `run(CommandSpec, ProcessPolicy, ...)` remains the
  advanced API, unchanged. The strategy (and the timeout) stay REQUIRED and
  explicit - no caller silently gets `DirectChildOnly` or
  `OwnedProcessGroup`, and a captured `OwnedProcessGroup` run still needs a
  finite drain grace on the strategy, where drain grace is not conflated
  with the execution timeout or the termination/reap budgets. `argv` is an
  ordered iterable of strings: a bare string and unordered collections
  (sets, mappings) are refused, arguments with spaces, quotes and shell
  metacharacters stay literal data, and there is no `shell=True`. The three
  environment states (`env=None` inherit, `env={}` empty, explicit mapping)
  and the three stdin states (payload, inherited, DEVNULL) are preserved;
  `output_limit` is a shorthand for both stream caps and cannot be mixed
  with the per-stream caps. This is an ADDITIVE change over the immutable
  0.3.0 release: it ships only in a new release, the runtime dependencies
  stay empty and the supported Python/platform range does not expand. No
  `Command`/`BoundCommand` hierarchy, no `bake()`/`bind()`/`with_cwd()`, no
  builder, no shell-string API and no pipeline.
- THE COMPATIBILITY MATRIX OF THE TWO CONSUMERS AGAINST THE WORKLOAD
  SUPERVISOR. `docs/compatibility-matrix.md` maps every contract of the
  contract matrix onto the proposed Supervisor of #5, #14 and #19, with
  a verdict out of six - supported as-is, supported by an adapter, needs a
  separate capability or profile, incompatible (it stays where it is),
  not yet proven, answered elsewhere - and it names, for every row that is
  not supported, the BLOCKER it is or the non-goal it is. The two
  consumers have SEPARATE results: `chatgpt-use` is incompatible with a
  cgroup Supervisor as it stands, because the daemon of a `--session` is a
  descendant of the CLI that started it and a cgroup stop reaches it - the
  new `daemon` scenario of the cgroup experiment MEASURED that - and
  `agent-isolation` keeps its session scope, its narrower per-command
  stop and its identity with the agent's own user manager. The map is a
  MEASUREMENT and a JUDGEMENT about a model that is not written yet: it
  changes no runtime, no consumer and no unit, and it is the evidence the
  ADR of #18 is built on. It is checked by
  `tests/test_compatibility_matrix.py`: the verdicts are closed, no
  contract of the contract matrix is dropped, a row that is not supported
  names a blocker and every blocker is named, and every consumer test the
  map names is a DECLARATION at the pinned commit. The check runs no code
  of a consumer.

- THE NAMESPACE AND SECURITY-LAYER EXPERIMENT, AND IT IS OUTSIDE THE
  PACKAGE. The directory `experiments/namespaces` measures which
  isolation layers can be enabled INDEPENDENTLY around an owned workload:
  the six namespaces the issue names - user, mount, PID, network, IPC and
  UTS - and seccomp beside them. A profile enters exactly the layers it
  names, and the measurement is the INODE of every namespace before and
  after, so a layer enabled behind the caller's back is caught as a second
  changed inode. On an unprivileged host the other namespaces exist only
  inside a user namespace, and the experiment says that is a property of
  THIS host - not a claim that the root Supervisor of #14 needs one. The
  direct and the inside-a-user-namespace answers are measured apart, so a
  host that can create a namespace directly is not described as one that
  needs a user namespace. The
  PID layer is measured through `pid_for_children`, because a PID
  namespace is entered for the CHILDREN of the process that unshared it;
  the host pid and the namespace-local pid are different numbers, and a
  host-side signal is addressed only through a pidfd whose `(pid,starttime)`
  identity is rechecked after the open; the namespace-local pid is never
  signalled. An
  empty network namespace is measured together with the refusal to join
  the host's, because an empty namespace that can be left is not an
  enforced deny policy. A seccomp profile that cannot be installed fails
  CLOSED. The credential drop, the capability removal, the descriptor
  hygiene and `no_new_privs` are the mandatory baseline of #14 and are not
  repeated. Nothing in `src/process_kit` changed, and it still knows
  nothing about namespaces. The measurements, the matrix and the limits
  are in `experiments/namespaces/README.md`. The architectural split
  supported by the evidence is systemd + cgroup v2 for lifecycle, Bubblewrap
  for the per-launch namespace/filesystem sandbox, and libseccomp only for an
  additional per-launch syscall policy that systemd's unit-wide
  `SystemCallFilter=` cannot express. Direct `unshare` remains research-only.
  This experiment is a measurement base for #8, not completion of #8: the
  external host PID producer/consumer inventory, the real agent syscall
  policy, the privileged root-Supervisor integration and the root-Supervisor
  user-namespace model remain unproven. No production default, consumer
  behavior or completed production ADR is declared.

- THE CGROUP V2 EXPERIMENT, AND IT IS OUTSIDE THE PACKAGE. The directory
  `experiments/cgroup_v2` measures what a supervisor can do with a cgroup
  v2 subtree: the ownership of a workload that leaves its session and its
  process group, the window of the attach path and the barrier that closes
  it, the `clone3(CLONE_INTO_CGROUP)` that this kernel ACCEPTS and does not
  do, the whole-workload stop with one write, the boundary that is a
  permission boundary and not a kinship one - a workload of the same uid
  walks out of the subtree and a workload of another uid is refused by
  the kernel - and the subtree that outlives the supervisor. Nothing in
  `src/process_kit` changed: the contract of the package says it knows
  nothing about cgroups, and it still knows nothing about them. The
  measurements, the limits and the bugs the experiment found in itself are
  in `experiments/cgroup_v2/README.md`.

- THE HOST-ROOT EXPERIMENT: A ROOT SUPERVISOR IN A DELEGATED UNIT. The
  directory `experiments/host_root` measures the containment of a root
  supervisor that runs inside a systemd SYSTEM unit with `Delegate=yes`
  over a workload that runs under a dedicated unprivileged host uid and gid:
  the workload cannot migrate itself out of its cgroup (the kernel refuses
  the write with `EACCES`, corroborated from the host side), its descendants
  stay in the cgroup through `setsid(2)`, a change of process group, the
  reparenting to init and the exit of the leader, one write to `cgroup.kill`
  stops the whole workload and the empty state is observed INDEPENDENTLY
  (`cgroup.events: populated 0` and an empty `cgroup.procs`), and a second
  stop is safe. The workload cannot get root back: the setuid-root programs
  of the host are SCANNED and not written down in the source, the FILE
  CAPABILITIES that the issue names next to the set-user-ID bit are read out
  of the xattr of the kernel and measured the same way, and none of them
  raised the effective uid or the effective capability set of the workload.
  The experiment MEASURED the control itself: the same programs, executed
  from the same identity WITHOUT `no_new_privs=1`, DID raise the effective
  uid to `0` and DID give the capabilities of their xattr.  The control is
  what makes the negative result mean something. When the supervisor is
  SIGKILLed, the measurement names the cleanup owner: the manager of the
  unit, systemd, under the `KillMode=control-group` of the unit. Eight
  injected partial failures all failed CLOSED with nothing left behind.
  Every scenario REQUIRES the evidence of the workload: a scenario
  without the report of the workload is FAILED, not OK.  Every reading
  that fails fails CLOSED, and an unknown is never read as an absence.
  The unit of the experiment is a TRANSACTION - it is started, it is
  measured, it is stopped, and the stop is VERIFIED - and a unit whose
  state cannot be confirmed ends the experiment there instead of
  letting the next scenario run on top of it.  The probe of a program
  is bounded by ONE deadline that covers the child and its pipes
  together, and a probe that could not read its evidence whole is not
  a measurement.  The manual drop of the credentials and `setpriv` are
  MEASURED against each other on the host of the run, field by field,
  and the manual drop stays.
  Nothing in `src/process_kit` changed, and the experiment does NOT claim
  that a cgroup isolates two workloads from one another: it is a membership
  and a termination boundary.  The measurements, the host matrix, the
  attack surface and the limits are in `experiments/host_root/README.md`,
  and the history of the review rounds that shaped the experiment is in
  `experiments/host_root/DEVELOPMENT.md`.
- THE CONTRACT MATRIX, FOR THE TWO CONSUMERS. `docs/contract-matrix.md`
  maps every contract of this package to the library's own proof of it and
  to the test in `chatgpt-use` and in `agent-isolation` that checks the same
  promise - and it names the gaps, where a consumer checks nothing about a
  contract yet. Both consumers pin a RELEASED wheel of this package and
  check the library against the mechanics they already run, so a change made
  here reaches a consumer when it is released and the consumer bumps its
  pin, and not before. The map is CHECKED by
  `tests/test_contract_matrix.py`: a library test that was
  renamed, or a consumer test that is not there at the pinned commit, fails
  the suite of this package. The checker is STRICT: a malformed row, a row
  with the wrong number of cells, a wrong header, a reference that is twice
  in one cell, a reference of the wrong consumer, a reference that names a
  FILE and not a test, a cell that carries text around its references, a gap
  list that is not the gap list of the table and a consumer file that answers
  404 or 410 at the pinned commit all FAIL, and a broken row is refused and
  not dropped. A reference names ONE test under the naming convention of the
  two repositories: a function of the module or a method of a class, and
  not a nested function and not a name that only looks like a test. The
  checker proves that the DECLARATION with that name is there, and it does
  not prove that pytest collects it: the collection of a consumer is the
  business of the pytest of the consumer, in the environment of the
  consumer, and the checker reads no configuration of pytest and opens no
  lock file.
  A network that is not there at all is a skip on a developer's own machine
  and a FAILURE in CI, and the two are told apart from a PERMANENT answer
  and from a TEMPORARY one: a 404 and a 410 fail at once, and a 408, a 429
  and a 5xx are tried again a bounded number of times. The `Retry-After`
  header is read in both of its forms - a number of seconds and a date - and
  a wait may not carry the work past the budget of the WHOLE check, which the
  two consumers SHARE. A TLS failure is not a network that is not there and
  is never a skip, and an error the checker does not know is a failure too.
  Only the files the matrix NAMES are asked for, with that one machinery
  and that one budget, and no other file of a consumer is fetched at all:
  no configuration file of pytest and no lock file. Every file that is
  asked for must be there, and its absence is a failure.
  The nine rules of the gate are written out in
  `docs/contract-matrix.md` under "The invariants".
  What the check proves is that a name EXISTS and not that it MEANS what the
  row says, nor that the test runs this library. The map is an INVENTORY of
  the contracts and their proofs, and it is not yet a cross-repository
  compatibility gate: the enforcement across the repositories is the work
  of `chatgpt-use` #85 and `agent-isolation` #86, and this map is the
  inventory they are built on. Nothing in `src/process_kit` changed.

## [0.4.0] - 2026-12-14

### Changed

- Packaging and release workflow updates: pre-publication verification on
  Python 3.12, 3.13, 3.14 and 3.15, immutable release assets, and
  checksum verification of published artifacts.

## [0.3.0] - 2026-12-11

The lifecycle is split out of the runner, the answer about the group is one
of three, and the ownership of a number is not lost by a question that
failed. The public API does not change.

### Changed

- THE FIRST PUBLISHED RELEASE. The package is published from THIS
  repository: a tag, and the wheel and the sdist built from it attached to
  a GitHub Release. The release is immutable - the tag and its assets
  cannot be changed or deleted once it is published - and a consumer pins
  the released asset, never a branch and never a checkout. The name
  `process-kit` on PyPI belongs to another project, so the release is here.
- THE LICENCE TRAVELS WITH THE CODE. The package is cut out of another
  repository, and the wheel ships the notice of the author the code was
  written by: `src/process_kit/LICENSE` is the package's own file, and the
  metadata points at it. The repository's own `LICENSE` is the repository's.
  The two name the same person under two names, and the package's own test
  keeps the licence, the README and the metadata from drifting apart - a
  package that claims a different holder than its licence names is a
  licensing question nobody answered on purpose.
- THE DRAIN READS PIPES, AND ONLY PIPES. The selector the runner built
  carries the pipes of the child AND the writer of the payload, and the
  two are told apart by their kind: a pipe is read, and a writer is
  written to. The writer is taken out of the selector and closed on every
  way out of the wait - before the cleanup, and not by the cleanup - and
  the bounded drain refuses an event that does not belong to a pipe. A
  cleanup that took the writer for a pipe would end in an
  `AttributeError` instead of the answer, and the answer is what the
  caller is waiting for.
- THE REPORT IS PER READER, AND NOT ONLY PER STRATEGY. The limit of
  the LISTING belongs to the reader that does the listing: a reader that
  may trace every process sees what a reader that may not cannot see, so
  the limit of the listing is named only where the listing is not the whole
  truth for THIS process. A report that named it for a reader that sees
  everything would refuse a strategy the host supports.
- THE DIRECT CHILD IS STARTED AS A PLAIN CHILD, and the test says so: it
  inherits the caller's session and the caller's group, exactly as any
  plain child does. The owned group is given a fresh session, and that is
  what makes the group it leads ours to signal.
- A HARD STOP THAT DID NOT GO OUT IS NOT A STOPPED GROUP. The hard stop
  between the two looks at the group is refused when the ownership cannot
  be proved or when the signal is refused, and the two empty looks that
  follow do not take that away: a look is a snapshot, and a member that
  forked while one of them was taken is not in it. So a group whose hard
  stop was refused is not reported as stopped, and the handle comes back
  to the caller - who may stop the group itself.
- The PRECONDITION OF THE CALLING PROCESS IS PART OF THE CONTRACT. The
  process that runs the library must not reap the library's children: a
  neighbour that takes the status of the library's child takes the
  ownership of its number with it, and the group it led may be another
  group's by now. The library neither signals the group id it saved nor
  reports a cleanup that finished, and the handle comes back. It is
  pinned by an integration test with a real neighbour, and sharing one
  process with an arbitrary reaper is not supported.
- The reasoning is written down ONCE. The guarantees and their limits are
  in ADR 0010 and in the README, and the docstring of a function says the
  contract of that function - so a change of the contract does not have to
  be made in half a dozen texts at the same time.

- The HANDLE IS STOPPED BY ONE THREAD AT A TIME. The handle carries a lock
  of its own, and the whole stop - the question about the leader, the
  signal, the wait and the reaping - runs under it, so two threads that
  stop the same handle cannot interleave. The reaping frees the number the
  group is identified by, and a second thread that signalled the group
  after the first one reaped the leader could signal a group that is
  somebody else's by now. A reaper outside the library is a different
  thing, and it stays a precondition of the caller.
- The PROOF OF THE OWNERSHIP AND THE SIGNAL ARE IN THE SAME BREATH.
  The ownership of the group is proved where the signal is sent -
  `waitid(WNOWAIT)` and then the kill, two system calls apart and nothing
  in between - and not somewhere earlier, so that there is nothing between
  the proof and the signal that could take the leader away. The proof does
  not reserve the leader against a reaper of the caller's own, and the
  window it leaves is as small as the operating system allows: the caller
  must not reap the library's children, and that precondition is the
  condition the proof rests on.
- The LOOK at the group is BOUNDED. The members of a group are found by
  walking the listing of `/proc`, and that walk is work: on a host with a
  great many processes it is work that could outlast the window it
  belongs to. The walk is now given the deadline of the phase it serves
  and stops when the deadline is past, and a look that ran out of time is
  `UNKNOWN` - a look that did not finish is NOT a look that found nothing
  running, and neither is a walk that ended late - so the cleanup keeps the
  bound it promises.
- The runner is COMPOSITION, and the lifecycle is its own module. The
  capture - the pipes, the payload, the byte cap and the bounded drain -
  lives in `process_kit.capture`, and the ONE lifecycle - the stop, the
  drain, the settling of the group, the reaping of the leader and the
  finalization - lives in `process_kit.lifecycle`. The backend answers the
  questions about the operating system and the lifecycle decides what they
  mean, so every one of those questions has ONE implementation: the runner
  used to carry a second copy of the ownership check, the exit check and
  the group kill.
- The answer about the group is ONE OF THREE. The group is `EMPTY` when
  every member was looked for and none of them runs, `ALIVE` when a
  member that runs was found, and `UNKNOWN` when the members could not be
  looked for, or one of them could not be read. An entry that could not be
  read is a member that could not be ruled out, and it is not a proof that
  the group is empty: so `UNKNOWN` is never reported as a stopped group,
  the handle comes back to the caller, and the leader stays unreaped. A
  member that runs beats the doubt about the entries that could not be
  read, and a process that went away by the time its entry was read is not
  a survivor.
- A QUESTION THAT FAILED IS NOT A LOST OWNERSHIP. `ECHILD` means somebody
  else reaped the child: the ownership of its number is lost with it, and
  nothing may be signalled any more. A question that failed means the
  library cannot ask about the child at this moment: the ownership is
  UNPROVEN rather than lost, nothing is signalled on a guess, and the
  handle may be asked again - the question may be answered then. The two
  are kept apart, and neither of them is read as a group that was stopped.
- The handle is asked in its OWN STATES, and the states are what two calls
  agree on: one closed set - a child that runs, a leader that runs, a group
  that outlived its leader, an ownership that is unproven, a thing the
  library reaped, and the two ways of losing the ownership - and not a set
  of flags that may contradict each other. A handle whose ownership was
  lost is never signalled again, and a handle whose ownership is unproven
  is not frozen as though it were lost.
- The cleanup has ONE DEADLINE. The stages do not each carry a window of
  their own that they may spend on top of the others: the phase has one
  monotonic deadline, every stage inside it is given what is LEFT of it,
  and the cleanup cannot take longer than the bound the package documents.
- A LISTING THAT IS NOT THE WHOLE TRUTH IS NOT AN EMPTY GROUP. On a host
  whose `/proc` mount hides the processes of the other users (`hidepid`),
  a member of the group that changed its credentials is not an entry that
  could not be READ - it is an entry that is NOT THERE, and the walk finds
  nothing because the member was never in the listing. The host says so in
  the options of the mount, and the library reads them: the answer is then
  `UNKNOWN`, the handle comes back, and nobody is told that a group nobody
  could look at was stopped. On such a host the group strategy hands the
  handle back on every run, and `capabilities()` says so before the run.
- THE READER IS ASKED ABOUT, AND NOT BY ITS UID. The kernel hides the
  other users' processes from a reader that may not TRACE them, so the
  capabilities of the process are read - a root inside a user namespace may
  not trace anything outside it - and a reader that may trace sees every
  process whatever `hidepid` says. The capability counts only in the
  INITIAL user namespace: a capability of a namespace of the caller's own
  reaches the processes of that namespace and not the ones of the host.
  And a mount table that cannot be read is not a proof of anything: the
  listing is reported as incomplete there too, because the answer the
  library may not give is the answer that says the group is empty.

## [0.2.0] - 2026-12-08

The platform backend, the capability report and the one finalization path
(issues #95 and #96). The public API grows: `capabilities` and
`Capabilities` are new. The library is SYNCHRONOUS and the standard
library and nothing else, and the ownership boundary of an invocation is a
POSIX PROCESS GROUP - not a cgroup (ADR 0010).

### Added

- `run(..., inherit_stdin=True)` - the third state of the child's stdin. A
  payload is written to the child, an inherited stdin is the CALLER's own,
  and neither gives it the empty device. A consumer whose child inherits the
  caller's stdin cannot be ported onto a library that knows only the two
  other states, and the port must not change what the command may read.
- `process_kit.backend` - the platform backend, behind one narrow module:
  the spawn options a strategy needs, the signals it may send, the way a
  group is stopped, and the questions that have to be asked of a leader
  without reaping it. The runner asks the backend questions and does not
  call the operating system itself, so a second platform is a second module
  and not a second runner.
- `capabilities(strategy)` and `Capabilities` - what the backend on this host
  does for a strategy, and what it cannot do: the mechanism it uses, whether
  it signals the process group, and the limits it has - a descendant that
  leaves the group on its own is not stopped, a group kill reaches at least
  one member and not every one - and a group that still holds a member that
  runs comes back to the caller - and the direct-child strategy signals one
  process and is not waited for.
- `UnsupportedHost` - the host is in a mode the library cannot support, and
  the run is REFUSED in it instead of made on a guess. A process that set
  `SIGCHLD` to `SIG_IGN` has its children reaped by the kernel: the leader
  is not waitable, its exit status cannot be taken, and the ownership of the
  group cannot be proved - so a group kill could land on a stranger's
  processes. The refusal comes before the child is started, and it says why.
  `SA_NOCLDWAIT` is the same thing set from C, and Python cannot see it: it
  is a documented limit and not a checked one - a PRECONDITION of the
  calling process, which the library does not pretend to have checked.
- `process_kit.budgets` - the windows the runner spends on its own - the
  termination window, the reap window, the tail window and the settle
  window - in ONE place, and the BOUND they add up to. The bound is a
  number the library computes and a test checks on a real child that
  ignores SIGTERM, so the cleanup of a run is never open ended. The windows
  are the runner's own and are not part of the public contract: a caller
  names the deadline and the drain grace it already had, and the cleanup it
  gets is the cleanup the library promises.
- `LeftRunning.stands_for_group` - which of the two the handle is. A handle
  that stands for the GROUP is what is left of an invocation whose leader
  has ended while the members of its group are still there; a handle that
  stands for a CHILD is a child that is still running. The two are different
  facts about what the caller owns, and the caller asks this one.

### Changed

- The report says what the strategy DOES and not what it achieves: the
  boolean is `signals_process_group` now, because a group signal reaches
  the members that are still IN the group and promises nothing about the
  descendants that walked out of it.
- The direct child is ASKED once and never waited for: the deadline ends
  the waiting, and nothing after it adds a second - not even a small one. A
  window that small is still a change to the timing contract, and the
  contract is the consumers'. A child that is still there when the answer
  comes is handed back, and the caller ends it.
- The handle to a child that refused the signal is CLOSED. `LeftRunning`
  holds the process and the ownership of the group and does NOT hand them
  out: there is no public `process` and no public `owns_group`. A consumer
  that got the process could signal it, wait for it, poll it and reap it -
  four ways to take the ownership away from the library and to disagree with
  it about what the invocation owns. The one operation the handle has is
  `stop_left_running`, and the one thing it says is the child's own number.
- The termination grace is the RUNNER's window and not a parameter of a
  command: it is a stage of the cleanup, and the runner keeps it. The one
  window a caller names is the drain grace, because that one changes what
  the caller SEES.
- There is NO cgroup, no namespace and no service manager. The boundary of
  an invocation is the process group it created, and the group is
  identified by the leader's own number - so a supervisor that is killed
  leaves nothing behind but its children, and no directory for a later run
  to guess about. A group is not a tree: a descendant that leaves the group
  is not stopped, and the report says so.
- The owned group is asked to END before it is killed: the stop is a bounded
  graceful escalation (SIGTERM, the grace, SIGKILL) and not a single hard
  kill, so a child that can shut itself down cleanly is allowed to. The
  ownership of the group is PROVED AGAIN before the kill: the grace is a
  delay, and a leader that somebody else reaped in the meantime has a
  number that may be somebody else's now.
- The stop of the GROUP is answered on its own, and the end of the LEADER is
  never read as the end of the group. A group kill that the operating system
  refused leaves the group where it was, and the run hands the group back
  with its leader unreaped: the number of that leader is what the group is
  identified by, and the caller may still have to stop it.
- ONE finalization path: a normal exit, a timeout, a cancellation, a byte
  cap that reached the child, a pipe that failed under the reader, a capture
  that never finished and a CONTEXT EXIT - an exception on the way out - all
  end in the same place, and they end in the same order - the child is
  stopped the way the strategy promised, the pipes are given their bounded
  window, the group that outlived the child is settled, and the leader is
  reaped last. The stops are idempotent: a stop that finds nothing to stop
  is not a failure. A context exit is one of the endings and not a way
  around them: the error that broke the run is the one that travels, and a
  failure of the cleanup is reported beside it and never over it.

### Fixed

- `ECHILD` is TWO facts, and the library kept them apart: the child is
  gone - the kernel has no such child to wait for - AND the ownership of
  its number is lost with it. A lost ownership is never read as a child
  that is still running, and it is never read as a group that was stopped:
  the group is asked about apart, and a group that cannot be reached is not
  called stopped. A run that loses the ownership says so in an error that
  names the reason, and the handle of the group comes back with it.
- A group kill that SUCCEEDED is not a group that is EMPTY. The operating
  system says the signal was delivered - to at least one member the caller
  may signal - and it says nothing about a member that changed its
  credentials and refused it. The end of the leader said nothing about the
  group either, so the run reported a finished cleanup while a member of the
  group was still working, and nobody held the handle to it. The group is
  now asked about apart, after the leader is gone: the members of a group
  are the processes whose group is that number, and the ones that are still
  running are found in `/proc`. A group that still holds a member that runs
  is not a stopped group - the handle comes back, the leader stays unreaped,
  and `stop_left_running` does not report a stopped group while the group is
  still there. A member that only waits to be reaped is dead and is not a
  survivor, and a member this process may not SEE - another user, on a host
  with `hidepid` - cannot be found: that is a limit of the report and not a
  checked one.
- The look of the group is a SNAPSHOT, and a snapshot can MISS a member: the
  members are read out of `/proc`, and a member that forks while the read is
  made leaves a child the read cannot see - a new pid lands in the middle of
  the range, and the walk has already passed it. So the group that looked
  empty is asked about AGAIN, and only two looks in a row that find nothing
  running make the group empty. A member that forked between the two looks
  is found by the second one, and the group comes back with the handle
  instead of being reported as stopped. The two looks are separated by a
  HARD STOP - it goes out while the ownership can still be proved, and it
  goes out ONCE - and that is what catches the child that neither look
  could see. The look is still a look and not a proof: a member that forks
  after that stop can still leave a child the last look cannot see. A
  process group is not a containment mechanism, and the promise is the
  narrow honest one - the group is not left behind on purpose, and a group
  that could not be stopped comes back with its handle.
- The group that outlived a SUCCESSFUL run is settled now. The capture
  finished and the child exited on its own, and the group was left alone: a
  descendant that closed the pipes it inherited and went on working
  outlived the run that started it, and nobody held the handle to it. The
  owned group is settled after the capture on EVERY ending - the deadline,
  the capture that did not finish, and the successful exit - and a group
  that could not be stopped comes back with its handle and its leader
  unreaped.
- A handle that the SECOND stop made STALE is dropped. The handle comes back
  when the first attempt to stop the group did not reach it, and the second
  attempt - the hard one that settles the capture that did not finish - may
  reach it: then the group is stopped, and a handle about a group that is
  already stopped is not the caller's to stop. The handle is dropped and the
  leader is reaped, so a stopped run does not leave a zombie behind for the
  caller to clean up.
- A cleanup that FAILED now makes a LAST ATTEMPT at the group the
  invocation owns: the group is asked to end once more - hard, and while
  the leader is still ours - because a leader that is gone is not a group
  that is gone, and the descendants of an owned group stay in it after the
  leader left it. A group that could not be reached comes back with the
  error, and the leader stays UNREAPED: its number is what the group is
  identified by, and a group that outlives the run is a group nobody owns.
  The error that broke the run is still the error that travels.
- The leader is reaped when the CLEANUP ITSELF failed: a child that is gone
  and not reaped stays behind as a zombie, and a cleanup that stumbled is not
  a reason to leave one behind.
- The terminate grace is the GROUP's window and not the leader's. The
  escalation waited for the LEADER to end, and a leader that ends the
  moment it is asked ended the wait: a descendant that was shutting
  itself down cleanly was killed in the same breath, and a descendant that
  outlived a leader which had already exited got no grace at all. The whole
  window now passes, whatever the leader does - the descendant is what the
  grace is for. The ownership is still proved before every signal, and the
  leader is still not reaped before the kill.
- The group that is settled a second time - after a capture that did not
  finish - is no longer asked to end again: the first contact already gave
  it the grace, and the second one is the hard stop, so the cleanup budget
  is not spent twice.
- The answer of the group kill was LOST, and a leader that ended was read as
  a group that ended. The stop of the group is what says whether the group
  may be left alone: a group that could not be stopped is handed back, with
  its leader unreaped, and `stop_left_running` does not report a stopped
  group while the group is still there - whatever happened to the leader.
  The end of the leader and the stop of the group are two facts, and they are
  asked apart all the way to the caller.
- `ECHILD` is not a proof of anything. "The child ended and we know it" and
  "we cannot ask about the child any more" are two different facts, and the
  second one - somebody else reaped the child - is not a successful cleanup:
  the ownership of the group is lost with the leader, the group is not
  reached for (its number may be somebody else's by now), and the handle
  comes back to the caller. `stop_left_running` answers `False` for such a
  handle: the library cannot prove that the group is stopped, and it does
  not say that it is.
- A child that died on its own is not signalled again, and the stop of the
  direct child goes through `os.kill` and not through `Popen.kill()`: the
  poll that `Popen.kill()` does first would REAP the leader, and a reaped
  number may be handed to somebody else.
- The two ways of losing the ownership are pinned by REAL processes now. A
  host that set `SIGCHLD` to `SIG_IGN` is refused BEFORE the child is
  started - and the test proves it with a marker file the child would have
  written, so a refusal that came after the spawn would fail it. A host
  that inherited `SA_NOCLDWAIT`, the same thing set from C, is NOT refused:
  the library cannot see the flag, and the test says what happens instead.
  The ownership is lost with the leader, the group is not reached for (its
  number may be somebody else's by now), the run says the status was taken
  by another reaper, and the handle of the group comes back with the error.

## [0.1.0] - 2026-12-07

The first release: the neutral API two consumers agreed on, and the contract
suite that proves it.

### Added

- `CommandSpec` - the identity of a command: argv, cwd, environment, passed
  descriptors. `env=None` (inherit) and `env={}` (intentionally empty) are
  different commands.
- `ProcessPolicy` with `OwnedProcessGroup` and `DirectChildOnly` - the two
  termination strategies, closed, and neither with a default. The deadline is
  a finite positive number of seconds or `None`; the caps are bytes applied
  while the pipe is read, or `None` for no cap.
- `run` - the one entry point: it creates the child and owns its lifecycle.
- `RawResult` and the closed outcome vocabulary: `Exited`, `TimedOut`,
  `Cancelled`, `Capped`, `CaptureFailed`, `IncompleteCapture` and
  `SpawnFailed`, with the spawn failure saying whether the executable was
  missing, refused, or the operating system refused some other way. A missing
  working directory is not a missing command, and the spawn failure says so.
- The child is owned from the moment it starts: every way out of the runner
  stops it the way the strategy promised, and an exception is passed on to the
  caller instead of being swallowed into a result.
- A pipe that failed under the reader stops the child and is `CaptureFailed` -
  it is not a cap, and it is not a hang either.
- The order of the answers in the wait loop: the cancel flag is asked first
  and wins over the deadline and over an exit noticed in the same breath,
  and the deadline wins over an exit the runner noticed after the budget
  was gone. A run that used up its budget is a timeout, and it carries no
  exit status.
- A child that REFUSED the signal is handed back instead of being lost:
  `RawResult.left_running` carries the CHILD ITSELF and whether the group it
  leads belongs to this invocation, and `stop_left_running` stops it - the
  group only when this invocation created it - and reaps it. A run whose
  child refused the signal stopped nothing, and `stopped` says so. The
  handle is the process and not a number that names it, so a child that
  died on its own is never signalled again, and `stop_left_running` says
  whether the child is really gone.
- The wait loop asks the cancel flag and the deadline BEFORE it polls the
  child: `poll()` reaps the child, and a reaped child's number may be handed
  to somebody else, so the signal goes out while the child is still ours.
- The leader is NOT reaped until the cleanup is done, and the ownership of
  the group is PROVED before the signal goes out: the leader has to be
  waitable as our child, and a leader we cannot ask about is left alone
  rather than reached for. There is no fallback to the poll, which reaps -
  the package supports Linux only.
- The deadline bounds the CHILD, and the CAPTURE has a window of its own: a
  child that ends on its own may leave a descendant holding the pipe, and
  the readers are given the strategy's drain grace to reach EOF. The answer
  may come after the deadline, by that much and by no more - the wording
  now says what the runner does.
- The leader is NOT reaped until the cleanup is done: the exit is noticed
  without reaping it (`waitid` with `WNOWAIT`), and the group is stopped
  while the leader - a zombie that keeps its pid - is still ours. A group
  kill sent after the reap could land on a stranger's group.
- An exception does not lose the child: the error that propagates is the one
  that broke the run, a child that refused the signal travels with it
  (`left_running_of`), and a failure of the cleanup is reported beside the
  original error instead of over it.
- The payload is written in chunks, and the runner comes back to the loop
  between them: the deadline and the cancel flag are limits on the RUN, and
  a run that used up its budget has to be able to end while the payload is
  still in flight.
- The package ships the MIT licence and the copyright holder of the
  repository it is developed in, unchanged, until its own repository and
  its own owner are confirmed.
- `CommandSpec` refuses an UNORDERED collection of arguments or descriptors:
  the order of the arguments is the command line, and a set has none.
- A question that a signal interrupted is asked AGAIN, in a LOOP and not in
  a recursion: a process that takes signal after signal must not turn the
  cleanup into a `RecursionError`. Every other failure of the question is
  still a failure to answer, and it is still passed on to the caller.
- The exit status is taken from the operating system with `waitpid`, and
  not with `Popen.wait()` or `Popen.poll()`: when the child has been reaped
  by somebody else, CPython turns the `ECHILD` into the status 0, so a
  command that failed could be reported as a command that succeeded. A run
  that cannot know the status raises `ChildProcessError` instead of
  reporting a status that was made up, and the runner never reports a zero
  it did not get.
