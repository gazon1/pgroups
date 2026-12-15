"""The workflows of the compatibility gate: what may reach the shell, and
what may not.

A workflow is a shell script with a few values of the pull request mixed
into it, and the values of the manifest are the content of the pull
request. The invariants here are about the workflows themselves: a value
of the manifest never becomes the code of a shell command, the privileged
suites never run on a runner that is only labelled, and no workflow holds
a second list of the consumers.

The workflows are read as the text they are: the checks below are about
what a workflow SAYS, and the guarantee they carry is about the shell
that a runner executes.
"""

from __future__ import annotations

from pathlib import Path

from release_audit import render
from release_audit.cli import main
from release_audit.manifest import MANIFEST, load

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
COMPATIBILITY = WORKFLOWS / "compatibility.yml"
RELEASE_UPDATE = WORKFLOWS / "release-update.yml"
CI = WORKFLOWS / "ci.yml"

# The workflows of the compatibility system. The workflow of the release
# itself is not one of them: it holds no value of the manifest.
GATE = (COMPATIBILITY, RELEASE_UPDATE, CI)


def _scripts(text: str) -> list[str]:
    """The shell scripts of a workflow, and nothing else."""
    scripts: list[str] = []
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()
        if stripped.startswith("run:"):
            rest = stripped[len("run:") :].strip()
            if rest.startswith(("|", ">")):
                indent = len(line) - len(line.lstrip())
                block: list[str] = []
                index += 1
                while index < len(lines) and (
                    not lines[index].strip()
                    or len(lines[index]) - len(lines[index].lstrip()) > indent
                ):
                    block.append(lines[index])
                    index += 1
                scripts.append(chr(10).join(block))
                continue
            scripts.append(rest)
        index += 1
    return scripts


def _jobs(text: str) -> dict[str, str]:
    """The jobs of a workflow, and the text of each of them."""
    jobs: dict[str, str] = {}
    name = ""
    block: list[str] = []
    for line in text.splitlines():
        if line.startswith("  ") and not line.startswith("    ") and line.rstrip().endswith(":"):
            if name:
                jobs[name] = chr(10).join(block)
            name = line.strip()[:-1]
            block = []
            continue
        if name:
            block.append(line)
    if name:
        jobs[name] = chr(10).join(block)
    return jobs


def test_no_value_of_the_manifest_reaches_the_shell_as_code() -> None:
    """An expression of the workflow is never written into a shell command.

    The name of a consumer comes out of the manifest, and the manifest is
    the content of the pull request: it is passed as an environment
    variable and quoted where it is used, and never as code.
    """
    for path in GATE:
        for script in _scripts(path.read_text(encoding="utf-8")):
            assert "${{" not in script, f"{path.name} writes an expression into the shell"


def test_the_privileged_suites_do_not_run_on_an_unverified_runner() -> None:
    """A runner label does not prove that a host is disposable.

    The privileged suites are run by the infrastructure that provisions a
    disposable host, and not by a workflow that picks a runner by a label.
    """
    text = COMPATIBILITY.read_text(encoding="utf-8")
    assert "self-hosted" not in text
    for script in _scripts(text):
        assert "--force" not in script
        assert "namespaces-host" not in script
        assert "host-root" not in script


def test_the_workflows_do_not_hold_a_second_list_of_the_consumers() -> None:
    """The manifest holds the consumers, and a workflow that lists them
    again is a second truth that drifts."""
    manifest = load(MANIFEST)
    for path in (COMPATIBILITY, RELEASE_UPDATE):
        text = path.read_text(encoding="utf-8")
        for consumer in manifest.consumers:
            assert consumer.name not in text, f"{path.name} names the consumer again"


def test_the_release_update_writes_to_no_repository() -> None:
    """The proposal is printed, and nothing is pushed anywhere."""
    for script in _scripts(RELEASE_UPDATE.read_text(encoding="utf-8")):
        assert "git push" not in script
        assert "gh pr create" not in script
        assert "gh api" not in script


def test_the_proposal_is_checked_against_the_consumer_it_is_for() -> None:
    """The patch must apply to the checkout of the consumer, and the
    checkout must be the checkout it was.
    """
    scripts = _scripts(RELEASE_UPDATE.read_text(encoding="utf-8"))
    said = chr(10).join(scripts)
    assert "git -C consumer apply --check" in said
    assert "git -C consumer status --porcelain" in said


def test_the_generated_documents_are_current() -> None:
    """The generated documents are the ones the manifest says they are."""
    assert main(["--manifest", str(MANIFEST), "render", "--check"]) == 0


def test_the_contract_matrix_carries_the_pins_of_the_manifest() -> None:
    """The pins of the consumers are rendered into the contract matrix,
    out of the manifest and of nothing else."""
    manifest = load(MANIFEST)
    version = render.package_version()
    document = render.CONTRACT_MATRIX.read_text(encoding="utf-8")
    rendered = render.with_pins(document, manifest, version)
    for consumer in manifest.consumers:
        pinned = manifest.pin(consumer)
        assert f"commit `{consumer.commit}`" in rendered
        assert f"the `v{pinned.version}` release" in rendered
    assert rendered == document


def test_the_published_releases_are_verified_by_the_artifact_check() -> None:
    """A release of the snapshot is checked by the check that holds the
    package of the wheel to the package of the manifest, and not by a
    download that is only hashed."""
    jobs = _jobs(COMPATIBILITY.read_text(encoding="utf-8"))
    assert "pinned-release" in jobs
    said = chr(10).join(_scripts(jobs["pinned-release"]))
    assert "verify-artifact" in said
    assert "--expect-version" in said
    assert "--expect-sha256" in said


def test_the_candidate_wheel_is_built_once_and_not_again() -> None:
    """The wheel the consumers are checked against is the wheel that was
    built once, and the job of a consumer builds nothing."""
    text = COMPATIBILITY.read_text(encoding="utf-8")
    assert text.count("uv build --wheel") == 1
    jobs = _jobs(text)
    assert "uv build" not in jobs["consumers"]
    assert "download-artifact" in jobs["consumers"]


def test_the_consumer_is_checked_out_at_the_commit_of_the_manifest() -> None:
    """The checkout of a consumer is made at the commit the manifest
    names, and the commit comes out of the manifest and not out of the
    workflow."""
    jobs = _jobs(COMPATIBILITY.read_text(encoding="utf-8"))
    said = jobs["consumers"]
    assert "release_audit pin --consumer" in said
    assert "--field commit" in said
    assert "ref: ${{ steps.pin.outputs.commit }}" in said


def test_the_check_of_a_consumer_asks_for_the_suite_of_that_consumer() -> None:
    """The suite of the consumer is the one that is asked for, and the
    name of the consumer never reaches the shell as code."""
    said = chr(10).join(_scripts(COMPATIBILITY.read_text(encoding="utf-8")))
    assert '--suite "${CONSUMER}-parity"' in said


def _continue_on_error(job: str) -> str:
    """The expression of the step of a job that may fail without holding
    the gate."""
    for line in job.splitlines():
        stripped = line.strip()
        if stripped.startswith("continue-on-error:"):
            return stripped.split(":", 1)[1].strip()
    raise AssertionError("the job holds no continue-on-error")


def _is_not_a_gate(expression: str, event: str) -> bool:
    """Whether that expression lets that event fail without holding the
    gate of the workflow.

    The expression of a workflow is read here as what it says: a
    comparison of the name of the event, joined by OR. It is not
    evaluated by GitHub and it is not a piece of Python either.
    """
    body = expression.strip()
    if body.startswith("${{") and body.endswith("}}"):
        body = body[3:-2].strip()
    for term in body.split("||"):
        left, _, right = term.strip().partition("==")
        right = right.strip()
        if right.startswith("'") and right.endswith("'"):
            right = right[1:-1]
        if left.strip() != "github.event_name":
            raise AssertionError(f"the expression holds something else: {term!r}")
        if right == event:
            return True
    return False


def test_the_freshness_is_a_gate_of_the_weekly_sweep_and_of_nothing_else() -> None:
    """The drift of the snapshot is a gate of the weekly sweep, and a
    report everywhere else.

    A pull request and a manual run say that the snapshot went stale,
    and they do not hold a gate: the drift of the snapshot is not a
    failure of the commit that is being checked. The weekly sweep is the
    moment the refresh is due, and it is a gate there.
    """
    jobs = _jobs(COMPATIBILITY.read_text(encoding="utf-8"))
    expression = _continue_on_error(jobs["freshness"])
    assert _is_not_a_gate(expression, "pull_request")
    assert _is_not_a_gate(expression, "workflow_dispatch")
    assert _is_not_a_gate(expression, "push")
    assert not _is_not_a_gate(expression, "schedule")


def test_the_freshness_says_what_it_found() -> None:
    """The status of the freshness is never hidden: the check that reads
    the branches of the consumers is the one that prints STALE and
    UNAVAILABLE."""
    jobs = _jobs(COMPATIBILITY.read_text(encoding="utf-8"))
    said = chr(10).join(_scripts(jobs["freshness"]))
    assert "check --freshness" in said


def test_the_release_update_checks_the_parity_suite_before_proposing() -> None:
    """A pin update is proposed only after the candidate passed the
    parity suite of the consumer it is proposed for.

    The proposal is a patch, and a patch for a candidate that was not
    checked is a guess: the suite of the consumer is run against the
    exact candidate wheel before the proposal is made.
    """
    text = RELEASE_UPDATE.read_text(encoding="utf-8")
    assert "release_audit check" in text
    assert text.index("release_audit check") < text.index("release_audit propose-updates")
    said = chr(10).join(_scripts(text))
    assert "--run-suites" in said
    assert '--suite "${CONSUMER}-parity"' in said


def test_the_release_update_checks_the_same_candidate_wheel_it_proposes() -> None:
    """The wheel that is checked is the wheel that is proposed.

    A parity run against one wheel and a proposal for another wheel is
    a proof about something else.
    """
    scripts = chr(10).join(_scripts(RELEASE_UPDATE.read_text(encoding="utf-8")))
    assert scripts.count("uv build --wheel") == 1
    assert "CANDIDATE_WHEEL" in scripts
    assert '--artifact "$CANDIDATE_WHEEL"' in scripts
    assert '--wheel "$CANDIDATE_WHEEL"' in scripts


def test_the_release_update_installs_the_candidate_before_the_parity_gate() -> None:
    """The candidate wheel is installed into the consumer environment
    before the parity suite runs, and the proposal comes after that gate."""
    text = RELEASE_UPDATE.read_text(encoding="utf-8")
    install = "uv pip install --python .venv/bin/python --reinstall"
    check = "release_audit check"
    proposal = "release_audit propose-updates"
    assert install in text
    assert check in text
    assert proposal in text
    assert text.index(install) < text.index(check) < text.index(proposal)


def test_the_release_update_checks_out_the_consumer_at_the_manifest_commit() -> None:
    """The proposal is made against the immutable commit the manifest names."""
    jobs = _jobs(RELEASE_UPDATE.read_text(encoding="utf-8"))
    said = jobs["proposal"]
    assert "release_audit pin --consumer" in said
    assert "--field commit" in said
    assert "ref: ${{ steps.pin.outputs.commit }}" in said


def test_the_release_update_does_not_push_or_open_a_pr() -> None:
    """The workflow proposes a patch; it does not change any repository."""
    scripts = chr(10).join(_scripts(RELEASE_UPDATE.read_text(encoding="utf-8")))
    assert "git push" not in scripts
    assert "gh pr create" not in scripts
    assert "gh api" not in scripts
    assert "gh release" not in scripts


def test_the_release_update_keeps_the_apply_and_clean_checkout_guards() -> None:
    """The patch is still checked for applicability and the checkout stays clean."""
    scripts = chr(10).join(_scripts(RELEASE_UPDATE.read_text(encoding="utf-8")))
    assert "git -C consumer apply --check ../proposal.patch" in scripts
    assert 'test -z "$(git -C consumer status --porcelain)"' in scripts


def test_the_release_update_has_no_continue_on_error() -> None:
    """A failed parity gate must fail the workflow, not be reported away."""
    text = RELEASE_UPDATE.read_text(encoding="utf-8")
    assert "continue-on-error" not in text
