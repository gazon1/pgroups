"""The command line: check, render, verify-artifact and propose-updates.

THE FOUR COMMANDS ARE THE FOUR JOBS: the check answers what the snapshot
holds and whether it is still true, the render writes the document out of
the manifest, the verify-artifact hashes an artifact, and the proposal
prints the pin update a reviewed change may carry.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from release_audit import artifact as artifact_module
from release_audit import consumers as consumer_module
from release_audit import propose as propose_module
from release_audit import render as render_module
from release_audit import report as report_module
from release_audit.manifest import ROOT, Manifest, ManifestError, load
from release_audit.report import FAIL, PASS, SKIPPED, STALE, UNAVAILABLE, Result


def _manifest(path: str | None) -> Manifest:
    return load(Path(path) if path else None)


def _checkouts(values: list[str]) -> dict[str, Path]:
    found = {}
    for value in values:
        name, _, path = value.partition("=")
        if not name or not path:
            raise SystemExit(f"a checkout is NAME=PATH, and not {value}")
        found[name] = Path(path)
    return found


def _name(path: Path) -> str:
    """The name of a path, as the reader of a diff wants to see it."""
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def _run(command: tuple[str, ...], cwd: Path, timeout: float) -> tuple[int, str]:
    """The suite, run in the environment it belongs to."""
    try:
        finished = subprocess.run(
            list(command),
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return 127, f"{command[0]} is not there"
    except subprocess.TimeoutExpired:
        return 124, f"the suite did not finish in {timeout} seconds"
    return finished.returncode, (finished.stdout + finished.stderr)[-4000:]


def _suite_result(
    suite,
    checkout: Path,
    run: bool,
    timeout: float,
    required: bool | None = None,
    selected: bool = False,
) -> Result:
    """One suite, and the answer it gives."""
    must_pass = suite.required if required is None else required
    missing = consumer_module.missing_paths(checkout, suite.paths)
    if missing:
        return Result(
            name=suite.name,
            evidence=suite.evidence,
            status=UNAVAILABLE,
            detail=f"the suite is not there: {', '.join(missing)}",
            required=must_pass,
        )
    if not run:
        return Result(
            name=suite.name,
            evidence=suite.evidence,
            status=SKIPPED,
            detail="the suite was not asked to run",
            # A suite that was ASKED FOR and did not run is a check that
            # did not happen: it keeps the gate from being green. A suite
            # that was not asked for is simply not part of this run.
            required=must_pass if selected else False,
        )
    code, output = _run(suite.command, checkout, timeout)
    if code == 0:
        return Result(
            name=suite.name, evidence=suite.evidence, status=PASS, detail="the suite passed"
        )
    return Result(
        name=suite.name,
        evidence=suite.evidence,
        status=FAIL,
        detail=f"the suite failed ({code})\n{output.strip()}",
    )


def command_check(args: argparse.Namespace) -> int:
    """The check: the manifest, the artifact, the consumers and the drift."""
    results: list[Result] = []
    try:
        manifest = _manifest(args.manifest)
    except ManifestError as error:
        print(f"FAIL  manifest  {error}")
        return 1
    results.append(
        Result(
            name="the manifest",
            evidence="manifest",
            status=PASS,
            detail=f"{len(manifest.consumers)} consumers and {len(manifest.suites)} suites",
        )
    )
    if args.artifact:
        try:
            built = artifact_module.describe(Path(args.artifact))
        except artifact_module.ArtifactError as error:
            results.append(
                Result(
                    name="the candidate artifact",
                    evidence="artifact",
                    status=FAIL,
                    detail=str(error),
                )
            )
            wrong = True
        else:
            if built.name != manifest.package:
                results.append(
                    Result(
                        name="the candidate artifact",
                        evidence="artifact",
                        status=FAIL,
                        detail=(
                            f"the artifact is {built.name} and the package of the "
                            f"snapshot is {manifest.package}"
                        ),
                    )
                )
                wrong = True
            else:
                results.append(
                    Result(
                        name="the candidate artifact",
                        evidence="artifact",
                        status=PASS,
                        detail=built.describe(),
                    )
                )
                wrong = False
        if wrong:
            # The artifact is not the artifact of this package: the wheel the
            # consumers would install says nothing about the library of this
            # repository, and no check below may be read as a proof of it.
            print(report_module.format_results(results))
            print("the candidate artifact is not the artifact of this package")
            return 1
    checkouts = _checkouts(args.consumer)
    wanted = set(args.suite)
    known = {suite.name for suite in manifest.suites}
    unknown = [name for name in args.suite if name not in known]
    if unknown:
        # A suite that the manifest does not hold would run nothing at all,
        # and a check that ran nothing is not a check that passed.
        print(f"FAIL  suites  there is no suite named {', '.join(unknown)}")
        print(f"        the suites of the manifest are {', '.join(sorted(known))}")
        return 1
    for consumer in manifest.consumers:
        checkout = checkouts.get(consumer.name)
        if checkout is None:
            results.append(
                Result(
                    name=f"the pin of {consumer.name}",
                    evidence="consumer",
                    status=SKIPPED,
                    detail="the consumer was not checked out here",
                    required=False,
                )
            )
            for suite in manifest.suites_of(consumer.name):
                if suite.name not in wanted:
                    continue
                # The suite was ASKED FOR and the checkout it needs was not
                # given: the evidence is missing, and missing evidence is
                # never a green answer.
                results.append(
                    Result(
                        name=suite.name,
                        evidence=suite.evidence,
                        status=UNAVAILABLE,
                        detail=f"the checkout of {consumer.name} was not passed",
                        required=suite.required,
                    )
                )
            continue
        disagree = False
        try:
            pin = consumer_module.derive_pin(checkout, manifest.package)
        except consumer_module.ConsumerError as error:
            pin = None
            disagree = True
            results.append(
                Result(
                    name=f"the pin of {consumer.name}",
                    evidence="consumer",
                    status=FAIL,
                    detail=str(error),
                )
            )
        if pin is None:
            if not disagree:
                results.append(
                    Result(
                        name=f"the pin of {consumer.name}",
                        evidence="consumer",
                        status=FAIL,
                        detail=f"{checkout} holds no pin of {manifest.package}",
                    )
                )
        else:
            expected = manifest.pin(consumer)
            found = (pin.version, pin.url, pin.sha256)
            if (expected.version, expected.url, expected.sha256) == found:
                results.append(
                    Result(
                        name=f"the pin of {consumer.name}",
                        evidence="consumer",
                        status=PASS,
                        detail=pin.describe(),
                    )
                )
            else:
                results.append(
                    Result(
                        name=f"the pin of {consumer.name}",
                        evidence="consumer",
                        status=FAIL,
                        detail=(
                            f"the manifest says {expected.version} "
                            f"{expected.sha256} and the metadata says "
                            f"{pin.version} {pin.sha256}"
                        ),
                    )
                )
        for suite in manifest.suites_of(consumer.name):
            if wanted and suite.name not in wanted:
                continue
            results.append(
                _suite_result(
                    suite,
                    checkout,
                    args.run_suites,
                    args.timeout,
                    selected=suite.name in wanted,
                )
            )
    for suite in manifest.suites:
        if suite.consumer is not None:
            continue
        if wanted and suite.name not in wanted:
            continue
        if suite.status != "required":
            if args.force:
                results.append(
                    _suite_result(suite, ROOT, args.run_suites, args.timeout, required=True)
                )
                continue
            results.append(
                Result(
                    name=suite.name,
                    evidence=suite.evidence,
                    status=UNAVAILABLE if suite.status == "unavailable" else SKIPPED,
                    detail=suite.reason,
                    required=False,
                )
            )
            continue
        results.append(
            _suite_result(
                suite,
                ROOT,
                args.run_suites,
                args.timeout,
                selected=suite.name in wanted,
            )
        )
    if args.freshness:
        for consumer in manifest.consumers:
            head = consumer_module.branch_head(consumer.repository, consumer.default_branch)
            if head is None:
                results.append(
                    Result(
                        name=f"the freshness of {consumer.name}",
                        evidence="consumer",
                        status=UNAVAILABLE,
                        detail="the branch of the consumer could not be read",
                    )
                )
            elif head == consumer.commit:
                results.append(
                    Result(
                        name=f"the freshness of {consumer.name}",
                        evidence="consumer",
                        status=PASS,
                        detail=f"the default branch is still {consumer.commit}",
                    )
                )
            else:
                results.append(
                    Result(
                        name=f"the freshness of {consumer.name}",
                        evidence="consumer",
                        status=STALE,
                        detail=(
                            f"the default branch is {head} and the snapshot is "
                            f"audited at {consumer.commit}: the snapshot needs refreshing"
                        ),
                    )
                )
    print(report_module.format_results(results))
    blocking = [result for result in results if result.blocking]
    if blocking:
        print(f"{len(blocking)} checks are not green")
        return 1
    return 0


def command_render(args: argparse.Namespace) -> int:
    """The render: the document out of the manifest, and the staleness."""
    try:
        manifest = _manifest(args.manifest)
        version = render_module.package_version()
    except (ManifestError, ValueError) as error:
        print(f"FAIL  manifest  {error}")
        return 1
    matrix = render_module.matrix_text(manifest, version)
    contract_path = render_module.CONTRACT_MATRIX
    contract = contract_path.read_text(encoding="utf-8")
    try:
        contract_new = render_module.with_pins(contract, manifest, version)
    except ValueError as error:
        # A document whose table of the pins is broken cannot be rendered,
        # and the render says so instead of guessing where the rows go.
        print(f"FAIL  document  {error}")
        return 1
    if args.check:
        stale = []
        matrix_found = render_module.MATRIX.read_text(encoding="utf-8")
        if matrix_found != matrix:
            stale.append(render_module.diff(matrix_found, matrix, _name(render_module.MATRIX)))
        if contract != contract_new:
            stale.append(render_module.diff(contract, contract_new, _name(contract_path)))
        if stale:
            print("the generated documents are STALE: run python -m release_audit render")
            for text in stale:
                print(text)
            return 1
        print("the generated documents are current")
        return 0
    render_module.MATRIX.write_text(matrix, encoding="utf-8")
    contract_path.write_text(contract_new, encoding="utf-8")
    print(f"wrote {_name(render_module.MATRIX)} and the pins of the contract matrix")
    return 0


def command_verify_artifact(args: argparse.Namespace) -> int:
    """The artifact: its package, its version and its digest.

    THE PACKAGE OF THE ARTIFACT IS THE PACKAGE OF THE SNAPSHOT: a wheel
    of another package carries a version and a digest that are correct for
    that other package, and the manifest holds the expectation of the
    package of THIS one. The name is read out of the wheel and compared
    with the manifest before anything else is said about it.
    """
    try:
        built = artifact_module.describe(Path(args.wheel))
    except artifact_module.ArtifactError as error:
        print(f"FAIL  artifact  {error}")
        return 1
    try:
        manifest = _manifest(args.manifest)
    except ManifestError as error:
        print(f"FAIL  manifest  {error}")
        return 1
    if built.name != manifest.package:
        print(f"FAIL  artifact  the artifact is {built.name} and not {manifest.package}")
        return 1
    print(built.describe())
    found = artifact_module.differences(built, args.expect_version, args.expect_sha256)
    if found:
        for text in found:
            print(f"FAIL  artifact  {text}")
        return 1
    print("PASS  artifact  the artifact is the one that was expected")
    return 0


def command_propose(args: argparse.Namespace) -> int:
    """The proposal: the pin update, printed and not pushed."""
    try:
        manifest = _manifest(args.manifest)
        manifest.consumer(args.consumer)
        text = propose_module.propose(
            manifest,
            args.consumer,
            Path(args.wheel),
            Path(args.checkout) if args.checkout else None,
        )
    except (
        ManifestError,
        propose_module.ProposalError,
        artifact_module.ArtifactError,
        consumer_module.ConsumerError,
    ) as error:
        print(f"FAIL  proposal  {error}")
        return 1
    print(text)
    return 0


def command_pin(args: argparse.Namespace) -> int:
    """The pin of a consumer, printed for the workflow to check out."""
    try:
        manifest = _manifest(args.manifest)
        consumer = manifest.consumer(args.consumer)
    except ManifestError as error:
        print(f"FAIL  manifest  {error}")
        return 1
    values = {
        "name": consumer.name,
        "repository": consumer.repository,
        "commit": consumer.commit,
        "default_branch": consumer.default_branch,
    }
    print(values[args.field])
    return 0


def command_list(args: argparse.Namespace) -> int:
    """The names of the consumers, of the suites or of the releases, as
    JSON for a workflow, or one name per line for a shell."""
    try:
        manifest = _manifest(args.manifest)
    except ManifestError as error:
        print(f"FAIL  manifest  {error}")
        return 1
    if args.what == "consumers":
        names = [consumer.name for consumer in manifest.consumers]
    elif args.what == "suites":
        names = [suite.name for suite in manifest.suites]
    else:
        names = [release.version for release in manifest.releases]
    if args.lines:
        for name in names:
            print(name)
    else:
        print(json.dumps(names))
    return 0


def command_release(args: argparse.Namespace) -> int:
    """A release of the snapshot: its version, its artifact and its digest.

    The release of this repository is the one whose version is the version
    of the package metadata, and another one is named with --version.
    """
    try:
        manifest = _manifest(args.manifest)
        if args.version:
            release = manifest.release(args.version)
        else:
            release = manifest.release(render_module.package_version())
    except ManifestError as error:
        print(f"FAIL  manifest  {error}")
        return 1
    values = {
        "version": release.version,
        "url": release.url,
        "sha256": release.sha256,
    }
    if args.field not in values:
        print(f"FAIL  manifest  the field is not one of {sorted(values)}")
        return 1
    print(values[args.field])
    return 0


def build_parser() -> argparse.ArgumentParser:
    """The command line of the release audit."""
    parser = argparse.ArgumentParser(prog="release-audit", description=__doc__)
    parser.add_argument("--manifest", default=None, help="the manifest to read")
    commands = parser.add_subparsers(dest="command", required=True)

    check = commands.add_parser("check", help="check the snapshot against the facts")
    check.add_argument("--artifact", help="the candidate wheel")
    check.add_argument(
        "--consumer",
        action="append",
        default=[],
        metavar="NAME=PATH",
        help="the checkout of a consumer",
    )
    check.add_argument("--run-suites", action="store_true", help="run the suites")
    check.add_argument(
        "--suite",
        action="append",
        default=[],
        metavar="NAME",
        help="only this suite is checked",
    )
    check.add_argument("--freshness", action="store_true", help="watch the default branches")
    check.add_argument(
        "--force",
        action="store_true",
        help=(
            "run the suites the manifest declares unavailable; only a separately "
            "verified disposable host"
        ),
    )
    check.add_argument(
        "--timeout", type=float, default=900.0, help="the seconds one suite may take"
    )
    check.set_defaults(handler=command_check)

    render = commands.add_parser("render", help="render the generated documents")
    render.add_argument("--check", action="store_true", help="fail when the documents are stale")
    render.set_defaults(handler=command_render)

    verify = commands.add_parser("verify-artifact", help="the version and the digest of a wheel")
    verify.add_argument("--wheel", required=True)
    verify.add_argument("--expect-version")
    verify.add_argument("--expect-sha256")
    verify.set_defaults(handler=command_verify_artifact)

    proposal = commands.add_parser("propose-updates", help="the pin update, as a patch")
    proposal.add_argument("--consumer", required=True)
    proposal.add_argument(
        "--wheel",
        required=True,
        help="the candidate wheel that was evaluated; it names the version to propose",
    )
    proposal.add_argument("--checkout", help="the checkout the patch is made against")
    proposal.set_defaults(handler=command_propose)

    pin = commands.add_parser("pin", help="print the pin of a consumer")
    pin.add_argument("--consumer", required=True)
    pin.add_argument(
        "--field",
        default="commit",
        choices=["name", "repository", "commit", "default_branch"],
    )
    pin.set_defaults(handler=command_pin)

    listing = commands.add_parser(
        "list", help="the names of the consumers, of the suites or of the releases"
    )
    listing.add_argument("what", choices=["consumers", "suites", "releases"])
    listing.add_argument("--lines", action="store_true", help="one name per line, and not JSON")
    listing.set_defaults(handler=command_list)

    release = commands.add_parser("release", help="the audited release")
    release.add_argument("--field", default="url", choices=["version", "url", "sha256"])
    release.add_argument("--version", help="the release of that version, and not the current one")
    release.set_defaults(handler=command_release)
    return parser


def main(argv: list[str] | None = None) -> int:
    """The entry point, and the exit code the gate reads."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.handler(args))


if __name__ == "__main__":
    sys.exit(main())
