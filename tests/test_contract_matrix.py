"""The contract matrix is checked against the contracts it maps.

The matrix in `docs/contract-matrix.md` names the library's own contract
tests and the two consumers' test names. A name that does not exist is a
map of nothing, so every name is checked: the library's names against THIS
repository, the consumers' names against the pinned commits of the two
consumer repositories.

WHAT IS CHECKED AND WHAT IS NOT: the EXISTENCE of a name is checked, and
the MEANING of a name is not. A test that exists may check something else
than the contract of the row that names it, and no name in a file proves
that it does. The matrix says which test belongs to which contract, and a
human reads the two.

The consumer check needs the network. An answer that says NO - a 404, a
410 - is a FAILURE and never a skip: the commit is pinned, and a file that
is not there at that commit is a file that is not there. A network that is
not there at all is a skip LOCALLY, where the developer is offline and the
map is not wrong, and a FAILURE in CI, where the gate has to be sure.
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

# The seconds the network check may take, the seconds one fetch may take,
# how many times a TRANSIENT failure is tried again, and the seconds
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

REFERENCE = re.compile(r"`([^`]+)`")
COMMIT = re.compile(r"^[0-9a-f]{40}$")

# The thirty contracts the matrix is written against. A contract that is
# gone from the matrix is a contract nobody is watching, and this tuple is
# the proof that it is gone.
CONTRACTS = (
    "The command is an argv and not a shell string",
    "The working directory and the environment are the ones the caller gave",
    "The policy carries the deadline, the caps and the strategy, and nothing else",
    "The exit status is the child's own",
    "A status that another reaper took is not invented",
    "A spawn failure is not an exit status",
    "A missing working directory is not a missing command",
    "The deadline stops the child and ends the waiting",
    "A run that WE stopped carries no exit status",
    "The cancel flag stops the run",
    "The byte cap is a cap, and it says so",
    "The capture that did not finish is a prefix and not a truncation",
    "A failed pipe is not a cap and not a hang",
    "The owned group is a group of its own, so one signal reaches the tree",
    "The direct-child strategy never signals a group",
    "The owned group takes the descendants with it",
    "A descendant that LEFT the group is not stopped: the group is not a containment",
    "No descriptor and no thread of the package outlives the run",
    "ONE thread owns every descriptor, and there is no reader thread",
    "Every ending goes through the one finalization path",
    "A child that refused the signal is handed back and not lost",
    "The leader is not reaped until the cleanup is done",
    "A lost ownership is not a stopped group",
    "The group is looked at twice, and stopped in between",
    "The cleanup is bounded: the answer comes, and it comes in time",
    "The stdin is the caller's, or empty, or the payload - never two of them",
    "The capabilities report says what the backend cannot do",
    "The result refuses the combinations that cannot come out of a run",
    "The outcome vocabulary is the consumer's own",
    "The package is pinned, and it imports nothing but the standard library",
)


class MatrixError(Exception):
    """The document is wrong."""


class MissingReference(MatrixError):
    """A named test is not there."""


class ConsumerSourceError(Exception):
    """The consumer's file could not be had."""


class HttpStatusError(ConsumerSourceError):
    """The server answered, and the answer was NO."""


class NetworkUnavailable(ConsumerSourceError):
    """There was no network to ask."""


def _in_ci() -> bool:
    """Whether this run is a gate and not a developer's machine."""
    return os.environ.get("CI", "").strip().lower() in {"1", "true", "yes"}


def _section(text: str, heading: str) -> str:
    """The lines of one section, and not a line of the next one."""
    lines = text.splitlines()
    starts = [index for index, line in enumerate(lines) if line.strip() == heading]
    if len(starts) != 1:
        raise MatrixError(f"the document has {len(starts)} {heading} sections")
    start = starts[0]
    for index in range(start + 1, len(lines)):
        if lines[index].startswith("## "):
            return "\n".join(lines[start + 1 : index])
    return "\n".join(lines[start + 1 :])


def _cells(line: str) -> list[str]:
    """The cells of one table row."""
    stripped = line.strip()
    if not stripped.startswith("|") or not stripped.endswith("|"):
        raise MatrixError(f"a matrix row is not a row: {line}")
    return [cell.strip() for cell in stripped[1:-1].split("|")]


def _rows(text: str) -> list[list[str]]:
    """The contract rows of the matrix, and only of the matrix.

    A row that is malformed is REFUSED and not dropped: a row that is
    dropped is a contract that nobody is watching.
    """
    section = _section(text, "## The matrix")
    lines = [line for line in section.splitlines() if line.strip()]
    if len(lines) < 3:
        raise MatrixError("the matrix table has no rows")
    header = _cells(lines[0])
    if header != list(HEADERS):
        raise MatrixError(f"the matrix header is {header} and not {list(HEADERS)}")
    separator = _cells(lines[1])
    if len(separator) != 4 or any(set(cell) != {"-"} for cell in separator):
        raise MatrixError("the matrix table has no separator row")
    rows = []
    for line in lines[2:]:
        cells = _cells(line)
        if len(cells) != 4:
            raise MatrixError(f"a matrix row has {len(cells)} cells and not four: {line}")
        if not cells[0]:
            raise MatrixError(f"a matrix row names no contract: {line}")
        if not cells[1]:
            raise MatrixError(f"a matrix row names no proof: {line}")
        rows.append(cells)
    for row in rows:
        _row_references(row)
    return rows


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
    """A reference names a test file, and a test in it."""
    if not path.startswith("tests/") or not path.endswith(".py"):
        raise MatrixError(f"a reference does not name a test file: {reference}")
    if name is not None and not name.isidentifier():
        raise MatrixError(f"a reference does not name a test: {reference}")


def _cell_references(cell: str, repo: str | None) -> list[str]:
    """The references of one cell, checked for their shape and for their
    uniqueness. A reference that is twice in one cell is a typo: the row
    says it twice and means it once."""
    found = REFERENCE.findall(cell)
    if len(set(found)) != len(found):
        raise MatrixError(f"a reference is twice in one cell: {found}")
    for reference in found:
        named, path, name = _split(reference)
        if named != repo:
            raise MatrixError(f"a reference of the {repo} column names {named}: {reference}")
        _check_shape(reference, path, name)
    return found


def _row_references(row: list[str]) -> tuple[list[str], dict[str, list[str]]]:
    """The library's references of a row and the consumers' ones."""
    contract, proof, chatgpt_use, agent_isolation = row
    library = _cell_references(proof, None)
    if not library:
        raise MatrixError(f"the proof of {contract} names no test")
    consumers: dict[str, list[str]] = {}
    for repo, cell in (("chatgpt-use", chatgpt_use), ("agent-isolation", agent_isolation)):
        found = _cell_references(cell, repo)
        if cell == "-":
            if found:
                raise MatrixError(f"the {repo} cell of {contract} is a gap and names a test")
            continue
        if not found:
            raise MatrixError(f"the {repo} cell of {contract} names no test")
        consumers[repo] = found
    return library, consumers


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


def _defined_names(source: str) -> set[str]:
    """The names of the functions in a source, read with the PARSER and not
    with a regular expression: a name in a comment is not a name."""
    try:
        tree = ast.parse(source)
    except SyntaxError as error:
        raise MatrixError(f"the source is not python: {error}") from error
    return {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _gaps(text: str) -> dict[str, list[str]]:
    """The gaps of the document, per consumer, and every one of them once."""
    section = _section(text, "## The gaps")
    gaps: dict[str, list[str]] = {}
    consumer = None
    for line in section.splitlines():
        stripped = line.strip()
        match = re.fullmatch(r"`([a-z0-9-]+)` checks no contract of:", stripped)
        if match:
            consumer = match.group(1)
            if consumer not in PINS:
                raise MatrixError(f"the gaps name an unknown consumer: {consumer}")
            if consumer in gaps:
                raise MatrixError(f"the gaps have two {consumer} sections")
            gaps[consumer] = []
            continue
        if stripped.startswith("- ") and consumer is not None:
            entry = stripped[2:].strip()
            if not entry:
                raise MatrixError(f"the {consumer} gaps have an empty one")
            if entry in gaps[consumer]:
                raise MatrixError(f"the {consumer} gap is twice: {entry}")
            gaps[consumer].append(entry)
    for repo in PINS:
        if repo not in gaps:
            raise MatrixError(f"the gaps have no {repo} section")
    return gaps


def _expected_gaps(rows: list[list[str]]) -> dict[str, list[str]]:
    """The gaps the matrix itself says, read out of its rows."""
    expected: dict[str, list[str]] = {repo: [] for repo in PINS}
    for contract, _proof, chatgpt_use, agent_isolation in rows:
        for repo, cell in (("chatgpt-use", chatgpt_use), ("agent-isolation", agent_isolation)):
            if cell == "-":
                expected[repo].append(contract)
    return expected


def _check_gaps(text: str, rows: list[list[str]]) -> None:
    """The gaps of the document ARE the gaps of the matrix, and not a second
    opinion about them."""
    actual = _gaps(text)
    expected = _expected_gaps(rows)
    for repo in PINS:
        if sorted(actual[repo]) != sorted(expected[repo]):
            raise MatrixError(
                f"the {repo} gaps are not the gaps of the matrix: "
                f"{sorted(actual[repo])} and not {sorted(expected[repo])}"
            )


def _url(repo: str, path: str) -> str:
    """The file at the PINNED commit. Never a branch and never another
    commit: the answer of a branch is the answer of today."""
    return f"https://raw.githubusercontent.com/gazon1/{repo}/{PINS[repo]}/{path}"


def _fetch(url: str, timeout: float) -> str:
    """One fetch.

    An HTTP answer that says NO is an HttpStatusError and is NOT a network
    that was not there: 404 and 410 are answers, and the answer is that the
    file is not there at that commit.
    """
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return response.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        raise HttpStatusError(f"{url} answered {error.code}") from error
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

    A TRANSIENT failure is tried again and a timeout is a network that was
    not there; an HTTP answer that says NO is neither and is not tried
    again.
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
                sources[path] = fetch(url, min(PER_REQUEST, remaining))
                break
            except HttpStatusError:
                raise
            except urllib.error.HTTPError as error:
                raise HttpStatusError(f"{url} answered {error.code}") from error
            except (NetworkUnavailable, TimeoutError, OSError) as error:
                if attempt == ATTEMPTS - 1:
                    raise NetworkUnavailable(f"{url}: {error}") from error
                sleep(BACKOFF)
    return sources


def _verify_consumers(rows: list[list[str]], fetch=_fetch, sleep=time.sleep) -> None:
    """Every consumer name of the matrix is a test at the pinned commit."""
    _library, consumers = _all_references(rows)
    for repo, references in consumers.items():
        if not references:
            continue
        paths = {_split(reference)[1] for reference in references}
        sources = _consumer_sources(repo, paths, fetch=fetch, sleep=sleep)
        for reference in sorted(references):
            _repo, path, name = _split(reference)
            source = sources[path]
            if not name:
                if not source.strip():
                    raise MissingReference(f"{repo}: {path} is empty")
                continue
            if name not in _defined_names(source):
                raise MissingReference(f"{repo}: {reference} is not there")


def _consumer_check(rows: list[list[str]], fetch=_fetch, ci=None, sleep=time.sleep) -> None:
    """The consumer check, and what it does with each failure.

    A failure is a failure. A network that is not there is a skip LOCALLY
    and a failure in CI, where a gate that cannot check is not a gate.
    """
    in_ci = _in_ci() if ci is None else ci
    try:
        _verify_consumers(rows, fetch=fetch, sleep=sleep)
    except HttpStatusError as error:
        pytest.fail(f"the consumer sources are NOT there: {error}")
    except NetworkUnavailable as error:
        if in_ci:
            pytest.fail(f"the consumer sources are not there and this is CI: {error}")
        pytest.skip(f"offline: {error}")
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


def _http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://example.invalid/x", code, "no", Message(), None)


def _library_reference(name: str = "test_a_contract_is_proved") -> str:
    return "`tests/test_command.py::" + name + "`"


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

    assert [row[0] for row in rows] == list(CONTRACTS)


def test_a_malformed_row_is_refused() -> None:
    text = _document_with([["A contract", "a proof", "-", "-"]])
    broken = text.replace("| A contract | a proof | - | - |", "| A contract | a proof | - |")

    with pytest.raises(MatrixError):
        _rows(broken)


def test_a_row_with_too_many_cells_is_refused() -> None:
    text = _document_with([["A contract", "a proof", "-", "-"]])
    broken = text.replace(
        "| A contract | a proof | - | - |", "| A contract | a proof | - | - | - |"
    )

    with pytest.raises(MatrixError):
        _rows(broken)


def test_a_row_without_a_contract_is_refused() -> None:
    text = _document_with([["A contract", "a proof", "-", "-"]])
    broken = text.replace("| A contract | a proof | - | - |", "|  | a proof | - | - |")

    with pytest.raises(MatrixError):
        _rows(broken)


def test_a_row_without_a_proof_is_refused() -> None:
    text = _document_with([["A contract", "a proof", "-", "-"]])
    broken = text.replace("| A contract | a proof | - | - |", "| A contract |  | - | - |")

    with pytest.raises(MatrixError):
        _rows(broken)


def test_a_matrix_with_the_wrong_header_is_refused() -> None:
    text = _document_with([["A contract", "a proof", "-", "-"]])
    broken = text.replace("| " + " | ".join(HEADERS) + " |", "| one | two | three | four |")

    with pytest.raises(MatrixError):
        _rows(broken)


def test_a_matrix_without_a_separator_is_refused() -> None:
    text = _document_with([["A contract", "a proof", "-", "-"]])
    broken = text.replace("|---|---|---|---|", "| A contract | a proof | - | - |")

    with pytest.raises(MatrixError):
        _rows(broken)


def test_a_row_that_is_not_a_row_is_refused() -> None:
    text = _document_with([["A contract", "a proof", "-", "-"]])
    broken = text.replace("| A contract | a proof | - | - |", "A contract, a proof, -, -")

    with pytest.raises(MatrixError):
        _rows(broken)


def test_a_duplicate_reference_in_a_cell_is_refused() -> None:
    text = _document_with(
        [["A contract", _library_reference() + ", " + _library_reference(), "-", "-"]]
    )

    with pytest.raises(MatrixError):
        _rows(text)


def test_a_reference_of_the_wrong_consumer_is_refused() -> None:
    text = _document_with(
        [["A contract", _library_reference(), "`agent-isolation:tests/test_x.py::test_x`", "-"]]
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


def test_a_consumer_cell_that_names_no_test_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "", "-"]])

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
        _verify_consumers(rows, fetch=_fake_fetch("def another_test():\n    pass\n"))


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
        rows,
        fetch=_fake_fetch("def test_a_thing():\n    pass\n\ndef test_another_thing():\n    pass\n"),
    )


def test_every_library_name_in_the_matrix_exists_here() -> None:
    library, _consumers = _all_references(_rows(_document()))

    assert library, "the matrix names no library test at all"
    for reference in library:
        path, _, name = reference.partition("::")
        source = (ROOT / path).read_text(encoding="utf-8")
        assert name in _defined_names(source), reference


def test_every_contract_file_of_the_library_is_in_the_matrix() -> None:
    """A contract the library proves and the matrix does not name is a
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


def test_every_consumer_name_in_the_matrix_exists_at_the_pinned_commit() -> None:
    _consumer_check(_rows(_document()))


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
    text = _document()
    without = text.replace(
        "`agent-isolation` checks no contract of:", "someone checks no contract of:"
    )

    with pytest.raises(MatrixError):
        _gaps(without)


def test_an_http_404_is_a_failure_and_not_a_skip() -> None:
    rows = _rows(_document())

    with pytest.raises(pytest.fail.Exception):
        _consumer_check(rows, fetch=_failing_fetch(_http_error(404)), ci=True)
    with pytest.raises(pytest.fail.Exception):
        _consumer_check(rows, fetch=_failing_fetch(_http_error(404)), ci=False)


def test_an_http_410_is_a_failure_and_not_a_skip() -> None:
    rows = _rows(_document())

    with pytest.raises(pytest.fail.Exception):
        _consumer_check(rows, fetch=_failing_fetch(_http_error(410)), ci=True)
    with pytest.raises(pytest.fail.Exception):
        _consumer_check(rows, fetch=_failing_fetch(_http_error(410)), ci=False)


def test_an_http_answer_is_not_tried_again() -> None:
    attempts = []

    def fetch(url: str, timeout: float) -> str:
        attempts.append(url)
        raise _http_error(404)

    with pytest.raises(HttpStatusError):
        _consumer_sources("chatgpt-use", {"tests/test_process_kit.py"}, fetch=fetch)

    assert len(attempts) == 1, attempts


def test_a_transient_network_failure_is_tried_again() -> None:
    attempts = []

    def fetch(url: str, timeout: float) -> str:
        attempts.append(url)
        if len(attempts) < 3:
            raise NetworkUnavailable("the network is not there")
        return "def test_a():\n    pass\n"

    sources = _consumer_sources(
        "chatgpt-use",
        {"tests/test_process_kit.py"},
        fetch=fetch,
        sleep=lambda seconds: None,
    )

    assert len(attempts) == 3, attempts
    assert sources["tests/test_process_kit.py"]


def test_a_transient_failure_that_stays_is_a_network_that_is_not_there() -> None:
    def fetch(url: str, timeout: float) -> str:
        raise NetworkUnavailable("the network is not there")

    with pytest.raises(NetworkUnavailable):
        _consumer_sources(
            "chatgpt-use",
            {"tests/test_process_kit.py"},
            fetch=fetch,
            sleep=lambda seconds: None,
        )


def test_a_timeout_is_a_network_that_is_not_there() -> None:
    def fetch(url: str, timeout: float) -> str:
        raise TimeoutError("the read timed out")

    with pytest.raises(NetworkUnavailable):
        _consumer_sources(
            "chatgpt-use",
            {"tests/test_process_kit.py"},
            fetch=fetch,
            sleep=lambda seconds: None,
        )


def test_the_budget_ends_the_fetching() -> None:
    clock = iter([0.0, 0.0, 100.0, 100.0, 100.0, 100.0, 100.0])

    with pytest.raises(NetworkUnavailable):
        _consumer_sources(
            "chatgpt-use",
            {"tests/test_process_kit.py"},
            fetch=_failing_fetch(NetworkUnavailable("the network is not there")),
            sleep=lambda seconds: None,
            now=lambda: next(clock),
        )


def test_the_consumer_check_fails_in_ci_when_the_sources_are_not_there() -> None:
    rows = _rows(_document())

    with pytest.raises(pytest.fail.Exception):
        _consumer_check(
            rows,
            fetch=_failing_fetch(NetworkUnavailable("the network is not there")),
            ci=True,
        )


def test_the_consumer_check_skips_locally_when_the_sources_are_not_there() -> None:
    rows = _rows(_document())

    with pytest.raises(pytest.skip.Exception):
        _consumer_check(
            rows,
            fetch=_failing_fetch(NetworkUnavailable("the network is not there")),
            ci=False,
        )


def test_the_environment_says_that_ci_is_ci(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CI", raising=False)
    assert not _in_ci()
    monkeypatch.setenv("CI", "true")
    assert _in_ci()
    monkeypatch.setenv("CI", "1")
    assert _in_ci()
    monkeypatch.setenv("CI", "")
    assert not _in_ci()


def test_the_differences_section_has_no_malformed_fragment() -> None:
    """The differences section is prose: a fragment of the script that
    wrote it is a fragment of a script and not a difference."""
    text = _document()

    assert '" + BT + "' not in text
    assert "## The differences" in text
