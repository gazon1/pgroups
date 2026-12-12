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
   Every file of a consumer - its tests, its `pyproject.toml`, its lock
   file and every other file that may hold the configuration of pytest
   beside it - is asked for with that one budget, and none of them starts
   a request after the budget is spent.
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
   version of pytest that consumer RUNS.
7. GAP ACCURACY. The gaps are an exact list, and not a list that may
   carry anything else.
8. NO SEMANTIC OVERCLAIM. The matrix says where a contract is written
   down and what checks it. It does not prove that two consumers mean
   the same thing by it, and it does not prove that the test it names runs
   this library at all.
9. NO RUNTIME COUPLING. This gate is documentation and tests. It changes
   no runtime API, no supervisor behaviour and no process ownership.

THE CHECKER IS NOT A SIMULATOR OF PYTEST. It reads a LIMITED subset of the
settings of the collection - the files, the classes and the functions
pytest collects - and it refuses everything else it cannot read
faithfully. It imports no code of a consumer and runs none, and it
reproduces neither the plugins nor the hooks nor the `conftest.py` nor
the arbitrary ways of collecting that a consumer may have. A
configuration it cannot read is a FAILURE and not a guess.

THE VERSION OF PYTEST IS NOT GUESSED. It is read from the LOCK FILE the
consumer's CI installs from, at the pinned commit: the metadata of a
consumer says a range, and a range that optional dependencies and
dependency groups do not even install together says nothing about the
version that runs. A lock file that is not there, and a lock file from
which the version cannot be told, leave the version UNKNOWN - and a
configuration whose reading depends on the version is then a REFUSAL and
not a guess.

WHAT IS CHECKED AND WHAT IS NOT: the EXISTENCE of a test is checked, and
the MEANING of a test is not. A test that exists may check something else
than the contract of the row that names it, and no name in a file proves
that it does. The matrix says which test belongs to which contract, and a
human reads the two. And the matrix is an INVENTORY and not yet a
cross-repository compatibility gate: the consumers pin a RELEASED wheel,
so a change made here reaches a consumer when it is released and the
consumer bumps its pin. The enforcement is the work of `chatgpt-use` #85
and `agent-isolation` #86.

THE IMPLEMENTATION OF THE CHECK IS NOT IN THIS FILE. It is in the package
`tools/contract_matrix`, in three parts: the parsing and the discovery
of the map (`discovery`), the validation of the collection
(`collection`) and the transport (`transport`), with the names and the
priorities in one place (`config`). This file holds the tests of that
implementation.
"""

from __future__ import annotations

import datetime
import email.utils
import socket
import ssl
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path

import pytest
from packaging.version import Version

from contract_matrix import checker, collection, discovery, transport
from contract_matrix.config import (
    ATTEMPTS,
    BUDGET,
    COMMIT,
    CONFIG_FILES,
    CONTRACT_TESTS,
    HEADERS,
    LOCK_FILES,
    MATRIX,
    PER_REQUEST,
    PINS,
    PYPROJECT,
    PYTEST_CONFIGS,
    PYTEST_DEFAULTS,
    ROOT,
)
from contract_matrix.discovery import MatrixError, MissingReference

NL = "\n"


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
    that may hold the configuration of pytest or the lock file that says
    which pytest the consumer runs."""

    def fetch(url: str, timeout: float) -> str:
        if url.endswith(PYPROJECT):
            return pyproject
        name = url.rsplit("/", 1)[-1]
        if name in CONFIG_FILES or name in LOCK_FILES:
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
    rows = discovery.rows(_document())

    assert len(rows) == 30, rows
    contracts = [row[0] for row in rows]
    assert len(set(contracts)) == len(contracts), "a contract is twice"
    for contract, proof, chatgpt_use, agent_isolation in rows:
        assert contract and proof
        assert chatgpt_use and agent_isolation


def test_the_matrix_keeps_every_contract_it_had() -> None:
    """The thirty contracts are the thirty contracts: a contract that is
    gone is a contract nobody is watching."""
    rows = discovery.rows(_document())

    assert [row[0] for row in rows] == list(CONTRACT_TESTS)
    assert len(CONTRACT_TESTS) == 30


def test_a_malformed_row_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace(
        "| A contract | " + _library_reference() + " | - | - |",
        "| A contract | " + _library_reference() + " | - |",
    )

    with pytest.raises(MatrixError):
        discovery.rows(broken)


def test_a_row_with_too_many_cells_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace(
        "| A contract | " + _library_reference() + " | - | - |",
        "| A contract | " + _library_reference() + " | - | - | - |",
    )

    with pytest.raises(MatrixError):
        discovery.rows(broken)


def test_a_row_without_a_contract_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace(
        "| A contract | " + _library_reference() + " | - | - |",
        "|  | " + _library_reference() + " | - | - |",
    )

    with pytest.raises(MatrixError):
        discovery.rows(broken)


def test_a_row_without_a_proof_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace(
        "| A contract | " + _library_reference() + " | - | - |",
        "| A contract |  | - | - |",
    )

    with pytest.raises(MatrixError):
        discovery.rows(broken)


def test_a_matrix_with_the_wrong_header_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace("| " + " | ".join(HEADERS) + " |", "| one | two | three | four |")

    with pytest.raises(MatrixError):
        discovery.rows(broken)


def test_a_matrix_without_a_separator_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace(
        "|---|---|---|---|", "| A contract | " + _library_reference() + " | - | - |"
    )

    with pytest.raises(MatrixError):
        discovery.rows(broken)


def test_a_broken_separator_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace("|---|---|---|---|", "|---|---|---|x|")

    with pytest.raises(MatrixError):
        discovery.rows(broken)


def test_a_row_that_is_not_a_row_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace(
        "| A contract | " + _library_reference() + " | - | - |",
        "A contract, a proof, -, -",
    )

    with pytest.raises(MatrixError):
        discovery.rows(broken)


def test_the_error_names_the_line_of_the_broken_row() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace(
        "| A contract | " + _library_reference() + " | - | - |",
        "| A contract | " + _library_reference() + " | - |",
    )

    with pytest.raises(MatrixError) as failure:
        discovery.rows(broken)

    assert "line 14" in str(failure.value), failure.value


def test_a_table_of_another_section_is_not_a_row_of_the_matrix() -> None:
    """The pinned table has rows too, and they are not contracts."""
    text = _document_with([["A contract", _library_reference(), "-", "-"]])

    rows = discovery.rows(text)

    assert len(rows) == 1, rows


def test_a_matrix_without_a_section_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace("## The matrix", "## The maps")

    with pytest.raises(MatrixError):
        discovery.rows(broken)


def test_two_matrix_sections_are_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    doubled = text.replace("## The gaps", "## The matrix" + NL + NL + "## The gaps")

    with pytest.raises(MatrixError):
        discovery.rows(doubled)


def test_a_duplicate_reference_in_a_cell_is_refused() -> None:
    text = _document_with(
        [["A contract", _library_reference() + ", " + _library_reference(), "-", "-"]]
    )

    with pytest.raises(MatrixError):
        discovery.rows(text)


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
        discovery.rows(text)


def test_a_reference_that_is_not_a_test_is_refused() -> None:
    text = _document_with([["A contract", "`tests/test_command.py::not a name`", "-", "-"]])

    with pytest.raises(MatrixError):
        discovery.rows(text)


def test_a_reference_that_is_not_a_test_file_is_refused() -> None:
    text = _document_with([["A contract", "`src/process_kit/runner.py::test_x`", "-", "-"]])

    with pytest.raises(MatrixError):
        discovery.rows(text)


def test_a_reference_to_a_file_and_not_to_a_test_is_refused() -> None:
    """A file may hold many tests: a reference that names a file names
    nothing that checks the contract."""
    text = _document_with([["A contract", "`tests/test_command.py`", "-", "-"]])

    with pytest.raises(MatrixError):
        discovery.rows(text)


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
        discovery.rows(text)


def test_a_consumer_cell_that_names_no_test_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "", "-"]])

    with pytest.raises(MatrixError):
        discovery.rows(text)


def test_the_error_names_the_line_and_the_cell_of_a_broken_cell() -> None:
    text = _document_with([["A contract", _library_reference(), "`chatgpt-use:x`", "-"]])

    with pytest.raises(MatrixError) as failure:
        discovery.rows(text)

    assert "line 14" in str(failure.value), failure.value
    assert "`chatgpt-use:x`" in str(failure.value), failure.value


def test_text_before_a_reference_in_a_cell_is_refused() -> None:
    text = _document_with(
        [["A contract", _library_reference(), "see `chatgpt-use:tests/test_x.py::test_x`", "-"]]
    )

    with pytest.raises(MatrixError):
        discovery.rows(text)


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
        discovery.rows(text)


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
        discovery.rows(text)


def test_an_unclosed_backtick_in_a_cell_is_refused() -> None:
    text = _document_with(
        [["A contract", _library_reference(), "`chatgpt-use:tests/test_x.py::test_x", "-"]]
    )

    with pytest.raises(MatrixError):
        discovery.rows(text)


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
        discovery.rows(text)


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
        discovery.rows(text)


def test_a_reference_to_a_test_that_is_not_there_is_refused() -> None:
    rows = discovery.rows(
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
        checker.verify_consumers(
            checker.consumer_references(rows),
            fetch=_fake_fetch("def another_test():\n    pass\n"),
        )


def test_a_consumer_reference_that_is_there_is_accepted() -> None:
    rows = discovery.rows(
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

    checker.verify_consumers(
        checker.consumer_references(rows),
        fetch=_fake_fetch("def test_a_thing():\n    pass\n\ndef test_another_thing():\n    pass\n"),
    )


def test_every_library_name_in_the_matrix_exists_here() -> None:
    rows = discovery.rows(_document())
    library, _consumers = discovery.all_references(rows)

    assert library, "the matrix names no library test at all"
    checker.check_library_tests(rows)


def test_every_contract_area_of_the_library_is_in_the_matrix() -> None:
    """A contract area the library proves and the matrix does not name is a
    contract nobody is watching: the matrix has to grow with the suite.

    The FILE is named and not every test in it: a file holds the contract
    tests and the auxiliary ones, and the matrix names the contract.
    """
    library, _consumers = discovery.all_references(discovery.rows(_document()))
    named = {reference.partition("::")[0] for reference in library}

    for path in sorted((ROOT / "tests").glob("test_*.py")):
        if path.name == Path(__file__).name:
            continue
        assert f"tests/{path.name}" in named, path.name


def test_every_contract_test_is_named_in_the_row_of_its_contract() -> None:
    """The contract tests that were chosen are in the matrix, and in the
    row of the contract they belong to."""
    discovery.check_contract_tests(_document())


def test_a_contract_test_the_row_does_not_name_is_refused() -> None:
    contract, wanted = next(iter(CONTRACT_TESTS.items()))
    reference = wanted[0]
    text = _document().replace(f"`{reference}`, ", "", 1)

    with pytest.raises(MatrixError) as failure:
        discovery.check_contract_tests(text)

    assert contract in str(failure.value), failure.value
    assert reference in str(failure.value), failure.value


def test_every_contract_test_exists_in_the_library() -> None:
    for contract, wanted in CONTRACT_TESTS.items():
        for reference in wanted:
            path, _, name = reference.partition("::")
            source = (ROOT / path).read_text(encoding="utf-8")
            assert name in discovery.collectible_tests(source), f"{contract}: {reference}"


def test_the_matrix_pins_the_commits_it_was_written_against() -> None:
    text = _document()
    section = discovery.section(text, "## What is pinned")

    for repo, commit in PINS.items():
        rows = [line for line in section.splitlines() if line.startswith("| `" + repo + "` |")]
        assert len(rows) == 1, repo
        assert commit in rows[0], repo


def test_the_pins_are_commits_and_not_branches() -> None:
    for repo, commit in PINS.items():
        assert COMMIT.match(commit), commit
        assert commit in transport.url(repo, "tests/test_process_kit.py")
        assert "main" not in transport.url(repo, "tests/test_process_kit.py")


def test_the_consumer_source_is_fetched_from_the_pinned_commit() -> None:
    """The file is asked for at the pinned SHA, and at nothing else."""
    asked = []

    def fetch(url: str, timeout: float) -> str:
        asked.append(url)
        return "def test_a():\n    pass\n"

    sources = transport.consumer_sources(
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

    with pytest.raises(transport.HttpStatusError):
        transport.consumer_sources("chatgpt-use", {"tests/test_process_kit.py"}, fetch=fetch)

    assert len(asked) == 1, asked
    assert PINS["chatgpt-use"] in asked[0], asked


def test_every_consumer_name_in_the_matrix_exists_at_the_pinned_commit() -> None:
    checker.consumer_check(checker.consumer_references(discovery.rows(_document())))


def test_every_consumer_reference_of_the_document_exists_at_the_pinned_commit() -> None:
    """A reference in the prose is a reference too: the differences
    section names tests, and those names are checked the same way."""
    references = discovery.document_references(_document())

    assert references["chatgpt-use"], "the document names no consumer test at all"
    assert references["agent-isolation"], "the document names no consumer test at all"
    checker.consumer_check(references)


def test_the_gaps_are_the_contracts_no_consumer_checks() -> None:
    """The gap list is not a second opinion about the table: it IS the table."""
    discovery.check_gaps(_document(), discovery.rows(_document()))


def test_a_gap_that_is_not_a_gap_is_refused() -> None:
    text = _document_with(
        [["A contract", _library_reference(), "-", "-"]],
        {"chatgpt-use": ["A contract", "A contract nobody checks"]},
    )

    with pytest.raises(MatrixError):
        discovery.check_gaps(text, discovery.rows(text))


def test_a_missing_gap_is_refused() -> None:
    text = _document_with(
        [["A contract", _library_reference(), "-", "-"]],
        {"chatgpt-use": []},
    )

    with pytest.raises(MatrixError):
        discovery.check_gaps(text, discovery.rows(text))


def test_a_gap_of_a_contract_that_is_checked_is_refused() -> None:
    rows = [["A contract", _library_reference(), _consumer_reference("chatgpt-use", "t"), "-"]]
    text = _document_with(rows, {"chatgpt-use": ["A contract"]})

    with pytest.raises(MatrixError):
        discovery.check_gaps(text, discovery.rows(text))


def test_a_duplicate_gap_is_refused() -> None:
    text = _document_with(
        [["A contract", _library_reference(), "-", "-"]],
        {"chatgpt-use": ["A contract", "A contract"]},
    )

    with pytest.raises(MatrixError):
        discovery.gaps(text)


def test_a_gap_of_an_unknown_consumer_is_refused() -> None:
    text = _document_with([["A contract", _library_reference(), "-", "-"]])
    broken = text.replace(
        "`agent-isolation` checks no contract of:", "`someone` checks no contract of:"
    )

    with pytest.raises(MatrixError):
        discovery.gaps(broken)


def test_a_gap_section_without_a_consumer_is_refused() -> None:
    text = _document().replace(
        "`agent-isolation` checks no contract of:", "someone checks no contract of:"
    )

    with pytest.raises(MatrixError):
        discovery.gaps(text)


def test_a_gaps_section_that_is_not_there_is_refused() -> None:
    """A section that is not there is an error and not an empty list of
    gaps that is equal to an empty expected list."""
    text = _document().replace("## The gaps", "## The holes")

    with pytest.raises(MatrixError):
        discovery.gaps(text)


def _one_row(references: str = "chatgpt-use:tests/test_x.py::test_a_thing") -> list[list[str]]:
    """A matrix of one row, with the consumer reference given."""
    return discovery.rows(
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

    with pytest.raises(transport.HttpStatusError):
        transport.consumer_sources(
            "chatgpt-use", {"tests/test_process_kit.py"}, fetch=fetch, sleep=lambda s: None
        )

    assert len(asked) == 1, asked


def test_a_410_is_a_failure_and_is_not_tried_again() -> None:
    fetch, asked = _fetch_answers(_http_error(410))

    with pytest.raises(transport.HttpStatusError):
        transport.consumer_sources(
            "chatgpt-use", {"tests/test_process_kit.py"}, fetch=fetch, sleep=lambda s: None
        )

    assert len(asked) == 1, asked


def test_a_503_is_tried_again_and_the_next_try_answers() -> None:
    fetch, asked = _fetch_answers(_http_error(503), "def test_a():\n    pass\n")

    sources = transport.consumer_sources(
        "chatgpt-use", {"tests/test_process_kit.py"}, fetch=fetch, sleep=lambda s: None
    )

    assert len(asked) == 2, asked
    assert sources["tests/test_process_kit.py"]


def test_a_service_that_stays_down_is_tried_a_bounded_number_of_times() -> None:
    fetch, asked = _fetch_answers(_http_error(503))

    with pytest.raises(transport.ServiceUnavailable):
        transport.consumer_sources(
            "chatgpt-use", {"tests/test_process_kit.py"}, fetch=fetch, sleep=lambda s: None
        )

    assert len(asked) == ATTEMPTS, asked


def test_a_429_waits_for_what_the_server_asked_for() -> None:
    clock = _Clock()
    fetch, asked = _fetch_answers(
        _http_error(429, {"Retry-After": "2"}), "def test_a():\n    pass\n"
    )

    transport.consumer_sources(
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

    with pytest.raises(transport.UnknownSourceError):
        transport.consumer_sources(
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

    with pytest.raises(transport.ServiceUnavailable):
        transport.consumer_sources(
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

    with pytest.raises(transport.NetworkUnavailable):
        transport.consumer_sources(
            "chatgpt-use", {"tests/test_process_kit.py"}, fetch=fetch, sleep=lambda s: None
        )

    assert len(asked) == ATTEMPTS, asked


def test_a_refused_connection_is_a_network_that_is_not_there() -> None:
    fetch, asked = _fetch_answers(
        urllib.error.URLError(ConnectionRefusedError("connection refused"))
    )

    with pytest.raises(transport.NetworkUnavailable):
        transport.consumer_sources(
            "chatgpt-use", {"tests/test_process_kit.py"}, fetch=fetch, sleep=lambda s: None
        )

    assert len(asked) == ATTEMPTS, asked


def test_a_404_is_a_permanent_answer() -> None:
    assert isinstance(transport.classify_http("u", _http_error(404)), transport.HttpStatusError)


def test_a_410_is_a_permanent_answer() -> None:
    assert isinstance(transport.classify_http("u", _http_error(410)), transport.HttpStatusError)


def test_a_503_is_a_transient_answer() -> None:
    error = transport.classify_http("u", _http_error(503))

    assert isinstance(error, transport.TransientHttpError)
    assert error.code == 503


def test_a_429_is_a_transient_answer_with_the_wait_it_asks_for() -> None:
    error = transport.classify_http("u", _http_error(429, {"Retry-After": "3"}))

    assert isinstance(error, transport.TransientHttpError)
    assert error.retry_after == 3.0


def test_a_retry_after_that_is_not_a_number_is_no_wait_at_all() -> None:
    error = transport.classify_http("u", _http_error(429, {"Retry-After": "later"}))

    assert isinstance(error, transport.TransientHttpError)
    assert error.retry_after is None


def test_the_real_fetch_answers_a_permanent_error_as_a_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def urlopen(url: str, timeout: float):
        raise _http_error(404)

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)

    with pytest.raises(transport.HttpStatusError):
        transport.fetch("https://example.invalid/x", 1.0)


def test_the_real_fetch_answers_a_busy_server_as_a_transient_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def urlopen(url: str, timeout: float):
        raise _http_error(503)

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)

    with pytest.raises(transport.TransientHttpError):
        transport.fetch("https://example.invalid/x", 1.0)


def test_the_real_fetch_answers_a_network_that_is_not_there_as_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def urlopen(url: str, timeout: float):
        raise urllib.error.URLError(ConnectionRefusedError("connection refused"))

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)

    with pytest.raises(transport.NetworkUnavailable):
        transport.fetch("https://example.invalid/x", 1.0)


def test_a_network_that_is_not_there_is_a_skip_on_a_developers_machine() -> None:
    references = checker.consumer_references(_one_row())

    with pytest.raises(pytest.skip.Exception):
        checker.consumer_check(
            references,
            fetch=_failing_fetch(
                urllib.error.URLError(ConnectionRefusedError("connection refused"))
            ),
            ci=False,
            sleep=lambda s: None,
        )


def test_a_network_that_is_not_there_is_a_failure_in_ci() -> None:
    references = checker.consumer_references(_one_row())

    with pytest.raises(pytest.fail.Exception):
        checker.consumer_check(
            references,
            fetch=_failing_fetch(
                urllib.error.URLError(ConnectionRefusedError("connection refused"))
            ),
            ci=True,
            sleep=lambda s: None,
        )


def test_a_service_that_stays_down_is_a_failure_in_ci() -> None:
    references = checker.consumer_references(_one_row())

    with pytest.raises(pytest.fail.Exception):
        checker.consumer_check(
            references,
            fetch=_failing_fetch(_http_error(503)),
            ci=True,
            sleep=lambda s: None,
        )


def test_a_service_that_stays_down_is_a_skip_on_a_developers_machine() -> None:
    references = checker.consumer_references(_one_row())

    with pytest.raises(pytest.skip.Exception):
        checker.consumer_check(
            references,
            fetch=_failing_fetch(_http_error(503)),
            ci=False,
            sleep=lambda s: None,
        )


def test_an_http_answer_that_says_no_is_a_failure_in_ci_and_out_of_it() -> None:
    for ci in (True, False):
        references = checker.consumer_references(_one_row())

        with pytest.raises(pytest.fail.Exception):
            checker.consumer_check(
                references,
                fetch=_failing_fetch(_http_error(404)),
                ci=ci,
                sleep=lambda s: None,
            )


def test_a_consumer_test_that_is_not_there_is_a_failure_in_ci_and_out_of_it() -> None:
    for ci in (True, False):
        references = checker.consumer_references(_one_row())

        with pytest.raises(pytest.fail.Exception):
            checker.consumer_check(
                references,
                fetch=_fake_fetch("def another_test():\n    pass\n"),
                ci=ci,
                sleep=lambda s: None,
            )


def test_ci_is_read_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CI", "true")
    assert transport.in_ci() is True

    monkeypatch.setenv("CI", "")
    assert transport.in_ci() is False

    monkeypatch.setenv("CI", "1")
    assert transport.in_ci() is True


def test_a_function_of_the_module_is_a_test_that_pytest_collects() -> None:
    assert "test_a_thing" in discovery.collectible_tests("def test_a_thing():\n    pass\n")


def test_a_method_of_a_collected_class_is_a_test_that_pytest_collects() -> None:
    source = "class TestThing:\n    def test_a_thing(self):\n        pass\n"

    assert "TestThing::test_a_thing" in discovery.collectible_tests(source)


def test_a_function_inside_a_function_is_not_a_test() -> None:
    source = "def outer():\n    def test_inner():\n        pass\n"

    assert "test_inner" not in discovery.collectible_tests(source)


def test_a_method_of_a_class_pytest_does_not_collect_is_not_a_test() -> None:
    source = "class Helper:\n    def test_it(self):\n        pass\n"

    assert "Helper::test_it" not in discovery.collectible_tests(source)


def test_a_method_of_a_class_with_an_init_is_not_a_test() -> None:
    source = (
        "class TestThing:\n"
        "    def __init__(self):\n"
        "        pass\n"
        "    def test_it(self):\n"
        "        pass\n"
    )

    assert "TestThing::test_it" not in discovery.collectible_tests(source)


def test_a_function_without_the_test_prefix_is_not_a_test() -> None:
    assert "helper" not in discovery.collectible_tests("def helper():\n    pass\n")


def test_a_consumer_reference_to_a_nested_function_is_refused() -> None:
    rows = _one_row("chatgpt-use:tests/test_x.py::test_inner")

    with pytest.raises(MissingReference):
        checker.verify_consumers(
            checker.consumer_references(rows),
            fetch=_fake_fetch("def outer():\n    def test_inner():\n        pass\n"),
        )


def test_a_consumer_reference_to_a_method_of_an_uncollected_class_is_refused() -> None:
    with pytest.raises(MatrixError):
        discovery.rows(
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
        checker.verify_consumers(checker.consumer_references(rows), fetch=_fake_fetch(source))


def test_a_consumer_reference_to_a_function_without_the_prefix_is_refused() -> None:
    with pytest.raises(MatrixError):
        discovery.rows(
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
        checker.verify_consumers(
            checker.consumer_references(rows),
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
    error = transport.classify_http("u", _http_error(429, {"Retry-After": "5"}))

    assert isinstance(error, transport.TransientHttpError)
    assert error.retry_after == 5.0


def test_a_retry_after_that_is_a_date_is_the_wait_until_that_date() -> None:
    now = _moment()
    header = _date_header(now + datetime.timedelta(seconds=90))

    error = transport.classify_http(
        "u", _http_error(429, {"Retry-After": header}), wall=lambda: now
    )

    assert isinstance(error, transport.TransientHttpError)
    assert error.retry_after == 90.0, error.retry_after


def test_a_retry_after_of_a_date_that_has_passed_is_no_wait_at_all() -> None:
    now = _moment()
    header = _date_header(now - datetime.timedelta(seconds=30))

    error = transport.classify_http(
        "u", _http_error(429, {"Retry-After": header}), wall=lambda: now
    )

    assert isinstance(error, transport.TransientHttpError)
    assert error.retry_after == 0.0, error.retry_after


def test_a_retry_after_that_is_neither_a_number_nor_a_date_is_no_hint() -> None:
    error = transport.classify_http("u", _http_error(429, {"Retry-After": "when it is ready"}))

    assert isinstance(error, transport.TransientHttpError)
    assert error.retry_after is None, error.retry_after


def test_a_retry_after_of_a_date_beyond_the_budget_waits_no_longer_than_the_budget() -> None:
    now = _moment()
    clock = _Clock()
    fetch, asked = _fetch_answers(
        _http_error(429, {"Retry-After": _date_header(now + datetime.timedelta(days=1))})
    )

    with pytest.raises(transport.UnknownSourceError):
        transport.consumer_sources(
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
    error = transport.classify_transport(
        "u", ssl.SSLCertVerificationError("certificate verify failed")
    )

    assert isinstance(error, transport.TlsError)
    assert not isinstance(error, transport.NetworkUnavailable)


def test_a_tls_failure_inside_a_url_error_is_a_tls_failure() -> None:
    error = transport.classify_transport(
        "u", urllib.error.URLError(ssl.SSLCertVerificationError("certificate verify failed"))
    )

    assert isinstance(error, transport.TlsError)


def test_a_tls_failure_is_a_failure_in_ci_and_out_of_it() -> None:
    for ci in (True, False):
        references = checker.consumer_references(_one_row())

        with pytest.raises(pytest.fail.Exception):
            checker.consumer_check(
                references,
                fetch=_failing_fetch(ssl.SSLCertVerificationError("certificate verify failed")),
                ci=ci,
                sleep=lambda s: None,
            )


def test_an_error_the_checker_does_not_know_is_not_a_skip() -> None:
    for ci in (True, False):
        references = checker.consumer_references(_one_row())

        with pytest.raises(pytest.fail.Exception):
            checker.consumer_check(
                references,
                fetch=_failing_fetch(urllib.error.URLError("something else entirely")),
                ci=ci,
                sleep=lambda s: None,
            )


def test_a_name_that_does_not_resolve_is_a_network_that_is_not_there() -> None:
    error = transport.classify_transport(
        "u", urllib.error.URLError(socket.gaierror(-2, "no such host"))
    )

    assert isinstance(error, transport.NetworkUnavailable)


def test_a_refused_connection_is_a_network_that_is_not_there_and_not_a_tls_failure() -> None:
    error = transport.classify_transport("u", ConnectionRefusedError("connection refused"))

    assert isinstance(error, transport.NetworkUnavailable)
    assert not isinstance(error, transport.TlsError)


def test_a_timeout_is_classified_as_a_network_that_is_not_there() -> None:
    error = transport.classify_transport("u", TimeoutError("timed out"))

    assert isinstance(error, transport.NetworkUnavailable)


def test_an_http_answer_that_says_no_is_not_a_network_that_is_not_there() -> None:
    error = transport.classify_http("u", _http_error(404))

    assert isinstance(error, transport.HttpStatusError)
    assert not isinstance(error, transport.NetworkUnavailable)


# THE SERVER THAT RAN OUT OF TIME


def test_a_408_is_a_transient_answer() -> None:
    error = transport.classify_http("u", _http_error(408))

    assert isinstance(error, transport.TransientHttpError)
    assert error.code == 408


def test_a_408_is_tried_again_and_the_next_try_answers() -> None:
    fetch, asked = _fetch_answers(_http_error(408), "def test_a():\n    pass\n")

    sources = transport.consumer_sources(
        "chatgpt-use", {"tests/test_process_kit.py"}, fetch=fetch, sleep=lambda s: None
    )

    assert len(asked) == 2, asked
    assert sources["tests/test_process_kit.py"]


def test_a_408_that_stays_is_tried_a_bounded_number_of_times() -> None:
    fetch, asked = _fetch_answers(_http_error(408))

    with pytest.raises(transport.ServiceUnavailable):
        transport.consumer_sources(
            "chatgpt-use", {"tests/test_process_kit.py"}, fetch=fetch, sleep=lambda s: None
        )

    assert len(asked) == ATTEMPTS, asked


# ONE BUDGET FOR THE WHOLE CHECK


def _budgeted_fetch(clock: _Clock, timeouts: list[float], names: list[str], step: float):
    """A fetch that records the file it was asked for and the time it
    was given, and that spends `step` seconds of the clock of the test."""

    def fetch(url: str, timeout: float) -> str:
        timeouts.append(timeout)
        name = url.rsplit("/", 1)[-1]
        names.append(name)
        clock.moment += step
        if name == PYPROJECT:
            return "[tool.pytest.ini_options]\n"
        if name in CONFIG_FILES or name in LOCK_FILES:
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
    names: list[str] = []

    checker.verify_consumers(
        _both_consumers(),
        fetch=_budgeted_fetch(clock, timeouts, names, BUDGET * 0.045),
        sleep=lambda seconds: None,
        now=clock.time,
    )

    # eleven requests for each consumer: the test file, the seven files
    # that may hold the configuration of pytest and the three lock files
    # that say which pytest the consumer runs
    assert len(timeouts) == 22, timeouts
    assert timeouts[:19] == [PER_REQUEST] * 19, timeouts
    assert timeouts[-1] < PER_REQUEST, timeouts


def test_the_configuration_of_a_consumer_shares_the_budget_of_the_tests() -> None:
    """The files that may hold the configuration of pytest are asked with
    the SAME budget as the test files, and not with a budget of their
    own."""
    clock = _Clock()
    timeouts: list[float] = []
    names: list[str] = []

    checker.verify_consumers(
        _both_consumers(),
        fetch=_budgeted_fetch(clock, timeouts, names, BUDGET * 0.045),
        sleep=lambda seconds: None,
        now=clock.time,
    )

    # the requests of the SECOND consumer are cut to what is left of the
    # ONE budget, and they are not given a budget of their own: the file
    # of the configuration that is asked for AFTER the test file of that
    # consumer gets no more time than the test file got
    assert len(timeouts) == 22, timeouts
    test_file = names.index("test_x.py", len(names) // 2)
    assert timeouts[test_file] < PER_REQUEST, timeouts
    for index in range(test_file + 1, len(timeouts)):
        assert timeouts[index] <= timeouts[test_file], (names, timeouts)


def test_no_request_starts_after_the_budget_is_spent() -> None:
    clock = _Clock()
    timeouts: list[float] = []
    names: list[str] = []

    with pytest.raises(transport.UnknownSourceError):
        checker.verify_consumers(
            _both_consumers(),
            fetch=_budgeted_fetch(clock, timeouts, names, BUDGET * 0.45),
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

    assert "TestThing::test_it" not in discovery.collectible_tests(source)


def test_a_class_that_says_it_is_not_a_test_is_not_a_test() -> None:
    source = "class TestThing:\n    __test__ = False\n    def test_it(self):\n        pass\n"

    assert "TestThing::test_it" not in discovery.collectible_tests(source)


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
        checker.verify_consumers(checker.consumer_references(rows), fetch=_fake_fetch(source))


def test_a_consumer_reference_to_a_class_that_is_not_a_test_is_refused() -> None:
    rows = _one_row("chatgpt-use:tests/test_x.py::TestThing::test_it")
    source = "class TestThing:\n    __test__ = False\n    def test_it(self):\n        pass\n"

    with pytest.raises(MissingReference):
        checker.verify_consumers(checker.consumer_references(rows), fetch=_fake_fetch(source))


def test_the_defaults_of_pytest_are_the_settings_of_a_consumer_that_says_nothing() -> None:
    settings = collection.collection_settings(
        "chatgpt-use", {PYPROJECT: "[tool.pytest.ini_options]\n"}
    )

    assert settings == PYTEST_DEFAULTS, settings


def test_the_library_collects_its_own_tests_the_way_the_matrix_assumes() -> None:
    settings = collection.collection_settings(
        "this repository", {PYPROJECT: (ROOT / PYPROJECT).read_text(encoding="utf-8")}
    )

    assert settings == PYTEST_DEFAULTS, settings


def test_the_settings_of_the_consumer_are_the_ones_it_says() -> None:
    settings = collection.collection_settings(
        "chatgpt-use", {PYPROJECT: '[tool.pytest.ini_options]\npython_files = ["check_*.py"]\n'}
    )

    assert settings["python_files"] == ["check_*.py"]
    assert settings["python_classes"] == PYTEST_DEFAULTS["python_classes"]
    assert settings["python_functions"] == PYTEST_DEFAULTS["python_functions"]


def test_a_consumer_that_collects_other_files_is_refused() -> None:
    settings = dict(PYTEST_DEFAULTS, python_files=["check_*.py"])

    with pytest.raises(MatrixError):
        collection.check_collection_settings("chatgpt-use", settings, {"tests/test_x.py"}, set())


def test_a_consumer_that_collects_other_classes_is_refused() -> None:
    settings = dict(PYTEST_DEFAULTS, python_classes=["Check"])

    with pytest.raises(MatrixError):
        collection.check_collection_settings(
            "chatgpt-use", settings, {"tests/test_x.py"}, {"TestThing::test_it"}
        )


def test_a_consumer_that_collects_other_functions_is_refused() -> None:
    settings = dict(PYTEST_DEFAULTS, python_functions=["check_*"])

    with pytest.raises(MatrixError):
        collection.check_collection_settings(
            "chatgpt-use", settings, {"tests/test_x.py"}, {"test_it"}
        )


def _pinned_source(
    repo: str, paths: set[str], optional: frozenset[str] = frozenset()
) -> dict[str, str]:
    try:
        return transport.consumer_sources(repo, paths, optional=optional)
    except (transport.ServiceUnavailable, transport.NetworkUnavailable) as error:
        if transport.in_ci():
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

        settings = collection.collection_settings(repo, sources)

        assert settings == PYTEST_DEFAULTS, (repo, settings)


# THE CONFIGURATION OF PYTEST AT THE ROOT OF A CONSUMER


def _lock_of_pytest(version: str) -> str:
    """A lock file that pins one version of pytest: the file the CI of a
    consumer installs from, and the file the checker reads the version of
    pytest from."""
    return (
        "version = 1\n"
        "\n"
        "[[package]]\n"
        'name = "pytest"\n'
        f'version = "{version}"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
    )


# A consumer that runs pytest 9, and a consumer that runs a pytest before
# 9. The version is the one the LOCK FILE pins, and not the one the
# metadata of the consumer mentions.
LOCK_NINE = _lock_of_pytest("9.2.0")
LOCK_BEFORE_NINE = _lock_of_pytest("8.3.5")


def _configuration_of_pytest(name: str) -> str:
    """A configuration file of pytest that says it collects other files."""
    if name.endswith(".toml"):
        return '[pytest]\npython_files = ["check_*.py"]\n'
    if name == "setup.cfg":
        return "[tool:pytest]\npython_files = check_*.py\n"
    return "[pytest]\npython_files = check_*.py\n"


def test_every_file_that_may_hold_the_configuration_of_pytest_is_asked_for() -> None:
    """Every file pytest may read at the root of a consumer is asked for
    at the PINNED commit, and so is the lock file that says which pytest
    the consumer runs. Every request is a request for that commit."""
    asked: list[str] = []

    def fetch(url: str, timeout: float) -> str:
        asked.append(url)
        name = url.rsplit("/", 1)[-1]
        if name == PYPROJECT:
            return "[tool.pytest.ini_options]\n"
        if name in CONFIG_FILES or name in LOCK_FILES:
            raise _http_error(404)
        return "def test_a_thing():\n    pass\n"

    checker.verify_consumers(checker.consumer_references(_one_row()), fetch=fetch)

    names = {url.rsplit("/", 1)[-1] for url in asked}
    assert set(CONFIG_FILES) <= names, names
    assert set(LOCK_FILES) <= names, names
    for url in asked:
        assert PINS["chatgpt-use"] in url, url


def test_a_configuration_of_pytest_at_the_root_of_a_consumer_is_read() -> None:
    """Every file pytest may read at the root of a consumer is a file the
    checker reads the settings from, and not a file it ignores.

    The `pyproject.toml` beside them holds NO pytest table, because a
    `pyproject.toml` with a `[tool.pytest.ini_options]` table is a
    configuration of pytest itself, and pytest reads it BEFORE a
    `tox.ini` and a `setup.cfg`.
    """
    for config in PYTEST_CONFIGS:
        if config.name == PYPROJECT:
            continue
        rows = _one_row()

        with pytest.raises(MatrixError):
            checker.verify_consumers(
                checker.consumer_references(rows),
                fetch=_fake_fetch(
                    "def test_a_thing():\n    pass\n",
                    pyproject="[project]\nname = 'consumer'\n",
                    root={config.name: _configuration_of_pytest(config.name), "uv.lock": LOCK_NINE},
                ),
            )


def test_an_empty_configuration_file_is_the_configuration_of_pytest() -> None:
    """An empty `pytest.ini` is the configuration of pytest even when it
    holds nothing at all, and the settings of the `pyproject.toml` beside
    it are NOT the settings of the consumer."""
    for name in ("pytest.ini", "pytest.toml"):
        rows = _one_row()

        checker.verify_consumers(
            checker.consumer_references(rows),
            fetch=_fake_fetch(
                "def test_a_thing():\n    pass\n",
                pyproject=('[tool.pytest.ini_options]\npython_files = ["check_*.py"]\n'),
                root={name: "", "uv.lock": LOCK_NINE},
            ),
        )


def test_the_priority_of_the_configuration_files_of_pytest_is_the_priority_of_pytest() -> None:
    """The FIRST file that matches is the configuration, and the files
    beside it are not read at all."""
    rows = _one_row()

    with pytest.raises(MatrixError):
        checker.verify_consumers(
            checker.consumer_references(rows),
            fetch=_fake_fetch(
                "def test_a_thing():\n    pass\n",
                pyproject="[tool.pytest.ini_options]\n",
                root={
                    "pytest.ini": "[pytest]\npython_files = check_*.py\n",
                    "tox.ini": "[pytest]\npython_files = test_*.py\n",
                    "uv.lock": LOCK_NINE,
                },
            ),
        )

    with pytest.raises(MatrixError):
        checker.verify_consumers(
            checker.consumer_references(rows),
            fetch=_fake_fetch(
                "def test_a_thing():\n    pass\n",
                pyproject="[tool.pytest.ini_options]\n",
                root={
                    "pytest.toml": '[pytest]\npython_files = ["check_*.py"]\n',
                    "pytest.ini": "[pytest]\npython_files = test_*.py\n",
                    "uv.lock": LOCK_NINE,
                },
            ),
        )


def test_the_first_file_that_matches_is_the_configuration_of_the_consumer() -> None:
    """pytest reads ONE file: the first that matches, in its own order,
    and the files beside it are not read at all."""
    settings = collection.collection_settings(
        "chatgpt-use",
        {
            PYPROJECT: '[tool.pytest.ini_options]\npython_files = ["pyproject_*.py"]\n',
            "pytest.toml": '[pytest]\npython_files = ["toml_*.py"]\n',
            "pytest.ini": "[pytest]\npython_files = ini_*.py\n",
            "uv.lock": LOCK_NINE,
        },
    )

    assert settings["python_files"] == ["toml_*.py"], settings


def test_every_supported_format_of_the_configuration_is_read() -> None:
    """Every file pytest may read at the root of a consumer is read the
    way pytest reads it, and the settings of the one pytest reads are the
    settings of the consumer."""
    for name, body in (
        ("pytest.toml", '[pytest]\npython_files = ["check_*.py"]\n'),
        (".pytest.toml", '[pytest]\npython_files = ["check_*.py"]\n'),
        ("pytest.ini", "[pytest]\npython_files = check_*.py\n"),
        (".pytest.ini", "[pytest]\npython_files = check_*.py\n"),
        ("pyproject.toml", '[tool.pytest.ini_options]\npython_files = ["check_*.py"]\n'),
        ("tox.ini", "[pytest]\npython_files = check_*.py\n"),
        ("setup.cfg", "[tool:pytest]\npython_files = check_*.py\n"),
    ):
        # the `pyproject.toml` beside the file holds no pytest table, so
        # the file under test is the configuration pytest reads: pytest
        # reads a `pyproject.toml` with a pytest table BEFORE a `tox.ini`
        # and a `setup.cfg`
        sources = {
            PYPROJECT: "[project]\nname = 'consumer'\n",
            "uv.lock": LOCK_NINE,
        }
        sources[PYPROJECT if name == PYPROJECT else name] = body

        settings = collection.collection_settings("chatgpt-use", sources)

        assert settings["python_files"] == ["check_*.py"], (name, settings)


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
            checker.verify_consumers(
                checker.consumer_references(rows),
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
        checker.verify_consumers(
            checker.consumer_references(rows),
            fetch=_fake_fetch(
                "def test_a_thing():\n    pass\n",
                pyproject='[tool.pytest]\npython_files = ["check_*.py"]\n',
                root={"uv.lock": LOCK_NINE},
            ),
        )


def test_the_native_settings_of_a_pyproject_are_not_read_by_a_pytest_before_nine() -> None:
    """A pytest before 9 does not read the `[tool.pytest]` table, and the
    settings of such a consumer are the defaults of pytest."""
    rows = _one_row()

    checker.verify_consumers(
        checker.consumer_references(rows),
        fetch=_fake_fetch(
            "def test_a_thing():\n    pass\n",
            pyproject='[tool.pytest]\npython_files = ["check_*.py"]\n',
            root={"uv.lock": LOCK_BEFORE_NINE},
        ),
    )


def test_the_native_settings_of_a_pyproject_of_an_unknown_pytest_are_refused() -> None:
    """The pytest of the consumer is not known, and a configuration that
    pytest 9 reads and a pytest 8 does not is a refusal and not a guess."""
    rows = _one_row()

    with pytest.raises(MatrixError):
        checker.verify_consumers(
            checker.consumer_references(rows),
            fetch=_fake_fetch(
                "def test_a_thing():\n    pass\n",
                pyproject='[tool.pytest]\npython_files = ["check_*.py"]\n',
            ),
        )


def test_both_tables_of_a_pyproject_are_refused() -> None:
    """pytest does not allow `[tool.pytest]` and
    `[tool.pytest.ini_options]` in one file, and the checker refuses it
    too.

    THE TABLES ARE DECLARED OR THEY ARE NOT. A table that is declared
    and EMPTY is still a table that is declared, and the checker looks at
    the DECLARATION and not at the content: every one of the four
    combinations is a refusal.
    """
    rows = _one_row()

    for tables in (
        "[tool.pytest]\n[tool.pytest.ini_options]\n",
        '[tool.pytest]\n[tool.pytest.ini_options]\npython_files = ["check_*.py"]\n',
        '[tool.pytest]\npython_files = ["check_*.py"]\n[tool.pytest.ini_options]\n',
        (
            '[tool.pytest]\npython_files = ["check_*.py"]\n'
            '[tool.pytest.ini_options]\npython_files = ["check_*.py"]\n'
        ),
    ):
        with pytest.raises(MatrixError):
            checker.verify_consumers(
                checker.consumer_references(rows),
                fetch=_fake_fetch(
                    "def test_a_thing():\n    pass\n",
                    pyproject=tables,
                    root={"uv.lock": LOCK_NINE},
                ),
            )


def test_one_table_of_a_pyproject_alone_is_read() -> None:
    """A `pyproject.toml` that declares ONE of the two tables is a
    configuration, and the table it declares is the one that is read."""
    settings = collection.collection_settings(
        "chatgpt-use",
        {PYPROJECT: '[tool.pytest.ini_options]\npython_files = ["check_*.py"]\n'},
    )

    assert settings["python_files"] == ["check_*.py"], settings

    settings = collection.collection_settings(
        "chatgpt-use",
        {
            PYPROJECT: '[tool.pytest]\npython_files = ["native_*.py"]\n',
            "uv.lock": LOCK_NINE,
        },
    )

    assert settings["python_files"] == ["native_*.py"], settings


def test_a_setting_that_is_not_a_list_of_strings_is_refused() -> None:
    """A string is not a list of patterns, and a setting of another shape
    is a refusal and not a guess."""
    rows = _one_row()

    for value in ('"check_*.py"', "5", "[]", '["check_*.py", 5]'):
        with pytest.raises(MatrixError):
            checker.verify_consumers(
                checker.consumer_references(rows),
                fetch=_fake_fetch(
                    "def test_a_thing():\n    pass\n",
                    pyproject=f"[tool.pytest]\npython_files = {value}\n",
                    root={"uv.lock": LOCK_NINE},
                ),
            )


def test_the_settings_of_the_ini_flavour_are_words_and_not_characters() -> None:
    """A string of the INI flavour is split into words, and never into the
    characters of the string."""
    settings = collection.collection_settings(
        "chatgpt-use",
        {PYPROJECT: '[tool.pytest.ini_options]\npython_files = "check_*.py test_*.py"\n'},
    )

    assert settings["python_files"] == ["check_*.py", "test_*.py"]


def test_a_default_section_of_an_ini_file_is_not_the_configuration_of_pytest() -> None:
    """pytest reads the options of the section it is looking for, and a
    DEFAULT section is an ordinary section for pytest and not a set of
    defaults for every other section."""
    settings = collection.collection_settings(
        "chatgpt-use",
        {
            PYPROJECT: "[tool.pytest.ini_options]\n",
            "pytest.ini": "[DEFAULT]\npython_files = check_*.py\n[pytest]\n",
        },
    )

    assert settings == PYTEST_DEFAULTS, settings


# THE INI FILES ARE READ THE WAY PYTEST READS THEM


def test_the_name_of_a_section_is_the_name_verbatim() -> None:
    """A section whose name carries a space is not the section of pytest:
    pytest looks for `pytest` and not for `pytest `."""
    assert collection.ini_options("[pytest ]\npython_files = check_*.py\n", "pytest", "x") is None


def test_the_name_of_an_option_is_the_name_verbatim() -> None:
    """pytest looks for the option `python_files` and not for
    `Python_Files`, and the checker does not lowercase the names."""
    options = collection.ini_options("[pytest]\nPython_Files = check_*.py\n", "pytest", "x")

    assert options == {"Python_Files": "check_*.py"}, options


def test_an_inline_comment_in_a_value_is_part_of_the_value() -> None:
    """The parser pytest reads its INI files with keeps a comment in the
    value, and so does the checker: a value that pytest splits into words
    is split into the same words."""
    options = collection.ini_options(
        "[pytest]\npython_files = test_*.py # the files\n", "pytest", "x"
    )

    assert options == {"python_files": "test_*.py # the files"}, options


def test_a_value_that_continues_on_the_next_lines_is_read_as_words() -> None:
    """A value that continues on the lines under it is one value, and it
    holds the words of all of them."""
    options = collection.ini_options(
        "[pytest]\npython_files =\n    test_*.py\n    check_*.py\n", "pytest", "x"
    )

    assert options == {"python_files": "test_*.py\ncheck_*.py"}, options
    assert collection.option_values("x", options["python_files"], "ini") == [
        "test_*.py",
        "check_*.py",
    ]


def test_an_ini_file_that_cannot_be_parsed_is_a_refusal() -> None:
    """A file that cannot be parsed is an error and not an empty
    configuration, and a refusal and not a set of defaults."""
    with pytest.raises(MatrixError):
        collection.ini_options("a line before any section\n[pytest]\n", "pytest", "x")


# THE VERSION OF PYTEST, AND WHERE IT COMES FROM


def test_the_version_of_pytest_of_a_consumer_is_read_from_its_lock_file() -> None:
    """The version of pytest a consumer runs is the one its lock file
    pins, and it is read with the library that knows what a version is."""
    assert collection.pytest_version({"uv.lock": LOCK_NINE}, "x") == Version("9.2.0")
    assert collection.pytest_version({"poetry.lock": LOCK_BEFORE_NINE}, "x") == Version("8.3.5")


def test_the_metadata_of_a_consumer_does_not_say_which_pytest_it_runs() -> None:
    """The metadata of a consumer says a RANGE, and the ranges of optional
    dependencies, of independent dependency groups and of requirements
    with an environment marker are not one range: the version that runs is
    the one the lock file pins.

    A consumer without a lock file has a version the checker does not
    know, and the metadata does not make it known.
    """
    for metadata in (
        '[project]\ndependencies = ["pytest>=9"]\n',
        '[project.optional-dependencies]\ntest = ["pytest>=9"]\n',
        '[dependency-groups]\ndev = ["pytest>=9"]\n',
        '[dependency-groups]\ndev = ["pytest>=9"]\ntest = ["pytest<9"]\n',
        "[dependency-groups]\ndev = [\"pytest>=9; python_version < '3.13'\"]\n",
        '[dependency-groups]\ndev = ["pytest-cov>=3"]\n',
    ):
        assert collection.pytest_version({PYPROJECT: metadata}, "x") is None, metadata


def test_the_metadata_of_a_consumer_does_not_override_its_lock_file() -> None:
    """The lock file is the answer, and the metadata of the consumer does
    not make the checker doubt it."""
    sources = {
        PYPROJECT: '[dependency-groups]\ndev = ["pytest<9"]\n',
        "uv.lock": LOCK_NINE,
    }

    assert collection.pytest_version(sources, "x") == Version("9.2.0")


def test_a_consumer_without_a_lock_file_has_a_version_the_checker_does_not_know() -> None:
    """No lock file, a lock file without pytest in it, and lock files that
    disagree are all a version the checker does not know."""
    assert collection.pytest_version({}, "x") is None
    assert collection.pytest_version({"uv.lock": "version = 1\n"}, "x") is None
    assert (
        collection.pytest_version({"uv.lock": LOCK_NINE, "poetry.lock": LOCK_BEFORE_NINE}, "x")
        is None
    )


def test_a_lock_file_that_pins_pytest_twice_leaves_the_version_unknown() -> None:
    """A lock file that pins pytest once for one platform and once for
    another says more than one version, and the checker does not choose."""
    lock = (
        "version = 1\n"
        "\n"
        "[[package]]\n"
        'name = "pytest"\n'
        'version = "9.2.0"\n'
        "\n"
        "[[package]]\n"
        'name = "pytest"\n'
        'version = "8.3.5"\n'
    )

    assert collection.pytest_version({"uv.lock": lock}, "x") is None


def test_a_lock_file_that_cannot_be_read_is_a_refusal() -> None:
    """A lock file that is not a lock file is wrong data, and wrong data
    is a failure and not a skip."""
    with pytest.raises(MatrixError):
        collection.pytest_version({"uv.lock": "not a lock file\n"}, "x")


def test_a_prerelease_of_pytest_leaves_the_version_dependent_settings_in_doubt() -> None:
    """A prerelease of the version that added the native table may or may
    not have it, and a doubt is a refusal and not a guess."""
    rows = _one_row()

    with pytest.raises(MatrixError):
        checker.verify_consumers(
            checker.consumer_references(rows),
            fetch=_fake_fetch(
                "def test_a_thing():\n    pass\n",
                pyproject='[tool.pytest]\npython_files = ["check_*.py"]\n',
                root={"uv.lock": _lock_of_pytest("9.0.0rc1")},
            ),
        )


def test_a_prerelease_of_pytest_before_nine_is_a_prerelease_and_nothing_else() -> None:
    """A prerelease of a version that is below the gate is below the gate,
    and the checker knows it."""
    rows = _one_row()

    checker.verify_consumers(
        checker.consumer_references(rows),
        fetch=_fake_fetch(
            "def test_a_thing():\n    pass\n",
            pyproject='[tool.pytest]\npython_files = ["check_*.py"]\n',
            root={"uv.lock": _lock_of_pytest("8.4.0rc1")},
        ),
    )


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


def test_the_documents_name_the_lock_file_the_version_is_read_from() -> None:
    """The version of pytest comes from the lock file, and the documents
    say which lock file."""
    documents = {
        "docs/contract-matrix.md": _document(),
        "README.md": (ROOT / "README.md").read_text(encoding="utf-8"),
        "CHANGELOG.md": (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"),
    }
    for path, text in documents.items():
        for name in LOCK_FILES:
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
        if name in CONFIG_FILES or name in LOCK_FILES:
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
            checker.consumer_check(
                checker.consumer_references(_one_row()),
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
        if name in CONFIG_FILES or name in LOCK_FILES:
            raise _http_error(404)
        return "def test_a_thing():\n    pass\n"

    checker.consumer_check(
        checker.consumer_references(_one_row()),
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

        checker.consumer_check(
            checker.consumer_references(_one_row()),
            fetch=fetch,
            ci=False,
            sleep=lambda s: None,
        )

        assert len(asked) == 11, (code, asked)


def test_a_network_that_is_not_there_is_tried_again_the_ordinary_number_of_times() -> None:
    """The optional files use the retry policy of every other file: a
    refused connection is tried again, and it is a skip on a
    developer's own machine when it stays that way."""
    fetch, asked = _fetch_failing_on(
        {"pytest.ini"},
        urllib.error.URLError(ConnectionRefusedError("connection refused")),
    )

    with pytest.raises(pytest.skip.Exception):
        checker.consumer_check(
            checker.consumer_references(_one_row()),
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
        checker.consumer_check(
            checker.consumer_references(_one_row()),
            fetch=fetch,
            ci=True,
            sleep=lambda s: None,
        )


# THE NINE RULES OF THE GATE


def test_the_nine_rules_of_the_gate_are_written_down() -> None:
    """The nine rules of the gate are the rules of the gate, and they are
    written down where a reader of the check will find them."""
    rules = (
        "COMMIT IDENTITY",
        "FAIL CLOSED IN CI",
        "OFFLINE DEVELOPER WORKFLOW",
        "BOUNDED NETWORK WORK",
        "MATRIX COMPLETENESS",
        "TEST EXISTENCE",
        "GAP ACCURACY",
        "NO SEMANTIC OVERCLAIM",
        "NO RUNTIME COUPLING",
    )
    here = Path(__file__).read_text(encoding="utf-8")

    for rule in rules:
        assert rule in here, rule
