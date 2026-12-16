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
   Only the files the document NAMES are asked for, with that one
   budget, and none of them starts a request after the budget is spent.
   The names of the table and the names of the prose are ONE set of
   names, and a file that is named in two places is asked for ONCE.
5. MATRIX COMPLETENESS. Every row of the matrix is a valid row of four
   cells, every contract area of the library is named, and every contract
   test that was chosen is named in the row of its contract.
6. REFERENCE IDENTITY. A reference names ONE file and ONE declaration in
   it, under the naming convention of the two repositories: a top-level
   function whose name starts with `test_`, or a method named `test_` of
   a top-level class whose name starts with `Test`, and not a nested
   function, and not a file. The names are read with the parser of Python
   and no code of a consumer is run.
7. GAP ACCURACY. The gaps are an exact list, and not a list that may
   carry anything else.
8. NO SEMANTIC OVERCLAIM. The matrix says where a contract is written
   down and what checks it. It does not prove that two consumers mean
   the same thing by it, it does not prove that pytest collects the test
   it names, and it does not prove that the test it names runs this
   library at all.
9. NO RUNTIME COUPLING. This gate is documentation and tests. It changes
   no runtime API, no supervisor behaviour and no process ownership.

THE CHECKER IS A STATIC INVENTORY, AND NOT A SIMULATOR OF PYTEST. It
proves that a row of the matrix is well formed, that a reference names a
file and ONE name in it, and that a DECLARATION with that name is in that
file at the pinned commit. It does NOT prove that pytest COLLECTS that
declaration: the configuration of pytest, the `conftest.py` of a consumer,
its plugins, its hooks, its `testpaths` and its `norecursedirs` are the
business of the pytest of the consumer, in the environment of the
consumer. Proving that is the work of the CI of the consumers themselves,
and not of a static checker in this repository.

WHAT IS CHECKED AND WHAT IS NOT: the EXISTENCE of a declaration is
checked, and the MEANING of a test is not. A test that exists may check
something else than the contract of the row that names it, and no name in
a file proves that it does. The matrix says which test belongs to which
contract, and a human reads the two. And the matrix is an INVENTORY and not yet a
cross-repository compatibility gate: the consumers pin a RELEASED wheel,
so a change made here reaches a consumer when it is released and the
consumer bumps its pin. The enforcement is the work of `chatgpt-use` #85
and `agent-isolation` #86.

THE IMPLEMENTATION OF THE CHECK IS NOT IN THIS FILE. It is in the package
`tools/contract_matrix`, in four parts: the parsing and the discovery of
the map and of the declarations it names (`discovery`), the network
(`transport`), the check itself (`checker`), and the names, the pins and
the shape of the map (`config`). This file holds the tests of that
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

from contract_matrix import checker, discovery, transport
from contract_matrix.config import (
    ATTEMPTS,
    BUDGET,
    COMMIT,
    CONTRACT_TESTS,
    HEADERS,
    MATRIX,
    PER_REQUEST,
    PINS,
    ROOT,
)
from contract_matrix.discovery import MatrixError, MissingReference

NL = "\n"

# The gates over the DOCUMENTS are not contract areas of the library: they
# check a map of contracts, and not a promise of the package, so the map
# of the contracts does not name them.  The list is here and not a
# wildcard: a file that is added to it has to say why it is a gate over a
# document and not a contract of the library.
GATES_OVER_DOCUMENTS = (
    "test_contract_matrix.py",
    "test_compatibility_matrix.py",
    # The release audit checks a SNAPSHOT of the release and not a promise
    # of the package: the map of the contracts does not name it.
    "test_release_audit.py",
    # The workflows of the audit are the orchestration of that snapshot and
    # not a promise of the package: the map of the contracts does not name
    # them either.
    "test_release_audit_workflow.py",
)


def test_every_gate_of_the_release_audit_is_declared_as_a_gate() -> None:
    """The tests of the release audit check a SNAPSHOT of the release and
    not a promise of the package, and every one of them is declared as a
    gate over a document: a file that checks the snapshot and is not
    declared is a gate that the map of the contracts does not know about."""
    declared = set(GATES_OVER_DOCUMENTS)
    files = {path.name for path in (ROOT / "tests").glob("test_release_audit*.py")}
    assert files
    assert files <= declared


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


def _document_with_prose(rows: list[list[str]], prose: list[str]) -> str:
    """A document whose differences section names the tests of the
    consumers, in the prose and not in the table."""
    return _document_with(rows).replace("- THE TREE.", NL.join(prose))


def _fake_fetch(body: str):
    """A fetch that answers the same body for every file it is asked
    for: the checker asks for the files the matrix names, and for nothing
    else."""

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


def _key(reference: discovery.Reference) -> tuple[str, str, str]:
    """What makes a reference the SAME reference: the consumer, the
    file and the declaration - and not the place it stands in."""
    return (reference.repo, reference.path, reference.name)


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
    text = _document_with(
        [
            [
                "A contract",
                _library_reference(),
                "`chatgpt-use:tests/python/test_process_kit.py::test_a_thing`",
                "-",
            ]
        ]
    )

    with pytest.raises(MissingReference):
        checker.verify_consumers(
            discovery.document_references(text),
            fetch=_fake_fetch("def another_test():\n    pass\n"),
        )


def test_a_consumer_reference_that_is_there_is_accepted() -> None:
    text = _document_with(
        [
            [
                "A contract",
                _library_reference(),
                "`chatgpt-use:tests/python/test_process_kit.py::test_a_thing`",
                "`agent-isolation:tests/test_proc.py::test_another_thing`",
            ]
        ]
    )

    checker.verify_consumers(
        discovery.document_references(text),
        fetch=_fake_fetch("def test_a_thing():\n    pass\n\ndef test_another_thing():\n    pass\n"),
    )


def test_every_library_name_in_the_matrix_exists_here() -> None:
    rows = discovery.rows(_document())
    library = discovery.library_references(rows)

    assert library, "the matrix names no library test at all"
    checker.check_library_tests(rows)


def test_every_contract_area_of_the_library_is_in_the_matrix() -> None:
    """A contract area the library proves and the matrix does not name is a
    contract nobody is watching: the matrix has to grow with the suite.

    The FILE is named and not every test in it: a file holds the contract
    tests and the auxiliary ones, and the matrix names the contract.
    """
    library = discovery.library_references(discovery.rows(_document()))
    named = {reference.partition("::")[0] for reference in library}

    for path in sorted((ROOT / "tests").glob("test_*.py")):
        if path.name in GATES_OVER_DOCUMENTS:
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
            assert name in discovery.declared_tests(source), f"{contract}: {reference}"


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
    checker.consumer_check(_document())


def test_every_consumer_reference_of_the_document_exists_at_the_pinned_commit() -> None:
    """A reference in the prose is a reference too: the differences
    section names tests, and those names are IN the check of the
    document - not in a check of their own."""
    references = discovery.document_references(_document())

    assert references["chatgpt-use"], "the document names no consumer test at all"
    assert references["agent-isolation"], "the document names no consumer test at all"


def test_the_references_of_the_prose_are_in_the_check_of_the_document() -> None:
    """The prose of the document names tests of the consumers, and
    those names are checked the one way the table is checked: the union
    of the table and the prose is what the check walks."""
    prose = discovery.prose_references(_document())
    everything = discovery.document_references(_document())

    for repo, found in prose.items():
        assert found, repo
        for reference in found:
            assert _key(reference) in {_key(one) for one in everything[repo]}, reference


def test_the_table_of_the_matrix_is_in_the_check_of_the_document() -> None:
    table = discovery.table_references(_document())
    everything = discovery.document_references(_document())

    for repo, found in table.items():
        for reference in found:
            assert _key(reference) in {_key(one) for one in everything[repo]}, reference


def test_the_whole_chain_of_the_check_walks_the_names_of_the_prose() -> None:
    """The PUBLIC way in - `consumer_check` - walks the names of the
    prose as well as the names of the table.

    This is the whole chain in one test: the document is read, the names
    of the table and of the prose become ONE set of names, the file is
    asked for at the pinned commit ONCE, and a name of the prose that is
    not there is a FAILURE that says WHERE the name stands. A wiring
    that loses the prose between the reading of the document and this
    entry point would leave the document green with a stale name in it.
    """
    asked: list[str] = []

    def fetch(url: str, timeout: float) -> str:
        asked.append(url)
        return "def test_a_thing():\n    pass\n\ndef test_another_thing():\n    pass\n"

    # A name of the prose ALONE, that is there, passes.
    only_prose = _document_with_prose(
        [["A contract", _library_reference(), "-", "-"]],
        ["- The tree is " + _consumer_reference("chatgpt-use", "test_a_thing") + "."],
    )

    checker.consumer_check(only_prose, fetch=fetch, ci=False)

    assert len(asked) == 1, asked
    assert PINS["chatgpt-use"] in asked[0], asked

    # A file that the table names and the prose names too is asked for
    # ONCE, and every name of it is looked for in what came back.
    asked.clear()
    both = _document_with_prose(
        [
            [
                "A contract",
                _library_reference(),
                _consumer_reference("chatgpt-use", "test_a_thing"),
                "-",
            ]
        ],
        ["- The tree is " + _consumer_reference("chatgpt-use", "test_another_thing") + "."],
    )

    checker.consumer_check(both, fetch=fetch, ci=False)

    assert len(asked) == 1, asked

    # A name of the prose that is NOT at the pinned commit is a failure,
    # and the error says where the name stands, which consumer it is,
    # which file it names and which name it names.
    stale = _document_with_prose(
        [["A contract", _library_reference(), "-", "-"]],
        [
            "- The tree is "
            + _consumer_reference("chatgpt-use", "test_a_name_that_is_not_there")
            + "."
        ],
    )

    with pytest.raises(pytest.fail.Exception) as failure:
        checker.consumer_check(stale, fetch=fetch, ci=False)

    message = str(failure.value)
    assert "The differences" in message, message
    assert "line" in message, message
    assert "chatgpt-use" in message, message
    assert "tests/python/test_process_kit.py" in message, message
    assert "test_a_name_that_is_not_there" in message, message


def test_a_reference_of_the_prose_is_checked_the_way_a_reference_of_the_table_is() -> None:
    """A name of the prose is a name: it is asked for of the server and
    the declaration is looked for in the file it names."""
    text = _document_with_prose(
        [["A contract", _library_reference(), "-", "-"]],
        ["- The tree is `chatgpt-use:tests/python/test_process_kit.py::test_a_thing`."],
    )

    checker.verify_consumers(
        discovery.document_references(text),
        fetch=_fake_fetch("def test_a_thing():\n    pass\n"),
    )


def test_a_prose_reference_to_a_name_that_is_not_there_is_a_failure() -> None:
    """A name of the prose that is not at the pinned commit is a
    failure, and the error says WHERE the name stands."""
    text = _document_with_prose(
        [["A contract", _library_reference(), "-", "-"]],
        ["- The tree is `chatgpt-use:tests/python/test_process_kit.py::test_a_thing`."],
    )

    with pytest.raises(MissingReference) as failure:
        checker.verify_consumers(
            discovery.document_references(text),
            fetch=_fake_fetch("def another_thing():\n    pass\n"),
        )

    message = str(failure.value)
    assert "The differences" in message, message
    assert "line" in message, message
    assert "chatgpt-use" in message, message
    assert "tests/python/test_process_kit.py" in message, message
    assert "test_a_thing" in message, message


def test_a_prose_reference_to_a_file_that_is_not_there_is_a_failure() -> None:
    """A file of the prose that is not at the pinned commit is a
    failure, and not a skip: the server answered."""
    text = _document_with_prose(
        [["A contract", _library_reference(), "-", "-"]],
        ["- The tree is `chatgpt-use:tests/python/test_process_kit.py::test_a_thing`."],
    )

    with pytest.raises(pytest.fail.Exception):
        checker.consumer_check(text, fetch=_failing_fetch(_http_error(404)), ci=False)


def test_a_file_that_is_named_twice_is_asked_for_once() -> None:
    """The table and the prose name one file: the file is asked for
    once, and every name of it is looked for in what came back."""
    asked: list[str] = []

    def fetch(url: str, timeout: float) -> str:
        asked.append(url)
        return "def test_a_thing():\n    pass\n\ndef test_another_thing():\n    pass\n"

    text = _document_with_prose(
        [
            [
                "A contract",
                _library_reference(),
                "`chatgpt-use:tests/python/test_process_kit.py::test_a_thing`",
                "-",
            ]
        ],
        ["- The tree is `chatgpt-use:tests/python/test_process_kit.py::test_another_thing`."],
    )

    checker.verify_consumers(discovery.document_references(text), fetch=fetch)

    assert len(asked) == 1, asked
    names = {reference.name for reference in discovery.document_references(text)["chatgpt-use"]}
    assert names == {"test_a_thing", "test_another_thing"}, names


def test_a_prose_reference_that_may_leave_the_tests_is_refused_before_a_request() -> None:
    """A name of the prose is refused the way a name of the table is
    refused: before anything is asked of a server."""
    asked: list[str] = []

    def fetch(url: str, timeout: float) -> str:
        asked.append(url)
        return "def test_a_thing():\n    pass\n"

    text = _document_with_prose(
        [["A contract", _library_reference(), "-", "-"]],
        ["- The tree is `chatgpt-use:tests/../src/test_x.py::test_a_thing`."],
    )

    with pytest.raises(MatrixError):
        checker.verify_consumers(discovery.document_references(text), fetch=fetch)

    assert not asked, asked


def test_a_reference_of_the_table_is_still_checked() -> None:
    """The table is checked as it was: a name of a row that is not at
    the pinned commit is a failure, and the error says the line of the
    row."""
    text = _document_with(
        [
            [
                "A contract",
                _library_reference(),
                "`chatgpt-use:tests/python/test_process_kit.py::test_a_thing`",
                "-",
            ]
        ]
    )

    with pytest.raises(MissingReference) as failure:
        checker.verify_consumers(
            discovery.document_references(text),
            fetch=_fake_fetch("def another_thing():\n    pass\n"),
        )

    assert "The matrix, line" in str(failure.value), failure.value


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


def _one_document(references: str = "chatgpt-use:tests/test_x.py::test_a_thing") -> str:
    """A document with a matrix of one row, with the consumer reference
    given."""
    return _document_with(
        [
            [
                "A contract",
                _library_reference(),
                f"`{references}`",
                "-",
            ]
        ]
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
    with pytest.raises(pytest.skip.Exception):
        checker.consumer_check(
            _one_document(),
            fetch=_failing_fetch(
                urllib.error.URLError(ConnectionRefusedError("connection refused"))
            ),
            ci=False,
            sleep=lambda s: None,
        )


def test_a_network_that_is_not_there_is_a_failure_in_ci() -> None:
    with pytest.raises(pytest.fail.Exception):
        checker.consumer_check(
            _one_document(),
            fetch=_failing_fetch(
                urllib.error.URLError(ConnectionRefusedError("connection refused"))
            ),
            ci=True,
            sleep=lambda s: None,
        )


def test_a_service_that_stays_down_is_a_failure_in_ci() -> None:
    with pytest.raises(pytest.fail.Exception):
        checker.consumer_check(
            _one_document(),
            fetch=_failing_fetch(_http_error(503)),
            ci=True,
            sleep=lambda s: None,
        )


def test_a_service_that_stays_down_is_a_failure_on_a_developers_machine() -> None:
    """A server that answered 503 and stayed down is NOT a network that
    is not there: the server was there and said no. A local skip would
    hide a GitHub that is unwell, and the offline skip is for a network
    and for nothing else."""
    with pytest.raises(pytest.fail.Exception):
        checker.consumer_check(
            _one_document(),
            fetch=_failing_fetch(_http_error(503)),
            ci=False,
            sleep=lambda s: None,
        )


def test_an_http_answer_that_says_no_is_a_failure_in_ci_and_out_of_it() -> None:
    for ci in (True, False):
        with pytest.raises(pytest.fail.Exception):
            checker.consumer_check(
                _one_document(),
                fetch=_failing_fetch(_http_error(404)),
                ci=ci,
                sleep=lambda s: None,
            )


def test_a_consumer_test_that_is_not_there_is_a_failure_in_ci_and_out_of_it() -> None:
    for ci in (True, False):
        with pytest.raises(pytest.fail.Exception):
            checker.consumer_check(
                _one_document(),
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


def test_a_function_of_the_module_is_a_declaration_under_the_convention() -> None:
    assert "test_a_thing" in discovery.declared_tests("def test_a_thing():\n    pass\n")


def test_a_method_of_a_class_is_a_declaration_under_the_convention() -> None:
    source = "class TestThing:\n    def test_a_thing(self):\n        pass\n"

    assert "TestThing::test_a_thing" in discovery.declared_tests(source)


def test_a_function_inside_a_function_is_not_a_declaration() -> None:
    source = "def outer():\n    def test_inner():\n        pass\n"

    assert "test_inner" not in discovery.declared_tests(source)


def test_a_method_of_a_class_without_the_prefix_is_not_a_declaration() -> None:
    source = "class Helper:\n    def test_it(self):\n        pass\n"

    assert "Helper::test_it" not in discovery.declared_tests(source)


def test_a_class_pytest_would_not_collect_holds_a_declaration_anyway() -> None:
    """The checker finds DECLARATIONS and does not judge what pytest
    collects. A class with an `__init__` holds a declaration under the
    convention, and the checker does not claim that pytest collects it:
    that is the business of the pytest of the consumer, in the
    environment of the consumer."""
    source = (
        "class TestThing:\n"
        "    def __init__(self):\n"
        "        pass\n"
        "    def test_it(self):\n"
        "        pass\n"
    )

    assert "TestThing::test_it" in discovery.declared_tests(source)


def test_a_function_without_the_test_prefix_is_not_a_declaration() -> None:
    assert "helper" not in discovery.declared_tests("def helper():\n    pass\n")


def test_a_file_that_is_not_python_is_a_refusal_and_not_an_empty_list() -> None:
    """A file the checker cannot read is a REFUSAL and not a file
    without tests: a file it could not parse proves nothing."""
    with pytest.raises(MatrixError):
        discovery.declared_tests("def test_a_thing(:\n    pass\n")


def test_a_consumer_reference_to_a_nested_function_is_refused() -> None:
    text = _one_document("chatgpt-use:tests/test_x.py::test_inner")

    with pytest.raises(MissingReference):
        checker.verify_consumers(
            discovery.document_references(text),
            fetch=_fake_fetch("def outer():\n    def test_inner():\n        pass\n"),
        )


def test_a_consumer_reference_to_a_method_of_a_class_without_the_prefix_is_refused() -> None:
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
    text = _one_document("chatgpt-use:tests/test_x.py::test_a_thing")

    with pytest.raises(MissingReference) as failure:
        checker.verify_consumers(
            discovery.document_references(text),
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
        with pytest.raises(pytest.fail.Exception):
            checker.consumer_check(
                _one_document(),
                fetch=_failing_fetch(ssl.SSLCertVerificationError("certificate verify failed")),
                ci=ci,
                sleep=lambda s: None,
            )


def test_an_error_the_checker_does_not_know_is_not_a_skip() -> None:
    for ci in (True, False):
        with pytest.raises(pytest.fail.Exception):
            checker.consumer_check(
                _one_document(),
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
        return (
            "def test_a_thing():\n    pass\n"
            "def test_another_thing():\n    pass\n"
            "def test_a_third_thing():\n    pass\n"
            "def test_a_fourth_thing():\n    pass\n"
        )

    return fetch


def _both_consumers() -> dict[str, list[discovery.Reference]]:
    """The references of four files of each of the two consumers."""
    return {
        "chatgpt-use": [
            discovery.reference("chatgpt-use:tests/test_x.py::test_a_thing"),
            discovery.reference("chatgpt-use:tests/test_y.py::test_another_thing"),
            discovery.reference("chatgpt-use:tests/test_z.py::test_a_third_thing"),
            discovery.reference("chatgpt-use:tests/test_w.py::test_a_fourth_thing"),
        ],
        "agent-isolation": [
            discovery.reference("agent-isolation:tests/test_x.py::test_a_thing"),
            discovery.reference("agent-isolation:tests/test_y.py::test_another_thing"),
            discovery.reference("agent-isolation:tests/test_z.py::test_a_third_thing"),
            discovery.reference("agent-isolation:tests/test_w.py::test_a_fourth_thing"),
        ],
    }


def test_the_budget_is_one_budget_for_the_two_consumers() -> None:
    clock = _Clock()
    timeouts: list[float] = []
    names: list[str] = []

    checker.verify_consumers(
        _both_consumers(),
        fetch=_budgeted_fetch(clock, timeouts, names, BUDGET * 0.12),
        sleep=lambda seconds: None,
        now=clock.time,
    )

    # four requests for each consumer: the four files the matrix names of
    # it, and nothing else
    assert len(timeouts) == 8, timeouts
    # the second consumer does not get a fresh budget: its last requests
    # are cut to what is left of the ONE budget
    assert timeouts[:7] == [PER_REQUEST] * 7, timeouts
    assert timeouts[-1] < PER_REQUEST, timeouts


def test_only_the_files_the_matrix_names_are_asked_for() -> None:
    """The checker asks for the files the matrix names, and for nothing
    else: a file nobody named is not a file of this check, and every
    request that is not asked for is one more way to fail."""
    asked: list[str] = []

    def fetch(url: str, timeout: float) -> str:
        asked.append(url.rsplit("/", 1)[-1])
        return "def test_a_thing():\n    pass\n"

    checker.verify_consumers(
        discovery.document_references(_one_document()),
        fetch=fetch,
        sleep=lambda seconds: None,
    )

    assert asked == ["test_x.py"], asked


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


# THE SERVER THAT ANSWERED, AND THE SERVER THAT IS NOT THERE


def _fetch_that_counts(asked: list[str], error: Exception):
    """A fetch that records every request it was given and answers the
    same error to each of them."""

    def fetch(url: str, timeout: float) -> str:
        asked.append(url)
        raise error

    return fetch


def test_a_server_that_answers_503_and_stays_down_is_a_failure_and_not_a_skip() -> None:
    """A server that answered and stayed down is NOT a network that is
    not there. The offline skip is for a network and for nothing else,
    and a 503 that hides under a skip is a GitHub that is unwell that
    nobody sees."""
    for ci in (True, False):
        with pytest.raises(pytest.fail.Exception):
            checker.consumer_check(
                _one_document(),
                fetch=_failing_fetch(_http_error(503)),
                ci=ci,
                sleep=lambda s: None,
            )


def test_a_server_that_answers_503_and_stays_down_is_tried_a_bounded_number_of_times() -> None:
    asked: list[str] = []
    with pytest.raises(pytest.fail.Exception):
        checker.consumer_check(
            _one_document(),
            fetch=_fetch_that_counts(asked, _http_error(503)),
            ci=False,
            sleep=lambda s: None,
        )

    assert len(asked) == ATTEMPTS, asked


def test_a_name_that_does_not_resolve_is_a_skip_locally_and_a_failure_in_ci() -> None:
    """There IS no network to ask: the name does not resolve. That is the
    one case a local run may skip, and in CI it is a failure."""
    error = urllib.error.URLError(socket.gaierror("the name does not resolve"))
    with pytest.raises(pytest.skip.Exception):
        checker.consumer_check(
            _one_document(),
            fetch=_failing_fetch(error),
            ci=False,
            sleep=lambda s: None,
        )
    with pytest.raises(pytest.fail.Exception):
        checker.consumer_check(
            _one_document(),
            fetch=_failing_fetch(error),
            ci=True,
            sleep=lambda s: None,
        )


def test_an_http_answer_that_says_no_is_a_failure_at_once_and_is_not_tried_again() -> None:
    """A 404 is the answer: the file is not there at the pinned commit,
    and no second try and no other commit is asked about it."""
    asked: list[str] = []
    with pytest.raises(pytest.fail.Exception):
        checker.consumer_check(
            _one_document(),
            fetch=_fetch_that_counts(asked, _http_error(404)),
            ci=False,
            sleep=lambda s: None,
        )

    assert len(asked) == 1, asked


# THE PATH OF A REFERENCE STAYS INSIDE THE TESTS


PATHS_OUTSIDE_THE_TESTS = (
    "tests/../src/test_fake.py",
    "tests/../../test_fake.py",
    "tests/./test_fake.py",
    "tests/python/../test_fake.py",
    "/etc/test_fake.py",
    "//tests/test_fake.py",
    "tests\\test_fake.py",
    "tests/test_fake.py?answer=1",
    "tests/test_fake.py#answer",
    "tests/%2e%2e/src/test_fake.py",
    "tests/test%2efake.py",
    "tests//test_fake.py",
    "tests/test_fake.py/",
    "src/test_fake.py",
)


@pytest.mark.parametrize("path", PATHS_OUTSIDE_THE_TESTS)
def test_a_reference_that_may_leave_the_tests_is_refused(path: str) -> None:
    """A reference names a file OF THE TESTS, and the path is looked at
    by its SEGMENTS and not by its first characters: a path that may
    leave the directory of the tests is refused."""
    reference = f"chatgpt-use:{path}::test_a_thing"

    with pytest.raises(MatrixError):
        discovery.check_shape(reference, path, "test_a_thing")


@pytest.mark.parametrize("path", PATHS_OUTSIDE_THE_TESTS)
def test_a_reference_that_may_leave_the_tests_is_not_asked_of_a_server(path: str) -> None:
    """The refusal comes BEFORE the network: a path that may not be
    fetched is not a request."""
    asked: list[str] = []

    with pytest.raises(MatrixError):
        checker.verify_consumers(
            {"chatgpt-use": [discovery.reference(f"chatgpt-use:{path}::test_a_thing")]},
            fetch=_fetch_that_counts(asked, AssertionError("a server was asked")),
            sleep=lambda s: None,
        )

    assert asked == [], asked


def test_a_library_reference_that_may_leave_the_tests_is_refused() -> None:
    text = _document_with([["A contract", "`tests/../src/test_fake.py::test_a_thing`", "-", "-"]])

    with pytest.raises(MatrixError):
        discovery.rows(text)


def test_a_consumer_reference_that_may_leave_the_tests_is_refused() -> None:
    text = _document_with(
        [
            [
                "A contract",
                _library_reference(),
                "`chatgpt-use:tests/../src/test_fake.py::test_a_thing`",
                "-",
            ]
        ]
    )

    with pytest.raises(MatrixError):
        discovery.rows(text)


def test_a_reference_of_the_differences_that_may_leave_the_tests_is_refused() -> None:
    """A reference in the prose is a reference, and it is checked the
    same way as a reference of the table."""
    text = _document() + "\n- A BAD ONE: `chatgpt-use:tests/../src/test_fake.py::test_a_thing`.\n"

    with pytest.raises(MatrixError):
        discovery.document_references(text)


def test_the_references_of_the_document_are_the_shape_the_table_accepts() -> None:
    """The references of the prose are the references of the table: the
    same check, and the same names."""
    references = discovery.document_references(_document())

    for found in references.values():
        for reference in found:
            discovery.check_shape(reference.text, reference.path, reference.name)


# THE MATRIX IS THE SET OF CONTRACTS THAT WAS CHOSEN


def test_a_contract_that_is_twice_is_refused() -> None:
    """Two rows with the same contract are not two contracts: the second
    one would overwrite the first, and the error names both lines."""
    text = _document_with(
        [
            ["A contract", _library_reference(), "-", "-"],
            ["A contract", _library_reference(), "-", "-"],
        ]
    )

    with pytest.raises(MatrixError) as failure:
        discovery.rows(text)

    assert "twice" in str(failure.value), failure.value


def test_a_contract_that_was_not_chosen_is_refused() -> None:
    """A row that was added by hand is a contract nobody watches."""
    text = _document_with([["A contract nobody chose", _library_reference(), "-", "-"]])

    with pytest.raises(MatrixError) as failure:
        discovery.check_contract_tests(text)

    assert "not chosen" in str(failure.value), failure.value


def test_a_contract_that_is_missing_is_refused() -> None:
    """A contract that was chosen and is not in the table is a contract
    nobody watches."""
    contract = next(iter(CONTRACT_TESTS))
    lines = [line for line in _document().splitlines() if not line.startswith(f"| {contract} |")]

    with pytest.raises(MatrixError) as failure:
        discovery.check_contract_tests("\n".join(lines))

    assert "no row for the contracts" in str(failure.value), failure.value
    assert contract in str(failure.value), failure.value


# THE NINE RULES OF THE GATE
def test_the_nine_rules_of_the_gate_are_written_down() -> None:
    """The nine rules of the gate are the rules of the gate, and they are
    written down where a reader of the check will find them: in the
    document of the map and in this file."""
    rules = (
        "COMMIT IDENTITY",
        "FAIL CLOSED IN CI",
        "OFFLINE DEVELOPER WORKFLOW",
        "BOUNDED NETWORK WORK",
        "MATRIX COMPLETENESS",
        "REFERENCE IDENTITY",
        "GAP ACCURACY",
        "NO SEMANTIC OVERCLAIM",
        "NO RUNTIME COUPLING",
    )
    here = Path(__file__).read_text(encoding="utf-8")
    document = _document()

    for rule in rules:
        assert rule in here, rule
        assert rule in document, rule


def _documents() -> dict[str, str]:
    """The three documents that describe the check."""
    return {
        "docs/contract-matrix.md": _document(),
        "README.md": (ROOT / "README.md").read_text(encoding="utf-8"),
        "CHANGELOG.md": (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"),
    }


def test_the_documents_do_not_promise_an_enforcement_that_is_not_there() -> None:
    """The map is an INVENTORY, and the documents say so. A promise
    that a change made here breaks a consumer's test today is a promise
    the gate does not keep, and the gate is what these documents are
    about."""
    for path, text in _documents().items():
        # the lines of a document are wrapped, and a phrase is not
        text = " ".join(text.split())
        assert "cross-repository compatibility gate" in text, path
        assert "a broken test, in the library and in the consumer" not in text, path
        assert "has to reach them as a broken test" not in text, path


def test_the_documents_say_what_the_checker_proves_and_what_it_does_not() -> None:
    """A checker that proves that a DECLARATION is there says so, and
    says that it does not prove that pytest collects it."""
    for path, text in _documents().items():
        # the lines of a document are wrapped, and a phrase is not
        text = " ".join(text.split())
        assert "DECLARATION" in text, path
        assert "runs no code of a consumer" in text, path


def test_the_documents_do_not_name_a_configuration_of_pytest() -> None:
    """The checker reads no configuration of pytest and opens no lock
    file, and the documents do not name one: a document that promises a
    discovery the checker does not do is a document that lies."""
    forbidden = (
        "iniconfig",
        "packaging>=",
        "pytest.toml",
        "[tool.pytest]",
        "setup.cfg",
        "tox.ini",
        "uv.lock",
        "poetry.lock",
        "pdm.lock",
    )
    # the CHANGELOG is a HISTORY and may name what is gone; the two
    # documents that describe the check as it is may not
    documents = {path: text for path, text in _documents().items() if path != "CHANGELOG.md"}
    for path, text in documents.items():
        text = " ".join(text.split())
        for name in forbidden:
            assert name not in text, (path, name)
