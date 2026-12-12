"""The parsing and the discovery of the map and of the names it holds.

Two things are read here, and both are read with the tools of the
language and not with a guess:

- the DOCUMENT: the table of the contracts, the gaps and the references
  in the prose around it;
- the SOURCE of a file: the names of the tests it holds, read with the
  parser of Python.

NO CODE OF A CONSUMER IS RUN. The names are the STRUCTURE of a file,
read with `ast`, and the settings of the collection are read in the
module `collection`. This is a CONVENTION and not a simulation of
pytest: a plugin, a hook or a `conftest.py` of a consumer may collect
more or less than this.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from contract_matrix.config import (
    CONTRACT_TESTS,
    EXPECTED_GAPS,
    HEADERS,
    PINS,
    TEST_CLASS_PREFIX,
    TEST_FUNCTION_PREFIX,
)


class MatrixError(Exception):
    """The document is wrong."""


class MissingReference(Exception):
    """A named test is not there."""


def section_lines(text: str, heading: str) -> tuple[list[str], int]:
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


def section(text: str, heading: str) -> str:
    """The text of one section, and not a line of the next one."""
    lines, _number = section_lines(text, heading)
    return "\n".join(lines)


def cells(line: str, number: int) -> list[str]:
    """The cells of one table row."""
    stripped = line.strip()
    if not stripped.startswith("|") or not stripped.endswith("|"):
        raise MatrixError(f"line {number}: a matrix row is not a row: {line}")
    return [cell.strip() for cell in stripped[1:-1].split("|")]


def rows_with_numbers(text: str) -> list[tuple[int, list[str]]]:
    """The contract rows of the matrix, and the line of every one.

    A row that is malformed is REFUSED and not dropped: a row that is
    dropped is a contract that nobody is watching. Every non-empty line
    of the section is a row, and a line that is not a row is an error.
    """
    lines, first = section_lines(text, "## The matrix")
    numbered = [(number, line) for number, line in enumerate(lines, start=first) if line.strip()]
    if len(numbered) < 3:
        raise MatrixError(f"line {first}: the matrix table has no rows")
    header_number, header_line = numbered[0]
    header = cells(header_line, header_number)
    if header != list(HEADERS):
        raise MatrixError(
            f"line {header_number}: the matrix header is {header} and not {list(HEADERS)}"
        )
    separator_number, separator_line = numbered[1]
    separator = cells(separator_line, separator_number)
    if len(separator) != 4 or any(not re.fullmatch(r"-+", cell) for cell in separator):
        raise MatrixError(f"line {separator_number}: the matrix table has no separator row")
    rows = []
    for number, line in numbered[2:]:
        row = cells(line, number)
        if len(row) != 4:
            raise MatrixError(f"line {number}: a matrix row has {len(row)} cells and not four")
        if not row[0]:
            raise MatrixError(f"line {number}: a matrix row names no contract")
        if not row[1]:
            raise MatrixError(f"line {number}: a matrix row names no proof")
        rows.append((number, row))
    for number, row in rows:
        row_references(row, number)
    return rows


def rows(text: str) -> list[list[str]]:
    """The cells of every contract row of the matrix."""
    return [row for _number, row in rows_with_numbers(text)]


def split(reference: str) -> tuple[str | None, str, str | None]:
    """A reference into its consumer, its file and its test name."""
    left, separator, name = reference.partition("::")
    if ":" in left:
        repo, _, path = left.partition(":")
    else:
        repo, path = "", left
    if not separator:
        name = ""
    return (repo or None), path, name or None


def check_shape(reference: str, path: str, name: str | None) -> None:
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


def cell_references(cell: str, repo: str | None, number: int | None = None) -> list[str]:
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
        named, path, name = split(reference)
        if named != repo:
            raise MatrixError(f"{where}a reference of the {repo} column names {named}: {reference}")
        try:
            check_shape(reference, path, name)
        except MatrixError as error:
            raise MatrixError(f"{where}{error}; the cell is {cell}") from error
    return found


def row_references(
    row: list[str], number: int | None = None
) -> tuple[list[str], dict[str, list[str]]]:
    """The library's references of a row and the consumers' ones."""
    _contract, proof, chatgpt_use, agent_isolation = row
    library = cell_references(proof, None, number)
    consumers: dict[str, list[str]] = {}
    for repo, cell in (("chatgpt-use", chatgpt_use), ("agent-isolation", agent_isolation)):
        if cell == "-":
            continue
        consumers[repo] = cell_references(cell, repo, number)
    return library, consumers


def all_references(rows: list[list[str]]) -> tuple[list[str], dict[str, list[str]]]:
    """Every reference of the matrix: the library's and the consumers'."""
    library: list[str] = []
    consumers: dict[str, list[str]] = {repo: [] for repo in PINS}
    for row in rows:
        row_library, row_consumers = row_references(row)
        library.extend(row_library)
        for repo, found in row_consumers.items():
            consumers[repo].extend(found)
    return library, consumers


def collectible_tests(source: str) -> set[str]:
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
            if class_is_not_collected(node):
                continue
            for child in node.body:
                if isinstance(
                    child, (ast.FunctionDef, ast.AsyncFunctionDef)
                ) and child.name.startswith(TEST_FUNCTION_PREFIX):
                    names.add(f"{node.name}::{child.name}")
    return names


def class_is_not_collected(node: ast.ClassDef) -> bool:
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


def gaps(text: str) -> dict[str, list[str]]:
    """The gaps of the document, per consumer, and every one of them once."""
    lines, first = section_lines(text, "## The gaps")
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


def gaps_of_the_matrix(rows: list[list[str]]) -> dict[str, list[str]]:
    """The gaps the matrix itself says, read out of its rows."""
    expected: dict[str, list[str]] = {repo: [] for repo in PINS}
    for contract, _proof, chatgpt_use, agent_isolation in rows:
        for repo, cell in (("chatgpt-use", chatgpt_use), ("agent-isolation", agent_isolation)):
            if cell == "-":
                expected[repo].append(contract)
    return expected


def check_gaps(text: str, rows: list[list[str]]) -> None:
    """The gaps of the document ARE the expected gaps and ARE the gaps of
    the matrix. Three lists, one truth: an extra entry, a missing entry,
    an entry twice and a missing section are all errors."""
    actual = gaps(text)
    of_the_matrix = gaps_of_the_matrix(rows)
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


def check_contract_tests(text: str) -> None:
    """Every contract test that was chosen is named in the row of its
    contract, and the error says which one and where."""
    rows = rows_with_numbers(text)
    by_contract = {row[0]: (number, row) for number, row in rows}
    for contract, wanted in CONTRACT_TESTS.items():
        if contract not in by_contract:
            raise MatrixError(f"the matrix has no row for the contract {contract}")
        number, row = by_contract[contract]
        named = set(cell_references(row[1], None, number))
        for reference in wanted:
            if reference not in named:
                raise MatrixError(
                    f"line {number}: the row of {contract} does not name the contract test "
                    f"{reference}"
                )


def document_references(text: str) -> dict[str, list[str]]:
    """The consumer references of the WHOLE document: the table and the
    prose around it. A reference in the prose is a reference too."""
    found: dict[str, list[str]] = {repo: [] for repo in PINS}
    for repo, rest in re.findall(r"`([a-z0-9-]+):([^`]+)`", text):
        if repo in found:
            found[repo].append(f"{repo}:{rest}")
    return found
