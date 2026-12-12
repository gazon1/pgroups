"""The parsing and the discovery of the map and of the names it holds.

Two things are read here, and both are read with the tools of the
language and not with a guess:

- the DOCUMENT: the table of the contracts, the gaps and the references
  in the prose around it;
- the SOURCE of a file: the DECLARATIONS it holds, read with the parser
  of Python.

NO CODE OF A CONSUMER IS RUN. What is found in a file is the STRUCTURE
of the file, read with `ast`: a top-level function whose name starts
with `test_`, or a method named `test_` of a top-level class whose name
starts with `Test`.

THIS IS NOT A SIMULATION OF PYTEST, and it does not claim to be one. The
checker proves that a DECLARATION with that name is there, and it does
not prove that pytest collects it: a `conftest.py`, a plugin, a hook, a
decorator, a `testpaths` or a `norecursedirs` of the consumer may collect
more or less. What pytest collects is the business of the pytest of the
consumer, in the environment of the consumer.
"""

from __future__ import annotations

import ast
import re
from pathlib import PurePosixPath
from typing import NamedTuple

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


class Reference(NamedTuple):
    """One reference of a consumer: the file it names, the declaration
    it names in that file, and the place of the document it stands in.

    The PLACE is what the error names when the declaration is not there:
    a reader of the error must see WHERE in the document the reference
    stands, and not only that some reference somewhere is wrong. A name
    that stands in two places has TWO places, and the error names both.
    """

    repo: str
    path: str
    name: str
    places: tuple[str, ...]

    @property
    def text(self) -> str:
        """The reference as the document writes it."""
        return f"{self.repo}:{self.path}::{self.name}"

    @property
    def place(self) -> str:
        """Where the reference stands, and every place of it."""
        return ", ".join(self.places)


# The characters a path of a reference may NOT hold. A backslash is a
# path of another system, a question mark and a hash are a query and a
# fragment, and a percent sign is an escape - and an escape is a way to
# write a path that is not the path the reader sees.
FORBIDDEN_IN_PATH = ("\\", "?", "#", "%")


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
    seen: dict[str, int] = {}
    for number, row in rows:
        contract = row[0]
        if contract in seen:
            raise MatrixError(
                f"line {number}: the contract {contract} is twice: "
                f"line {seen[contract]} and line {number}"
            )
        seen[contract] = number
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


def reference(text: str, place: str = "The document") -> Reference:
    """A reference as the document writes it, read into its parts.

    The reference of the document and the reference of a test are the
    SAME thing: the name, the file and the consumer, and the place
    where it stands.
    """
    repo, path, name = split(text)
    return Reference(repo or "", path, name or "", (place,))


def check_path(reference: str, path: str) -> PurePosixPath:
    """The path of a reference, and the proof that it names a file of
    the tests and nothing else.

    The path is a POSIX path and not a string that begins with a
    prefix: the only way to know that a path stays inside the
    directory of the tests is to look at its SEGMENTS and not at its
    first characters. A `..` in the path, an absolute path, a
    backslash, an empty segment and a character that says "this is a
    URL and not a path" are all refusals, and a refusal is made
    BEFORE anything is asked of a server.
    """
    if not path:
        raise MatrixError(f"a reference names no path: {reference}")
    if path.startswith("/"):
        raise MatrixError(f"a reference names an absolute path: {reference}")
    for character in FORBIDDEN_IN_PATH:
        if character in path:
            raise MatrixError(f"a reference names a path with {character!r}: {reference}")
    if any(segment in ("", ".", "..") for segment in path.split("/")):
        raise MatrixError(
            f"a reference names a path with an empty or a relative segment: {reference}"
        )
    pure = PurePosixPath(path)
    if pure.is_absolute() or len(pure.parts) < 2 or pure.parts[0] != "tests":
        raise MatrixError(f"a reference does not name a file of the tests: {reference}")
    return pure


def check_shape(reference: str, path: str, name: str | None) -> None:
    """A reference names a test file and ONE declaration in it.

    A reference to a file and not to a test is not a reference: a file
    may hold many tests, and the matrix says WHICH one checks the
    contract. The name of a test is the name of a function, or the name
    of a method of a class and then the name of the class.
    """
    pure = check_path(reference, path)
    if not pure.name.startswith("test_") or not pure.name.endswith(".py"):
        raise MatrixError(f"a reference does not name a test file: {reference}")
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
) -> tuple[list[str], dict[str, list[Reference]]]:
    """The library's references of a row and the consumers' ones.

    A consumer reference of the table carries the PLACE it stands in, so
    that an error about it may name the line of the table and not only
    the repository, the path and the name.
    """
    _contract, proof, chatgpt_use, agent_isolation = row
    library = cell_references(proof, None, number)
    consumers: dict[str, list[Reference]] = {}
    for repo, cell in (("chatgpt-use", chatgpt_use), ("agent-isolation", agent_isolation)):
        if cell == "-":
            continue
        place = f"The matrix, line {number}" if number is not None else "The matrix"
        consumers[repo] = [
            Reference(repo, path, name or "", (place,))
            for reference in cell_references(cell, repo, number)
            for _repo, path, name in [split(reference)]
        ]
    return library, consumers


def library_references(rows: list[list[str]]) -> list[str]:
    """The references of the matrix to the tests of THIS repository."""
    library: list[str] = []
    for row in rows:
        row_library, _row_consumers = row_references(row)
        library.extend(row_library)
    return library


def table_references(text: str) -> dict[str, list[Reference]]:
    """The consumer references of the TABLE, and the line of every row.

    The table is read by the rules of the table: a cell is a list of
    references in backticks and nothing else, and a cell that is not
    that is refused. A reference of the table carries the line of its
    row, so that an error about it may name where in the document it
    stands.
    """
    found: dict[str, list[Reference]] = {repo: [] for repo in PINS}
    for number, row in rows_with_numbers(text):
        _library, consumers = row_references(row, number)
        for repo, references in consumers.items():
            found[repo].extend(references)
    return found


def prose_references(text: str) -> dict[str, list[Reference]]:
    """The consumer references of the PROSE around the table.

    A reference in the prose is a reference too, and it is read the same
    way and checked the same way: the shape of a reference is the shape
    of a reference, wherever it stands, and a reference that may not be
    fetched is refused BEFORE a server is asked.

    The prose is read as TEXT and not as a line at a time: a reference is
    found wherever it stands, and a reference that is not seen is a
    reference that is not checked, and a checker that does not see a
    stale name may not say that it is fresh.
    """
    found: dict[str, list[Reference]] = {repo: [] for repo in PINS}
    lines = text.splitlines()
    headings = _headings(lines)
    matrix_first, matrix_last = _matrix_lines(lines)
    for match in re.finditer(r"`([^`]+)`", text):
        # The span between the backticks is ONE thing, however the writer
        # wrapped it over two lines: the white space around a separator
        # is not a part of a path.
        span = re.sub(r"\s*::\s*", "::", " ".join(match.group(1).split()))
        repo, _colon, rest = span.partition(":")
        if not rest:
            continue
        if repo not in found:
            continue
        number = text.count("\n", 0, match.start()) + 1
        if matrix_first <= number <= matrix_last:
            continue
        place = f"{headings[number - 1]}, line {number}"
        reference = f"{repo}:{rest}"
        _named, path, name = split(reference)
        try:
            check_shape(reference, path, name)
        except MatrixError as error:
            raise MatrixError(f"{place}: {error}") from error
        found[repo].append(Reference(repo, path, name or "", (place,)))
    return found


def document_references(text: str) -> dict[str, list[Reference]]:
    """Every consumer reference of the WHOLE document: the table and the
    prose around it, in one set and without a name twice.

    The check of the document is ONE check: a name of the table and a
    name of the prose are the same kind of name, they are read the same
    way, and they are asked for of the server the same way. A name that
    stands in two places is ONE name: the file is asked for once and the
    declaration is looked for once.
    """
    merged: dict[tuple[str, str, str], Reference] = {}
    order: list[tuple[str, str, str]] = []
    for source in (table_references(text), prose_references(text)):
        for references in source.values():
            for reference in references:
                key = (reference.repo, reference.path, reference.name)
                known = merged.get(key)
                if known is not None:
                    if reference.place not in known.places:
                        merged[key] = known._replace(places=(*known.places, reference.place))
                    continue
                merged[key] = reference
                order.append(key)
    found: dict[str, list[Reference]] = {repo: [] for repo in PINS}
    for key in order:
        reference = merged[key]
        found[reference.repo].append(reference)
    return found


def _headings(lines: list[str]) -> list[str]:
    """The heading every line of the document stands under."""
    headings: list[str] = []
    current = "The document"
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("## "):
            current = stripped[3:].strip()
        headings.append(current)
    return headings


def _matrix_lines(lines: list[str]) -> tuple[int, int]:
    """The first and the last line of the TABLE of the matrix, numbered
    from ONE.

    The table is not prose, and the references of the table are read by
    the rules of the table: a reference of a row is not a reference of
    the prose, and the prose must not read it a second time.
    """
    starts = [index for index, line in enumerate(lines) if line.strip() == "## The matrix"]
    if len(starts) != 1:
        return (0, -1)
    start = starts[0]
    end = len(lines)
    for index in range(start + 1, len(lines)):
        if lines[index].startswith("## "):
            end = index
            break
    # The body of the section starts at the line AFTER the heading, and
    # ends at the line BEFORE the next heading. The lines are numbered
    # from ONE, and the heading is not a line of the table.
    return (start + 2, end)


def declared_tests(source: str) -> set[str]:
    """The names of the DECLARATIONS of a source that follow the
    CONVENTION of the two repositories.

    The convention is the one of this repository and of the two
    consumers: a top-level function whose name starts with `test_`, and
    a method whose name starts with `test_` in a top-level class whose
    name starts with `Test`. A function inside a function is not a
    declaration of a test, and a method of a class that does not follow
    the convention is not one either.

    What is found here is the STRUCTURE of the file, read with the
    PARSER of Python and not with a regular expression, and no code of
    the source is run. A declaration with that name is not a promise
    that pytest collects it: the checker says that the NAME is there and
    not that the test RUNS, and not that it MEANS what the row says.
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
            for child in node.body:
                if isinstance(
                    child, (ast.FunctionDef, ast.AsyncFunctionDef)
                ) and child.name.startswith(TEST_FUNCTION_PREFIX):
                    names.add(f"{node.name}::{child.name}")
    return names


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
    """The contracts of the matrix ARE the contracts that were chosen.

    Every contract test that was chosen is named in the row of its
    contract, and the error says which one and where. The matrix has
    no contract that was NOT chosen and no contract that is missing: a
    map of thirty-one contracts is not the map of thirty, and a row
    that was added by hand is a row nobody watches.
    """
    rows = rows_with_numbers(text)
    by_contract = {row[0]: (number, row) for number, row in rows}
    unknown = sorted(set(by_contract) - set(CONTRACT_TESTS))
    if unknown:
        raise MatrixError(f"the matrix has contracts that were not chosen: {unknown}")
    missing = sorted(set(CONTRACT_TESTS) - set(by_contract))
    if missing:
        raise MatrixError(f"the matrix has no row for the contracts: {missing}")
    for contract, wanted in CONTRACT_TESTS.items():
        number, row = by_contract[contract]
        named = set(cell_references(row[1], None, number))
        for reference in wanted:
            if reference not in named:
                raise MatrixError(
                    f"line {number}: the row of {contract} does not name the contract test "
                    f"{reference}"
                )
