"""The contract matrix is checked against the contracts it maps.

The matrix in `docs/contract-matrix.md` names the library's own contract
tests and the two consumers' test names. A name that does not exist is a
map of nothing, so every name is checked: the library's names against THIS
repository, the consumers' names against the pinned commits of the two
consumer repositories.

The consumer check needs the network, and a repository without it is not a
repository whose map is wrong: the check is skipped there, and the local
half of the map is still checked.
"""

from __future__ import annotations

import re
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

# The seconds the network check may take. The suite's own timeout is
# longer, and a network that hangs must not turn into a red gate that
# says nothing about the map.
BUDGET = 45.0

ROOT = Path(__file__).resolve().parent.parent
MATRIX = ROOT / "docs" / "contract-matrix.md"

# The commits the matrix is written against. A commit and not a branch: the
# answer of a branch is the answer of today.
PINS = {
    "chatgpt-use": "e38514acc993bdcc014143e979ce3db2d7ff2785",
    "agent-isolation": "61773d3fa53cb4159c1016f9064cc9757e1dd7f4",
}

ROW = re.compile(r"^\|.*\|$")
REFERENCE = re.compile(r"`([^`]+)`")


def _rows() -> list[list[str]]:
    """The rows of the matrix, as the cells of the table."""
    rows = []
    for line in MATRIX.read_text(encoding="utf-8").splitlines():
        if not ROW.match(line) or line.startswith("|---"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) == 4 and cells[0] not in {"The contract", "What"}:
            rows.append(cells)
    return rows


def _references() -> list[str]:
    return [ref for row in _rows() for cell in row for ref in REFERENCE.findall(cell)]


def _defines(source: str, name: str) -> bool:
    pattern = rf"^\s*(async\s+)?def\s+{re.escape(name)}\b"
    return re.search(pattern, source, re.MULTILINE) is not None


def _consumer_sources(repo: str, paths: set[str]) -> dict[str, str]:
    """The consumer files at the pinned commit, fetched over the network.

    The fetch has a BUDGET and not a patience: a network that is not there
    must not hold the suite for ever, and a fetch that failed is a network
    that was not there and not a name that does not exist. The caller skips
    the check when this raises.
    """
    deadline = time.monotonic() + BUDGET
    sources = {}
    for path in sorted(paths):
        url = f"https://raw.githubusercontent.com/gazon1/{repo}/{PINS[repo]}/{path}"
        for attempt in range(2):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("the network took the budget")
            try:
                with urllib.request.urlopen(url, timeout=min(20, remaining)) as response:
                    sources[path] = response.read().decode("utf-8")
                break
            except (urllib.error.URLError, TimeoutError, OSError):
                if attempt == 1:
                    raise
    return sources


def test_the_matrix_has_a_row_for_every_contract_area() -> None:
    rows = _rows()

    assert len(rows) >= 20, rows
    # Every row names a contract and the library's own proof of it.
    for contract, proof, *_rest in rows:
        assert contract and contract != "-"
        assert proof != "-", contract


def test_every_library_name_in_the_matrix_exists_here() -> None:
    library = [ref for ref in _references() if ref.startswith("tests/")]

    assert library, "the matrix names no library test at all"
    for reference in library:
        path, _, name = reference.partition("::")
        source = (ROOT / path).read_text(encoding="utf-8")
        assert _defines(source, name), reference


def test_every_contract_file_of_the_library_is_in_the_matrix() -> None:
    """A contract the library proves and the matrix does not name is a
    contract nobody is watching: the matrix has to grow with the suite."""
    named = {ref.partition("::")[0] for ref in _references() if ref.startswith("tests/")}

    for path in sorted((ROOT / "tests").glob("test_*.py")):
        if path.name == Path(__file__).name:
            continue
        assert f"tests/{path.name}" in named, path.name


def test_the_matrix_pins_the_commits_it_was_written_against() -> None:
    text = MATRIX.read_text(encoding="utf-8")

    for repo, commit in PINS.items():
        assert repo in text
        assert commit in text


def test_every_consumer_name_in_the_matrix_exists_at_the_pinned_commit() -> None:
    wanted: dict[str, set[str]] = {repo: set() for repo in PINS}
    for reference in _references():
        for repo in PINS:
            if reference.startswith(f"{repo}:"):
                wanted[repo].add(reference[len(repo) + 1 :])

    for repo, references in wanted.items():
        if not references:
            continue
        paths = {ref.partition("::")[0] for ref in references}
        try:
            sources = _consumer_sources(repo, paths)
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            pytest.skip(f"the network is not there: {error}")
        for reference in sorted(references):
            path, _, name = reference.partition("::")
            source = sources[path]
            if not name:
                assert source.strip(), reference
                continue
            assert _defines(source, name), f"{repo}: {reference}"


def test_the_gaps_are_the_contracts_no_consumer_checks() -> None:
    """The gap list is not a second opinion about the table: it IS the table."""
    section = MATRIX.read_text(encoding="utf-8")
    section = section[section.index("## The gaps") : section.index("## What this map is not")]

    gaps: dict[str, set[str]] = {repo: set() for repo in PINS}
    consumer = None
    for line in section.splitlines():
        for repo in PINS:
            if f"`{repo}` checks no contract of:" in line:
                consumer = repo
        if consumer and line.startswith("- "):
            gaps[consumer].add(line[2:].strip())

    for contract, _proof, chatgpt_use, agent_isolation in _rows():
        for repo, cell in (("chatgpt-use", chatgpt_use), ("agent-isolation", agent_isolation)):
            if cell == "-":
                assert contract in gaps[repo], f"{repo}: {contract}"
            else:
                assert contract not in gaps[repo], f"{repo}: {contract}"
