"""The check itself: the map against the two consumers.

THE CHECKER IS NOT A SIMULATOR OF PYTEST. It reads a LIMITED subset of
the settings of the collection - the files, the classes and the functions
pytest collects - and it refuses everything else it cannot read
faithfully. It imports no code of a consumer and runs none, and it
reproduces neither the plugins nor the hooks nor the `conftest.py` nor
the arbitrary ways of collecting that a consumer may have. A
configuration it cannot read is a FAILURE and not a guess.

WHAT IS CHECKED AND WHAT IS NOT: the EXISTENCE of a test is checked, and
the MEANING of a test is not. A test that exists may check something else
than the contract of the row that names it, and no name in a file proves
that it does.
"""

from __future__ import annotations

import time

import pytest

from contract_matrix.collection import check_collection_settings, collection_settings
from contract_matrix.config import (
    BUDGET,
    CONFIG_FILES,
    LOCK_FILES,
    PYPROJECT,
    ROOT,
)
from contract_matrix.discovery import (
    MatrixError,
    MissingReference,
    all_references,
    collectible_tests,
    split,
)
from contract_matrix.transport import (
    HttpStatusError,
    NetworkUnavailable,
    ServiceUnavailable,
    TlsError,
    UnknownSourceError,
    consumer_sources,
    fetch,
    in_ci,
    utcnow,
)


def consumer_references(rows: list[list[str]]) -> dict[str, list[str]]:
    """The consumer references of the matrix, per consumer."""
    _library, consumers = all_references(rows)
    return consumers


def verify_consumers(
    references: dict[str, list[str]],
    fetch=fetch,
    sleep=time.sleep,
    now=time.monotonic,
    wall=utcnow,
) -> None:
    """Every consumer name is a test at the pinned commit, under the
    naming convention of the two consumers.

    The budget is ONE budget for the whole check: the deadline is made
    here and given to every consumer, so the second one does not get a
    fresh budget after the first one has spent it.

    The settings of the collection of the consumer are read at the same
    pinned commit, so the names of the matrix are names the consumer
    collects under the rules it has set for itself.
    """
    deadline = now() + BUDGET
    for repo, found in references.items():
        if not found:
            continue
        paths = {split(reference)[1] for reference in found}
        sources = consumer_sources(
            repo,
            paths | set(CONFIG_FILES) | set(LOCK_FILES),
            optional=frozenset(CONFIG_FILES + LOCK_FILES) - {PYPROJECT},
            fetch=fetch,
            sleep=sleep,
            now=now,
            deadline=deadline,
            wall=wall,
        )
        settings = collection_settings(repo, sources)
        names = {name for reference in found if (name := split(reference)[2])}
        check_collection_settings(repo, settings, paths, names)
        for reference in sorted(set(found)):
            _repo, path, name = split(reference)
            source = sources[path]
            if name not in collectible_tests(source):
                raise MissingReference(
                    f"{repo}: {path}: {name} is not a test under the naming convention"
                )


def consumer_check(
    references: dict[str, list[str]],
    fetch=fetch,
    ci=None,
    sleep=time.sleep,
    now=time.monotonic,
    wall=utcnow,
) -> None:
    """The consumer check, and what it does with each failure.

    A failure is a failure. A network that is not there, and a service
    that stayed down, are a skip LOCALLY and a failure in CI, where a
    gate that cannot check is not a gate. An HTTP answer that says NO, a
    TLS failure, an error this checker does not know and a budget that
    ran out are failures in both.
    """
    is_ci = in_ci() if ci is None else ci
    try:
        verify_consumers(references, fetch=fetch, sleep=sleep, now=now, wall=wall)
    except HttpStatusError as error:
        pytest.fail(f"the consumer sources are NOT there: {error}")
    except (TlsError, UnknownSourceError) as error:
        pytest.fail(f"the consumer sources could not be fetched: {error}")
    except (ServiceUnavailable, NetworkUnavailable) as error:
        if is_ci:
            pytest.fail(f"the consumer sources are not there and this is CI: {error}")
        pytest.skip(f"the consumer sources are not available: {error}")
    except MissingReference as error:
        pytest.fail(str(error))
    except MatrixError as error:
        pytest.fail(str(error))


def check_library_tests(rows: list[list[str]]) -> None:
    """Every library name of the matrix is a test of THIS repository,
    under the naming convention and under the settings this repository
    collects its own tests with."""
    library, _consumers = all_references(rows)
    settings = collection_settings(
        "this repository", {PYPROJECT: (ROOT / PYPROJECT).read_text(encoding="utf-8")}
    )
    paths = {reference.partition("::")[0] for reference in library}
    names = {reference.partition("::")[2] for reference in library}
    check_collection_settings("this repository", settings, paths, names)
    for reference in library:
        path, _, name = reference.partition("::")
        source = (ROOT / path).read_text(encoding="utf-8")
        if name not in collectible_tests(source):
            raise MatrixError(f"{path}: {name} is not a test under the naming convention")
