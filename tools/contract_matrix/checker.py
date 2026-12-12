"""The check itself: the map against the two consumers.

THE CHECKER IS A STATIC INVENTORY, and it says exactly what it proves:
the row of the matrix is well formed, the reference names a file and ONE
name in it, and a DECLARATION with that name is in that file at the
pinned commit, under the naming convention of the two repositories. The
path of a reference names a file OF THE TESTS and stays inside it, and a
path that may not be fetched is refused before a server is asked.

IT IS NOT A SIMULATOR OF PYTEST, and it does not claim to be one. It
imports no code of a consumer and runs none, it reads no configuration of
pytest, and it reproduces neither the plugins nor the hooks nor the
conftest of a consumer nor the testpaths nor the arbitrary ways of
collecting that a consumer may have. That pytest collects the declaration
is the business of the consumer's own pytest, in the consumer's own CI.

WHAT IS CHECKED AND WHAT IS NOT: the EXISTENCE of a declaration is
checked, and the MEANING of a test is not. A test that exists may check
something else than the contract of the row that names it, and no name in
a file proves that it does.
"""

from __future__ import annotations

import time

import pytest

from contract_matrix.config import BUDGET, ROOT
from contract_matrix.discovery import (
    MatrixError,
    MissingReference,
    all_references,
    check_shape,
    declared_tests,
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
    """Every consumer name is a DECLARATION at the pinned commit, under
    the naming convention of the two consumers.

    The budget is ONE budget for the whole check: the deadline is made
    here and given to every consumer, so the second one does not get a
    fresh budget after the first one has spent it.

    Only the files the matrix NAMES are asked for, at the pinned commit:
    a file nobody named is not a file of this check, and a name of the
    matrix is a declaration in the file it names - and not a promise
    that pytest collects it.
    """
    deadline = now() + BUDGET
    for repo, found in references.items():
        if not found:
            continue
        # The shape of every reference is checked BEFORE anything is
        # asked of a server: a path that may not be fetched is refused
        # without a request.
        for reference in sorted(set(found)):
            _named, path, name = split(reference)
            check_shape(reference, path, name)
        paths = {split(reference)[1] for reference in found}
        sources = consumer_sources(
            repo,
            paths,
            fetch=fetch,
            sleep=sleep,
            now=now,
            deadline=deadline,
            wall=wall,
        )
        for reference in sorted(set(found)):
            _repo, path, name = split(reference)
            source = sources[path]
            if name not in declared_tests(source):
                raise MissingReference(
                    f"{repo}: {path}: there is no declaration named {name} in the file"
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

    A failure is a failure. An HTTP answer that says NO, a service that
    stayed down, a TLS failure, an error this checker does not know and a
    budget that ran out are failures in both, locally and in CI: the
    server ANSWERED, and an answer is never an absence of a network.

    ONLY a network that is not there - a name that does not resolve, a
    refused connection, a timeout - is a skip LOCALLY, and a failure in
    CI, where a gate that cannot check is not a gate.
    """
    is_ci = in_ci() if ci is None else ci
    try:
        verify_consumers(references, fetch=fetch, sleep=sleep, now=now, wall=wall)
    except HttpStatusError as error:
        pytest.fail(f"the consumer sources are NOT there: {error}")
    except (TlsError, UnknownSourceError) as error:
        pytest.fail(f"the consumer sources could not be fetched: {error}")
    except ServiceUnavailable as error:
        pytest.fail(f"the consumer sources are not available and the server answered: {error}")
    except NetworkUnavailable as error:
        if is_ci:
            pytest.fail(f"the consumer sources are not there and this is CI: {error}")
        pytest.skip(f"the consumer sources are not available: {error}")
    except MissingReference as error:
        pytest.fail(str(error))
    except MatrixError as error:
        pytest.fail(str(error))


def check_library_tests(rows: list[list[str]]) -> None:
    """Every library name of the matrix is a declaration in a file of
    THIS repository, under the naming convention of the two
    repositories."""
    library, _consumers = all_references(rows)
    for reference in library:
        path, _, name = reference.partition("::")
        source = (ROOT / path).read_text(encoding="utf-8")
        if name not in declared_tests(source):
            raise MatrixError(f"{path}: there is no declaration named {name} in the file")
