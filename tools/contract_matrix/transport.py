"""The network of the check: how a file of a consumer is had.

The fetching has its own rules, because a gate that cannot tell a wrong
answer from a busy server is a gate that answers wrongly.

- A PERMANENT answer - a 404, a 410 - is a FAILURE, at once, with no
  second try. The file is not there at the pinned commit, and no other
  commit is asked about it.
- A TRANSIENT answer - a 408, a 429, a 5xx - is tried again, and the
  number of the tries is bounded. A 429 that says how long to wait is
  waited for, and the wait is cut to what is left of the budget.
- A network that is NOT THERE - no route, a refused connection, a timeout
  - is tried again too, and when it stays that way it is an explicit SKIP
  on a developer's own machine and a FAILURE in CI.
- A TLS that is NOT RIGHT - a certificate that is not trusted - is a
  FAILURE and never a skip, and an error the checker does not know is a
  failure too.
- The whole check is bounded: ONE budget for the two consumers and for
  every file of both of them, and no request starts after it is spent.
  The budget bounds the WAITING and not the clock of the machine: a
  blocking `urllib` request that is already running is not cut short.
"""

from __future__ import annotations

import datetime
import email.utils
import os
import socket
import ssl
import time
import urllib.error
import urllib.request

from contract_matrix.config import ATTEMPTS, BACKOFF, BUDGET, PER_REQUEST, PINS


class ConsumerSourceError(Exception):
    """The consumer's file could not be had."""


class HttpStatusError(ConsumerSourceError):
    """The server answered, and the answer was NO."""

    def __init__(self, message: str, code: int | None = None) -> None:
        super().__init__(message)
        self.code = code


class TransientHttpError(ConsumerSourceError):
    """The server answered, and the answer was 'come back later'."""

    def __init__(self, url: str, code: int, retry_after: float | None = None) -> None:
        super().__init__(f"{url} answered {code}")
        self.url = url
        self.code = code
        self.retry_after = retry_after


class ServiceUnavailable(ConsumerSourceError):
    """The server was busy or down, and it stayed that way."""


class NetworkUnavailable(ConsumerSourceError):
    """There was no network to ask."""


class TlsError(ConsumerSourceError):
    """The TLS of this machine is not right: a certificate that is not
    trusted, a handshake that does not happen. NOT a network that is not
    there, and never a skip."""


class UnknownSourceError(ConsumerSourceError):
    """Something failed that this checker does not know. A failure, and
    never a skip: a gate that does not know what happened may not skip."""


def in_ci() -> bool:
    """Whether this run is a gate and not a developer's machine."""
    return os.environ.get("CI", "").strip().lower() in {"1", "true", "yes"}


def url(repo: str, path: str) -> str:
    """The file at the PINNED commit. Never a branch and never another
    commit: the answer of a branch is the answer of today."""
    return f"https://raw.githubusercontent.com/gazon1/{repo}/{PINS[repo]}/{path}"


def is_transient_status(code: int) -> bool:
    """408 is a server that ran out of time, 429 is a rate limit and 5xx
    is a service that is not up: all three are worth another try. Every
    other code is the answer."""
    return code in (408, 429) or 500 <= code < 600


def utcnow() -> datetime.datetime:
    """The wall clock of this machine, in UTC."""
    return datetime.datetime.now(datetime.UTC)


def retry_after(error: urllib.error.HTTPError, wall=utcnow) -> float | None:
    """The seconds the server asks for, in EITHER of the two forms the
    header may take: a number of seconds, or a date.

    A date that has passed is a wait of zero and not an error, and a value
    that is neither a number nor a date is no hint at all. The clock is
    INJECTED, so a test does not wait for a date to pass.
    """
    headers = error.headers
    if headers is None:
        return None
    value = headers.get("Retry-After")
    if value is None:
        return None
    try:
        text = value.strip()
    except AttributeError:
        return None
    try:
        seconds = float(text)
    except (TypeError, ValueError):
        pass
    else:
        return seconds if seconds >= 0 else None
    try:
        when = email.utils.parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if when is None:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=datetime.UTC)
    return max(0.0, (when - wall()).total_seconds())


def classify_http(url: str, error: urllib.error.HTTPError, wall=utcnow) -> ConsumerSourceError:
    """An HTTP answer is either the answer, or an invitation to come back."""
    if is_transient_status(error.code):
        return TransientHttpError(url, error.code, retry_after(error, wall))
    return HttpStatusError(f"{url} answered {error.code}", error.code)


def classify_transport(url: str, error: BaseException) -> ConsumerSourceError:
    """A failure that is not an HTTP answer.

    A TLS failure - a certificate that is not trusted, a handshake that
    does not happen - is a FAILURE and never a skip: it says that THIS
    machine cannot talk to the server, and not that there is no server.
    The errors that really mean that there is no network to ask - the name
    does not resolve, the connection is refused, the request ran out of
    time - are the only ones that may be skipped locally. Everything else
    is a failure, because a gate that does not know what happened may not
    skip.
    """
    reason = getattr(error, "reason", None)
    if isinstance(error, ssl.SSLError) or isinstance(reason, ssl.SSLError):
        return TlsError(f"{url}: {error}")
    cause = error if reason is None else reason
    if isinstance(cause, (socket.gaierror, ConnectionError, TimeoutError)):
        return NetworkUnavailable(f"{url}: {error}")
    return UnknownSourceError(f"{url}: {error}")


def fetch(url: str, timeout: float) -> str:
    """One fetch through urllib, and the CLASSIFICATION of what came back.

    An HTTP answer that says NO - a 404, a 410 - is a permanent answer
    and not a network that was not there. A 408, a 429 and a 5xx are the
    server saying that it is busy or down: they are worth another try,
    and only they are.
    """

    def transport(url: str, timeout: float) -> str:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return response.read().decode("utf-8")

    return attempt(url, timeout, transport)


def wait(retry_after: float | None, remaining: float) -> float:
    """How long to wait before the next try: what the server asked for,
    and never more than what is left of the budget."""
    wanted = BACKOFF if retry_after is None else retry_after
    return max(0.0, min(wanted, remaining))


def attempt(url: str, timeout: float, fetch, wall=utcnow) -> str:
    """One fetch, and the classification of what it answered.

    The transport may be a stand-in in a test, and it may answer with a
    bare `urllib.error.HTTPError`: the classification happens HERE, so
    that the stand-in and the real transport are told apart the same
    way.
    """
    try:
        return fetch(url, timeout)
    except urllib.error.HTTPError as error:
        raise classify_http(url, error, wall) from error
    except OSError as error:
        raise classify_transport(url, error) from error


def consumer_sources(
    repo: str,
    paths: set[str],
    optional: frozenset[str] = frozenset(),
    fetch=fetch,
    sleep=time.sleep,
    now=time.monotonic,
    deadline: float | None = None,
    wall=utcnow,
) -> dict[str, str]:
    """The consumer files at the pinned commit.

    A TRANSIENT failure - a 408, a 429, a 5xx, a timeout, a refused
    connection - is tried again, and the wait is bounded by the budget. An
    HTTP answer that says NO is neither and is not tried again. There is
    no other commit to fall back to: a file that is not there at the
    pinned commit is not there, and that is a failure.

    The DEADLINE is the budget of the WHOLE check, and it is given from
    the outside: the second consumer does not get a fresh budget after
    the first one has spent it. The deadline bounds the time the check
    spends WAITING - the timeouts of the requests and the waits between
    them - and not the clock of the machine: a request that is already
    running is not cut short, and the deadline stops the NEXT one.

    A file that is OPTIONAL and that is not there - a 404, a 410 - is
    simply not in the answer: the question was whether it is there, and
    the answer was no. Every other failure of an optional file is a
    failure of the fetch and not an absence: a TLS that is not right and
    an error this checker does not know are failures, and a server that
    stays down is tried again and then fails.
    """
    if deadline is None:
        deadline = now() + BUDGET
    sources: dict[str, str] = {}
    for path in sorted(paths):
        address = url(repo, path)
        for try_number in range(ATTEMPTS):
            remaining = deadline - now()
            if remaining <= 0:
                raise UnknownSourceError(f"{address}: the budget of the check is spent")
            try:
                sources[path] = attempt(address, min(PER_REQUEST, remaining), fetch, wall)
                break
            except HttpStatusError as error:
                if path in optional and error.code in (404, 410):
                    break
                raise
            except (TlsError, UnknownSourceError):
                raise
            except TransientHttpError as error:
                if try_number == ATTEMPTS - 1:
                    raise ServiceUnavailable(f"{address}: {error}") from error
                sleep(wait(error.retry_after, deadline - now()))
            except NetworkUnavailable as error:
                if try_number == ATTEMPTS - 1:
                    raise NetworkUnavailable(f"{address}: {error}") from error
                sleep(min(BACKOFF, max(0.0, deadline - now())))
    return sources
