"""Bounded retries for one HTTP operation, before parsing or verification."""

from __future__ import annotations

import asyncio
import random
import ssl
from collections.abc import Awaitable, Callable, Mapping
from email.utils import parsedate_to_datetime
from time import time
from typing import TYPE_CHECKING

import aiohttp
import httpx

from ..utils.errors import ApiError, VerificationError, api_failure

if TYPE_CHECKING:
    from ..inference.protocol import Reply
    from .verification import FetchResponse

BACKOFF = -1.0


def validate_retries(count: int) -> int:
    if type(count) is not int or count < 0:
        raise ValueError('max_retries must be a non-negative integer')
    return count


def should_retry_response(
    status: int, headers: Mapping[str, str], extra_statuses: tuple[int, ...] = ()
) -> bool:
    hint = headers.get('x-should-retry')
    if status < 300 or hint == 'false':
        return False
    return (
        hint == 'true'
        or status in (408, 409, 429)
        or 500 <= status < 600
        or status in extra_statuses
    )


def should_retry_material(status: int, headers: Mapping[str, str]) -> bool:
    return headers.get('x-should-retry') != 'false' and (
        status in (408, 429) or 500 <= status < 600
    )


def retry_after(headers: Mapping[str, str]) -> float | None:
    for name, scale in [('retry-after-ms', 0.001), ('retry-after', 1)]:
        raw = headers.get(name)
        if raw is None:
            continue
        try:
            delay = float(raw) * scale
        except ValueError:
            if name == 'retry-after-ms':
                continue
            try:
                delay = max(0, parsedate_to_datetime(raw).timestamp() - time())
            except (ValueError, TypeError, OSError, OverflowError):
                continue
        if delay >= 0:
            return delay
    return None


def _http_delay(
    status: int, headers: Mapping[str, str], extra_statuses: tuple[int, ...] = ()
) -> float | None:
    if not should_retry_response(status, headers, extra_statuses):
        return None
    delay = retry_after(headers)
    if delay is None:
        return BACKOFF
    return delay if delay <= 120 else None


def response_delay(response: httpx.Response) -> float | None:
    return _http_delay(response.status_code, response.headers)


def _network_error(error: BaseException | None) -> bool:
    if not isinstance(
        error,
        (
            httpx.TimeoutException,
            httpx.NetworkError,
            httpx.RemoteProtocolError,
            aiohttp.ClientConnectionError,
            aiohttp.ClientPayloadError,
            TimeoutError,
            ConnectionError,
        ),
    ):
        return False
    while error is not None:
        if isinstance(
            error,
            (
                ssl.SSLError,
                aiohttp.ClientSSLError,
                aiohttp.ServerFingerprintMismatch,
                VerificationError,
            ),
        ):
            return False
        error = error.__cause__ or error.__context__
    return True


async def with_retries[T](
    max_retries: int,
    send: Callable[[], Awaitable[T]],
    *,
    failure_delay: Callable[[Exception], float | None],
    result_delay: Callable[[T], float | None] | None = None,
    close: Callable[[T], Awaitable[None]] | None = None,
    deadline: float | None = None,
) -> T:
    """Retry only decisions authorized by the current operation's policy."""
    for attempt in range(max_retries + 1):
        try:
            result = await send()
        except Exception as error:
            if attempt == max_retries:
                raise
            wait = _wait_seconds(failure_delay(error), attempt, deadline)
            if wait is None:
                raise
        else:
            if attempt == max_retries or result_delay is None:
                return result
            wait = _wait_seconds(result_delay(result), attempt, deadline)
            if wait is None:
                return result
            if close is not None:
                await close(result)
        await asyncio.sleep(wait)
    raise AssertionError('unreachable')


def _wait_seconds(
    delay: float | None, attempt: int, deadline: float | None
) -> float | None:
    if delay is None:
        return None
    if delay == BACKOFF:
        delay = 0.5 * 2 ** min(attempt, 4) * (1 - random.random() / 4)
    if deadline is not None and asyncio.get_running_loop().time() + delay >= deadline:
        return None
    return delay


async def retry_fetch(
    max_retries: int,
    send: Callable[[], Awaitable[FetchResponse]],
    *,
    extra_statuses: tuple[int, ...] = (),
    verification: bool = False,
    deadline: float | None = None,
    rate_limit_delay: float | None = None,
) -> FetchResponse:
    """Retry buffered reads without replaying parsing or verification."""

    def delay(response: FetchResponse) -> float | None:
        status = response.status
        headers = response.headers
        if not verification:
            return _http_delay(status, headers, extra_statuses)
        if not should_retry_material(status, headers):
            return None
        if (seconds := retry_after(headers)) is not None:
            return seconds
        if status == 429 and rate_limit_delay is not None:
            return rate_limit_delay
        return BACKOFF

    return await with_retries(
        max_retries,
        send,
        result_delay=delay,
        deadline=deadline,
        failure_delay=lambda error: BACKOFF if _network_error(error) else None,
    )


class RelayStatusError(ApiError):
    """Retain only the retry decision when the relay rejects an envelope."""

    def __init__(self, response: httpx.Response):
        status = response.status_code
        super().__init__(
            api_failure(
                'api.http_status',
                {'resource': 'ohttp', 'status': status},
                retryable=should_retry_response(status, response.headers),
            ).failure
        )
        self.delay = response_delay(response)


class _RetrySend(Exception):
    def __init__(self, error: ApiError | httpx.RequestError, delay: float):
        self.error = error
        self.delay = delay


async def read_rejection_body(response: httpx.Response) -> bytes:
    """Keep the HTTP retry decision when a key rejection cannot be read."""
    try:
        return await response.aread()
    except httpx.RequestError as error:
        delay = response_delay(response)
        if delay is None:
            raise
        raise _RetrySend(error, delay) from error
    finally:
        await response.aclose()


async def dispatch(
    client: httpx.AsyncClient, request: httpx.Request, resource: str
) -> httpx.Response:
    try:
        return await client.send(request, stream=True)
    except RelayStatusError as error:
        if error.delay is not None:
            raise _RetrySend(error, error.delay) from error
        raise
    except ApiError as error:
        if (
            error.failure.code == 'api.transport_failed'
            and (error.failure.details or {}).get('reason') == 'request'
            and _network_error(error.cause)
        ):
            raise _RetrySend(error, BACKOFF) from error
        raise
    except httpx.HTTPError as cause:
        error = api_failure(
            'api.transport_failed',
            {'resource': resource, 'reason': 'request'},
            cause=cause,
            retryable=resource == 'completion',
        )
        if _network_error(cause):
            raise _RetrySend(error, BACKOFF) from cause
        raise error from cause


async def retry_inference(
    max_retries: int, send: Callable[[], Awaitable[Reply]]
) -> Reply:
    try:
        return await with_retries(
            max_retries,
            send,
            failure_delay=lambda error: (
                error.delay if isinstance(error, _RetrySend) else None
            ),
            result_delay=lambda reply: (
                response_delay(reply.response) if reply.replay else None
            ),
            close=lambda reply: reply.response.aclose(),
        )
    except _RetrySend as failure:
        if isinstance(failure.error, ApiError):
            raise failure.error from failure.error.cause
        raise failure.error
