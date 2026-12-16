"""Retry online verification lookups and buffered inference sends."""

import asyncio
import random
import ssl
from collections.abc import Awaitable, Callable, Mapping
from email.utils import parsedate_to_datetime
from time import time

import aiohttp
import httpx

from ..utils.errors import ApiError, VerificationError, api_failure
from ..utils.fetch import FetchResponse

BACKOFF = -1.0


def validate_retries(count: int) -> int:
    if type(count) is not int or count < 0:
        raise ValueError('max_retries must be a non-negative integer')
    return count


def response_delay(response: httpx.Response) -> float | None:
    status = response.status_code
    hint = response.headers.get('x-should-retry')
    if (
        status < 300
        or hint == 'false'
        or (
            hint != 'true' and status not in (408, 409, 429) and not 500 <= status < 600
        )
    ):
        return None
    return _retry_after(response.headers)


def _retry_after(headers: Mapping[str, str]) -> float | None:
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
        if delay > 120:
            return None
        if delay >= 0:
            return delay
    return BACKOFF


def _backoff(attempt: int) -> float:
    return 0.5 * 2 ** min(attempt, 4) * (1 - random.random() / 4)


VERIFICATION_TIMEOUT = 30


async def fetch_verification(
    send: Callable[[], Awaitable[FetchResponse]],
) -> FetchResponse:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + VERIFICATION_TIMEOUT
    async with asyncio.timeout_at(deadline):
        for attempt in range(3):
            try:
                response = await send()
            except (
                aiohttp.ClientSSLError,
                aiohttp.ServerFingerprintMismatch,
                ssl.SSLError,
            ):
                raise
            except (aiohttp.ClientConnectionError, TimeoutError, ConnectionError):
                delay = _backoff(attempt)
                if attempt == 2 or loop.time() + delay >= deadline:
                    raise
            else:
                status = response.status
                if attempt == 2 or (
                    status not in (408, 429) and not 500 <= status < 600
                ):
                    return response
                after = _retry_after(response.headers)
                if after is None:
                    return response
                delay = _backoff(attempt) if after == BACKOFF else after
                if loop.time() + delay >= deadline:
                    return response
            await asyncio.sleep(delay)
    raise AssertionError('unreachable')


class RelayStatusError(ApiError):
    """Retain only the retry decision when the relay rejects an envelope."""

    def __init__(self, response: httpx.Response):
        status = response.status_code
        super().__init__(
            api_failure(
                'api.http_status',
                {'resource': 'ohttp', 'status': status},
                retryable=status == 429 or status >= 500,
            ).failure
        )
        self.delay = response_delay(response)


class _RetrySend(Exception):
    def __init__(self, error: ApiError, delay: float):
        self.error = error
        self.delay = delay


def _network_error(error: BaseException | None) -> bool:
    if not isinstance(
        error, (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError)
    ):
        return False
    while error is not None:
        if isinstance(error, (ssl.SSLError, VerificationError)):
            return False
        error = error.__cause__ or error.__context__
    return True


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
    max_retries: int, send: Callable[[], Awaitable[httpx.Response]]
) -> httpx.Response:
    for attempt in range(max_retries + 1):
        try:
            response = await send()
        except _RetrySend as failure:
            if attempt == max_retries:
                raise failure.error from failure.error.cause
            delay = failure.delay
        else:
            delay = response_delay(response)
            if delay is None or attempt == max_retries:
                return response
            await response.aclose()
        if delay == BACKOFF:
            delay = _backoff(attempt)
        await asyncio.sleep(delay)
    raise AssertionError('unreachable')
