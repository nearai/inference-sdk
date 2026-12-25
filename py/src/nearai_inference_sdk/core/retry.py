"""Retry buffered inference sends before a successful response is consumed."""

import asyncio
import random
import ssl
from collections.abc import Awaitable, Callable
from email.utils import parsedate_to_datetime
from time import time

import httpx

from ..utils.errors import ApiError, VerificationError, api_failure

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
    for name, scale in [('retry-after-ms', 0.001), ('retry-after', 1)]:
        raw = response.headers.get(name)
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


class InferenceStatusError(ApiError):
    def __init__(self, error: ApiError, response: httpx.Response):
        super().__init__(error.failure)
        self.delay = response_delay(response)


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
    client: httpx.AsyncClient,
    request: httpx.Request,
    resource: str,
    *,
    follow_redirects: bool | None = None,
) -> httpx.Response:
    try:
        if follow_redirects is not None:
            return await client.send(
                request, stream=True, follow_redirects=follow_redirects
            )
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
        except InferenceStatusError as error:
            if attempt == max_retries or error.delay is None:
                raise
            delay = error.delay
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
            delay = 0.5 * 2 ** min(attempt, 4) * (1 - random.random() / 4)
        await asyncio.sleep(delay)
    raise AssertionError('unreachable')
