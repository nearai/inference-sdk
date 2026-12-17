"""Fetch AMD KDS collateral, sharing downloads and reusing verified inputs."""

import asyncio
from dataclasses import dataclass
from threading import Lock
from time import monotonic

import httpx

from ..utils.consts import AMD_KDS_API_URL
from ..utils.errors import verification_failure
from .retry import BACKOFF, response_delay

_TTL = 30
_MAX_ENTRIES = 64
_RETRY_DELAY = 10


@dataclass(frozen=True)
class _Collateral:
    url: str
    value: str
    expires_at: float


_cache: dict[str, _Collateral] = {}
_lock = Lock()
_pending: dict[tuple[asyncio.AbstractEventLoop, str], asyncio.Task[_Collateral]] = {}


def evict_snp_crl(crl: _Collateral) -> None:
    with _lock:
        if _cache.get(crl.url) is crl:
            del _cache[crl.url]


def cache_verified_snp_collateral(*entries: _Collateral | None) -> None:
    with _lock:
        now = monotonic()
        for entry in entries:
            if entry is None or entry.expires_at <= now or entry.url in _cache:
                continue
            if len(_cache) >= _MAX_ENTRIES:
                del _cache[next(iter(_cache))]
            _cache[entry.url] = entry


def _cached_collateral(url: str) -> _Collateral | None:
    with _lock:
        if cached := _cache.get(url):
            if monotonic() < cached.expires_at:
                return cached
            del _cache[url]
    return None


async def fetch_snp_collateral(path: str | None) -> _Collateral | None:
    if path is None:
        return None
    loop = asyncio.get_running_loop()
    url = AMD_KDS_API_URL + path
    if cached := _cached_collateral(url):
        return cached
    key = (loop, url)
    task = _pending.get(key)
    if task is None or task.done():
        task = loop.create_task(_download(url))
        _pending[key] = task

        def cleanup(done: asyncio.Task[_Collateral]) -> None:
            if _pending.get(key) is done:
                del _pending[key]
            if not done.cancelled():
                done.exception()  # All waiters may have cancelled.

        task.add_done_callback(cleanup)
    return await asyncio.shield(task)


async def _download(url: str) -> _Collateral:
    try:
        async with (
            asyncio.timeout(15) as budget,
            httpx.AsyncClient(timeout=15) as client,
        ):
            response = await client.get(url)
            if response.status_code == 429:
                delay = response_delay(response)
                if delay == BACKOFF and not any(
                    response.headers.get(h) for h in ('retry-after-ms', 'retry-after')
                ):
                    delay = _RETRY_DELAY
                if (
                    delay is not None
                    and 0 <= delay < budget.when() - asyncio.get_running_loop().time()
                ):
                    await asyncio.sleep(delay)
                    if cached := _cached_collateral(url):
                        return cached
                    response = await client.get(url)
            response.raise_for_status()
            return _Collateral(url, response.content.hex(), monotonic() + _TTL)
    except (httpx.HTTPError, TimeoutError) as error:
        raise verification_failure(
            'quote.collateral_unavailable', retryable=True, cause=error
        ) from error
