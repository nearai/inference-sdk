"""Fetch AMD KDS collateral, sharing downloads and reusing verified inputs."""

import asyncio

import httpx

from ..utils.consts import AMD_KDS_API_URL
from ..utils.errors import verification_failure
from ..utils.verified_cache import Download, VerifiedCache
from .retry import BACKOFF, VERIFICATION_TIMEOUT, response_delay

_RETRY_DELAY = 10
type _Collateral = Download[str, str]
_cache = VerifiedCache[str, str](share_verified_across_loops=True)


def evict_snp_crl(crl: _Collateral) -> None:
    _cache.evict(crl)


def cache_verified_snp_collateral(*entries: _Collateral | None) -> None:
    for entry in entries:
        if entry is not None:
            _cache.remember(entry)


async def fetch_snp_collateral(path: str | None) -> _Collateral | None:
    if path is None:
        return None
    url = AMD_KDS_API_URL + path
    return await _cache.get_entry(url, lambda: _download(url))


async def _get(client: httpx.AsyncClient, url: str) -> httpx.Response:
    async with client.stream('GET', url) as response:
        if response.is_success:
            await response.aread()
        return response


async def _download(url: str) -> _Collateral:
    try:
        async with (
            asyncio.timeout(VERIFICATION_TIMEOUT) as budget,
            httpx.AsyncClient(timeout=VERIFICATION_TIMEOUT) as client,
        ):
            response = await _get(client, url)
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
                    if cached := _cache.peek(url):
                        return cached
                    response = await _get(client, url)
            response.raise_for_status()
            return _cache.entry(url, response.content.hex())
    except (httpx.HTTPError, TimeoutError) as error:
        raise verification_failure(
            'quote.collateral_unavailable', retryable=True, cause=error
        ) from error
