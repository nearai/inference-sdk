"""Download raw AMD KDS bodies using the verifier's own cache."""

import aiohttp

from ..transport.verification import FetchResponse, fetch_material
from ..utils.consts import AMD_KDS_API_URL
from ..utils.errors import verification_failure
from .verified_cache import Download, VerifiedCache


async def fetch_snp_collateral(
    cache: VerifiedCache[str, bytes],
    path: str | None,
    kds_url: str = AMD_KDS_API_URL,
) -> Download[str, bytes] | None:
    if path is None:
        return None
    url = kds_url.rstrip('/') + path
    return await cache.get_entry(url, lambda: _download(url, cache))


async def _download(url: str, cache: VerifiedCache[str, bytes]) -> Download[str, bytes]:
    cached = None

    def cached_response() -> FetchResponse | None:
        # Another verification may have accepted an earlier download during backoff.
        nonlocal cached
        cached = cache.peek(url)
        return FetchResponse(status=200, body=cached.value) if cached else None

    try:
        response = await fetch_material(
            url,
            allow_redirects=False,
            rate_limit_delay=10,
            cached_response=cached_response,
        )
    except (aiohttp.ClientError, OSError, TimeoutError) as error:
        raise verification_failure(
            'quote.collateral_unavailable', retryable=True, cause=error
        ) from error
    if response.status != 200:
        raise verification_failure('quote.collateral_unavailable', retryable=True)
    return cached or cache.entry(url, response.body)
