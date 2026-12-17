"""Fetch AMD KDS collateral, sharing only concurrent requests on the same loop."""

import asyncio

import httpx

from ..utils.consts import AMD_KDS_API_URL
from ..utils.errors import verification_failure
from .retry import response_delay

_pending: dict[tuple[asyncio.AbstractEventLoop, str], asyncio.Task[str]] = {}


async def fetch_snp_collateral(path: str | None) -> str | None:
    if path is None:
        return None
    loop = asyncio.get_running_loop()
    key = (loop, AMD_KDS_API_URL + path)
    task = _pending.get(key)
    if task is None or task.done():
        task = loop.create_task(_download(key[1]))
        _pending[key] = task

        def cleanup(done: asyncio.Task[str]) -> None:
            if _pending.get(key) is done:
                del _pending[key]
            if not done.cancelled():
                done.exception()  # All waiters may have cancelled.

        task.add_done_callback(cleanup)
    return await asyncio.shield(task)


async def _download(url: str) -> str:
    try:
        async with (
            asyncio.timeout(15) as budget,
            httpx.AsyncClient(timeout=15) as client,
        ):
            response = await client.get(url)
            if response.status_code == 429:
                delay = response_delay(response)
                if (
                    delay is not None
                    and 0 <= delay < budget.when() - asyncio.get_running_loop().time()
                ):
                    await asyncio.sleep(delay)
                    response = await client.get(url)
            response.raise_for_status()
            return response.content.hex()
    except (httpx.HTTPError, TimeoutError) as error:
        raise verification_failure(
            'quote.collateral_unavailable', retryable=True, cause=error
        ) from error
