"""TypeSafe client for a single Gateway decision."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING

import httpx
import typesafe_sdk as typesafe

from ...inference.systemone import _capture
from .httpx2 import _create_httpx2_client

if TYPE_CHECKING:
    from ...inference.execute import Inference


@asynccontextmanager
async def native_system_one_client(
    owner: Inference,
    max_retries: int | None,
) -> AsyncIterator[typesafe.AsyncTypeSafeClient]:
    # Each call owns its pending receipt. The owner shares the verified connections.
    register: Callable[[], None] | None = None

    async def send(request: httpx.Request) -> httpx.Response:
        nonlocal register
        response, register = await _capture(
            owner,
            request,
            owner._request_headers(request.headers),
            max_retries=max_retries,
            validate_decision=True,
        )
        return response

    async with typesafe.AsyncTypeSafeClient(
        api_key='verified-transport',
        base_url=owner.base_url,
        model='',
        http_client=_create_httpx2_client(
            send, endpoint=httpx.URL(owner.base_url).join('systemone')
        ),
        compression=False,
        retry=typesafe.RetryPolicy(max_retries=0),
        timeout=120,
    ) as client:
        yield client
    # Reached only after the official SDK has also constructed the requested model.
    if register is not None:
        register()
