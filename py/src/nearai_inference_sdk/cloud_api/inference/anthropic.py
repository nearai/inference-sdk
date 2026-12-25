"""Configure Anthropic Messages to use the verified Gateway transport."""

from __future__ import annotations

from typing import TYPE_CHECKING

import anthropic as ant
import httpx

from .httpx2 import _create_httpx2_client

if TYPE_CHECKING:
    from ...inference.execute import Inference


def create_anthropic_client(owner: Inference) -> ant.AsyncAnthropic:
    async def send(request: httpx.Request) -> httpx.Response:
        # Anthropic includes v1 in the operation path. Keep the Gateway prefix.
        base = httpx.URL(owner.base_url)
        if request.url.copy_with(query=None) == base.join('v1/messages'):
            request.url = base.join('messages').copy_with(
                query=request.url.query or None
            )
        return await owner.send(request, provider=True)

    client = ant.AsyncAnthropic(
        api_key='@nearai/inference-sdk-internal',
        base_url=owner.base_url,
        max_retries=0,
        http_client=_create_httpx2_client(send),
    )
    client._custom_headers = {
        'anthropic-version': owner._headers.get('anthropic-version', '2023-06-01'),
    }
    return client
