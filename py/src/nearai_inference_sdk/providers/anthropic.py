"""Configure Anthropic Messages to use the verified Gateway transport."""

from __future__ import annotations

from typing import TYPE_CHECKING

import anthropic as ant
import httpx

from . import PLACEHOLDER_API_KEY
from .httpx2 import _create_httpx2_client

if TYPE_CHECKING:
    from ..inference.execute import Inference


def create_anthropic_client(owner: Inference) -> ant.AsyncAnthropic:
    send_request = owner.provider_request()

    async def send(request: httpx.Request) -> httpx.Response:
        # Anthropic includes v1 in the operation path. Keep the Gateway prefix.
        base = httpx.URL(owner.base_url)
        if request.url.copy_with(query=None) == base.join('v1/messages'):
            request.url = base.join('messages').copy_with(
                query=request.url.query or None
            )
        return await send_request(request)

    return ant.AsyncAnthropic(
        api_key=PLACEHOLDER_API_KEY,
        base_url=owner.base_url,
        default_headers={
            'anthropic-version': owner._headers.get('anthropic-version', '2023-06-01')
        },
        max_retries=owner.max_retries,
        http_client=_create_httpx2_client(send),
    )
