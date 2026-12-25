"""Configure OpenAI resources to use the verified Gateway transport."""

from __future__ import annotations

from functools import partial
from typing import TYPE_CHECKING

import openai

from .httpx2 import _create_httpx2_client

if TYPE_CHECKING:
    from ...inference.execute import Inference


def create_openai_client(owner: Inference) -> openai.AsyncOpenAI:
    client = openai.AsyncOpenAI(
        api_key=owner._api_key or 'nearai-inference-sdk-internal',
        base_url=owner.base_url,
        max_retries=0,
        http_client=_create_httpx2_client(partial(owner.send, provider=True)),
    )
    # Both provider SDKs merge environment headers even when given {}.
    # Only forward headers explicitly configured for this Gateway.
    client._custom_headers = {}
    client.organization = None
    client.project = None
    return client
