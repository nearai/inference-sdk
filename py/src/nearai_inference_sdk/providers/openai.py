"""Configure OpenAI resources to use the verified Gateway transport."""

from __future__ import annotations

from typing import TYPE_CHECKING

import openai

from . import PLACEHOLDER_API_KEY
from .httpx2 import _create_httpx2_client

if TYPE_CHECKING:
    from ..inference.execute import Inference


def create_openai_client(owner: Inference) -> openai.AsyncOpenAI:
    client = openai.AsyncOpenAI(
        api_key=owner._api_key or PLACEHOLDER_API_KEY,
        base_url=owner.base_url,
        max_retries=owner.max_retries,
        http_client=_create_httpx2_client(owner.provider_request()),
    )
    client.organization = None
    client.project = None
    return client
