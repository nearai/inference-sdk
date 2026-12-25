"""Types for encrypted inference requests."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal

import httpx

from ..inference.model_key import ModelKey

type E2eeVersion = Literal[3, 4]
type E2eeV4EndpointPath = Literal[
    '/v1/chat/completions',
    '/v1/completions',
    '/v1/embeddings',
    '/v1/rerank',
    '/v1/score',
    '/v1/images/generations',
]


@dataclass(frozen=True, kw_only=True)
class PreparedE2eeRequest:
    """An encrypted request and the matching JSON/SSE response decryptor."""

    request: httpx.Request
    decrypt_response: Callable[[httpx.Response], Awaitable[httpx.Response]]
    endpoint_path: E2eeV4EndpointPath | None = None
    request_nonce: bytes | None = None


#: Deprecated: use ``ModelKey``.
E2eeModelKey = ModelKey
#: Deprecated: use ``PreparedE2eeRequest``.
PreparedE2eeChatRequest = PreparedE2eeRequest
