"""Model keys and prepared HTTP requests for encrypted inference."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal

import httpx

from .attestation_common import SigningAlgo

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
class E2eeModelKey:
    """A model public key for routing and optional request encryption."""

    signing_algo: SigningAlgo
    public_key: str


@dataclass(frozen=True, kw_only=True)
class PreparedE2eeChatRequest:
    """An encrypted request and the matching JSON/SSE response decryptor."""

    request: httpx.Request
    decrypt_response: Callable[[httpx.Response], Awaitable[httpx.Response]]


# Keep the original classes so existing imports and pickles continue to work.
ModelKey = E2eeModelKey
PreparedE2eeRequest = PreparedE2eeChatRequest
