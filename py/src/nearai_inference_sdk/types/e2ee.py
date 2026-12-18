"""Inputs and prepared HTTP messages for standalone Chat E2EE."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal

import httpx

from .attestation_common import ClassicalSigningAlgo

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
    """A model public key obtained from verified attestation evidence."""

    signing_algo: ClassicalSigningAlgo
    public_key: str


@dataclass(frozen=True, kw_only=True)
class PreparedE2eeChatRequest:
    """An encrypted request and the matching JSON/SSE response decryptor."""

    request: httpx.Request
    decrypt_response: Callable[[httpx.Response], Awaitable[httpx.Response]]
