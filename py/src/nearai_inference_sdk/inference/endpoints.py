"""Model key routing, encryption and signature requirements by endpoint."""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from ..types.e2ee import E2eeV4EndpointPath
from ..utils.errors import api_failure


@dataclass(frozen=True, kw_only=True)
class Endpoint:
    path: str
    pin_model_key: bool
    requires_gateway_signature: bool
    encrypted_path: E2eeV4EndpointPath | None = None
    pq_only: bool = False
    non_streaming: bool = False


CHAT = Endpoint(
    path='chat/completions',
    pin_model_key=True,
    requires_gateway_signature=False,
    encrypted_path='/v1/chat/completions',
)
EMBEDDINGS = Endpoint(
    path='embeddings',
    pin_model_key=True,
    requires_gateway_signature=False,
    encrypted_path='/v1/embeddings',
    non_streaming=True,
)
RESPONSES = Endpoint(
    path='responses',
    pin_model_key=True,
    requires_gateway_signature=True,
)
MESSAGES = Endpoint(
    path='messages',
    pin_model_key=False,
    requires_gateway_signature=True,
)
SYSTEM_ONE = Endpoint(
    path='systemone',
    pin_model_key=True,
    requires_gateway_signature=False,
)


TEXT = Endpoint(
    path='completions',
    pin_model_key=False,
    requires_gateway_signature=True,
    pq_only=True,
)
RERANK = Endpoint(
    path='rerank',
    pin_model_key=True,
    requires_gateway_signature=False,
    encrypted_path='/v1/rerank',
    pq_only=True,
    non_streaming=True,
)
SCORE = Endpoint(
    path='score',
    pin_model_key=True,
    requires_gateway_signature=False,
    encrypted_path='/v1/score',
    pq_only=True,
    non_streaming=True,
)
IMAGES = Endpoint(
    path='images/generations',
    pin_model_key=True,
    requires_gateway_signature=False,
    encrypted_path='/v1/images/generations',
    pq_only=True,
    non_streaming=True,
)


def create_router(base_url: str, *, pq: bool = False):
    base = httpx.URL(base_url)
    routes = {
        base.join(endpoint.path): endpoint
        for endpoint in (
            CHAT,
            EMBEDDINGS,
            RESPONSES,
            MESSAGES,
            SYSTEM_ONE,
            TEXT,
            RERANK,
            SCORE,
            IMAGES,
        )
        if (pq and endpoint is not SYSTEM_ONE) or (not pq and not endpoint.pq_only)
    }

    def route(request: httpx.Request) -> Endpoint:
        endpoint = routes.get(request.url if pq else request.url.copy_with(query=None))
        if request.method == 'POST' and endpoint is not None:
            return endpoint
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'request',
                'reason': 'unsupported_value',
                'expected': 'a POST to a supported inference creation endpoint',
            },
        )

    return route
