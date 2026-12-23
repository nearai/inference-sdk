"""Routing and per-endpoint key and receipt policies."""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from ..types.e2ee import E2eeV4EndpointPath
from ..utils.errors import api_failure


@dataclass(frozen=True, kw_only=True)
class Endpoint:
    path: str
    pin_model_key: bool
    gateway_only: bool
    encrypted_path: E2eeV4EndpointPath | None = None


CHAT = Endpoint(
    path='chat/completions',
    pin_model_key=True,
    gateway_only=False,
    encrypted_path='/v1/chat/completions',
)
RESPONSES = Endpoint(path='responses', pin_model_key=True, gateway_only=True)
MESSAGES = Endpoint(path='messages', pin_model_key=False, gateway_only=True)
SYSTEM_ONE = Endpoint(path='systemone', pin_model_key=True, gateway_only=False)
EMBEDDINGS = Endpoint(
    path='embeddings',
    pin_model_key=True,
    gateway_only=False,
    encrypted_path='/v1/embeddings',
)


def create_router(base_url: str):
    base = httpx.URL(base_url)
    routes = {
        base.join(endpoint.path): endpoint
        for endpoint in (CHAT, RESPONSES, MESSAGES, SYSTEM_ONE, EMBEDDINGS)
    }

    def route(request: httpx.Request) -> Endpoint:
        endpoint = routes.get(request.url.copy_with(query=None))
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
