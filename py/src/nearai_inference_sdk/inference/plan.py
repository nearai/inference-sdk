"""Model key routing, encryption and signature requirements by endpoint."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

import httpx

from ..types.attestation_common import is_pq
from ..types.e2ee import E2eeV4EndpointPath
from ..utils.errors import api_failure
from .options import ClientOptions, RequestOptions

CHAT = 'chat/completions'
EMBEDDINGS = 'embeddings'
RESPONSES = 'responses'
MESSAGES = 'messages'
SYSTEM_ONE = 'systemone'
TEXT = 'completions'
IMAGES = 'images/generations'


@dataclass(frozen=True, kw_only=True)
class InferencePlan:
    path: str
    pin_model_key: bool
    requires_gateway_signature: bool
    encrypted_path: E2eeV4EndpointPath | None = None
    receipt_id: Literal['body', 'optional-body', 'inference-id', 'x-generation-id'] = (
        'body'
    )

    @property
    def non_streaming(self) -> bool:
        return self.path in (EMBEDDINGS, IMAGES)


def plan_inference(path: str, options: RequestOptions) -> InferencePlan:
    pq = is_pq(options.signing_algo)
    if path == SYSTEM_ONE:
        if pq or options.e2ee or (isinstance(options, ClientOptions) and options.ohttp):
            raise api_failure(
                'api.invalid_input',
                {
                    'field': 'systemone',
                    'reason': 'unsupported_value',
                    'expected': 'System One requires a classical signing algorithm, e2ee=False and ohttp=False',
                },
            )
        return InferencePlan(
            path=path,
            pin_model_key=True,
            requires_gateway_signature=False,
            receipt_id='x-generation-id',
        )
    if path in (RESPONSES, MESSAGES, TEXT):
        if options.e2ee:
            raise api_failure(
                'api.invalid_input',
                {
                    'field': 'e2ee',
                    'reason': 'unsupported_value',
                    'expected': f'E2EE disabled for {path}',
                },
            )
        return InferencePlan(
            path=path,
            pin_model_key=path == RESPONSES and not pq,
            requires_gateway_signature=True,
        )
    if path == EMBEDDINGS and not pq:
        validate_embedding_mode(options)
    gateway_signed = pq and not options.e2ee
    receipt_id = 'body'
    if path == EMBEDDINGS and not pq:
        receipt_id = 'optional-body'
    elif path in (EMBEDDINGS, IMAGES) and gateway_signed:
        receipt_id = 'inference-id'
    return InferencePlan(
        path=path,
        pin_model_key=not gateway_signed,
        requires_gateway_signature=gateway_signed,
        receipt_id=receipt_id,
        encrypted_path=_ENCRYPTED_PATHS[path] if options.e2ee else None,
    )


_ENCRYPTED_PATHS: dict[str, E2eeV4EndpointPath] = {
    CHAT: '/v1/chat/completions',
    EMBEDDINGS: '/v1/embeddings',
    IMAGES: '/v1/images/generations',
}


def validate_embedding_mode(options: RequestOptions) -> None:
    if options.e2ee and (
        options.e2ee_version != 4 or options.model_key_mode is not None
    ):
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'e2ee',
                'reason': 'unsupported_value',
                'expected': 'E2EE v4 with the default model key for embeddings',
            },
        )


def create_router(options: RequestOptions):
    base = httpx.URL(options.base_url)
    pq = is_pq(options.signing_algo)
    paths = [CHAT, EMBEDDINGS, RESPONSES, MESSAGES]
    paths.extend([TEXT, IMAGES] if pq else [SYSTEM_ONE])
    routes = {base.join(path): path for path in paths}

    def route(request: httpx.Request) -> InferencePlan:
        path = routes.get(request.url if pq else request.url.copy_with(query=None))
        if request.method == 'POST' and path is not None:
            return plan_inference(path, options)
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'request',
                'reason': 'unsupported_value',
                'expected': 'a POST to a supported inference creation endpoint',
            },
        )

    return route
