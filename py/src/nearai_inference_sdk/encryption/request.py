"""Encrypted inference requests with transport-independent decryption."""

from __future__ import annotations

import codecs
from collections.abc import AsyncIterator
from typing import Any, Literal

import httpx
from pydantic import ValidationError

from ..schemas import CompletionRequestModelSchema
from ..transport.headers import (
    is_json_response,
    is_server_sent_event_response,
    remove_e2ee_headers,
    transformed_body_headers,
)
from ..types.e2ee import E2eeV4EndpointPath, E2eeVersion, PreparedE2eeRequest
from ..utils.errors import api_failure, verification_failure
from ..utils.json import parse_json
from .classical import (
    E2eeClientKeyPair,
    build_e2ee_request_aad,
    create_e2ee_client_key_pair,
)
from .model_key import ModelKey, PqModelKey, RoutingKey, model_key_pin, resolve_key_mode
from .v3.chat import (
    decrypt_e2ee_chat_response,
    decrypt_e2ee_chat_sse,
    encrypt_e2ee_chat_request,
    parse_e2ee_chat_response,
)
from .v4.classical import (
    decrypt_e2ee_v4_response,
    decrypt_e2ee_v4_sse,
    encrypt_e2ee_v4_request,
)
from .v4.protocol import E2EE_V4_SUPPORTED_ENDPOINTS


async def decode_inference_request(request: httpx.Request) -> dict[str, Any]:
    """Buffer the JSON body and validate the model before attestation."""

    try:
        body = parse_json(await request.aread())
    except ValueError as cause:
        raise api_failure(
            'api.invalid_input',
            {'field': 'request body', 'reason': 'invalid_json'},
            cause=cause,
        ) from cause
    try:
        CompletionRequestModelSchema.model_validate(body)
        return body
    except ValidationError as cause:
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'request body',
                'reason': 'unsupported_value',
                'expected': 'a JSON inference request with a string model',
            },
            cause=cause,
        ) from cause


async def prepare_e2ee_chat_request(
    request: httpx.Request,
    model_key: RoutingKey,
    *,
    version: E2eeVersion = 4,
    key_mode: Literal['ephemeral'] | None = None,
) -> PreparedE2eeRequest:
    """Encrypt Chat requests for an already-verified key; perform no network I/O.

    Every call creates a fresh response key. The returned decryptor handles JSON
    and streaming SSE without exposing that private key. Keep the original wire
    request and response bytes separately when verifying a completion signature.
    """

    if version != 4 and resolve_key_mode(model_key, key_mode) is not None:
        raise api_failure(
            'api.invalid_input', {'field': 'key_mode', 'reason': 'unsupported_value'}
        )
    if type(version) is not int or version not in (3, 4):
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'version',
                'reason': 'unsupported_value',
                'expected': '3 or 4',
                'actual': str(version),
            },
        )
    if version == 4:
        return await prepare_e2ee_v4_request(
            request, model_key, endpoint_path='/v1/chat/completions', key_mode=key_mode
        )

    if request.method != 'POST':
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'request',
                'reason': 'unsupported_value',
                'expected': 'a POST Chat Completions request',
                'actual': request.method,
            },
        )
    body = await decode_inference_request(request)
    return prepare_decoded_request(request, model_key, body, version)


def prepare_decoded_request(
    request: httpx.Request,
    model_key: RoutingKey,
    body: dict[str, Any],
    version: E2eeVersion,
    *,
    endpoint_path: E2eeV4EndpointPath = '/v1/chat/completions',
    key_mode: Literal['ephemeral'] | None = None,
) -> PreparedE2eeRequest:
    if isinstance(model_key, PqModelKey):
        if version != 4:
            raise api_failure(
                'api.invalid_input', {'field': 'version', 'reason': 'unsupported_value'}
            )
        from .v4.pq import prepare_pq_request

        return prepare_pq_request(request, model_key, body, endpoint_path)
    if version == 4:
        return _prepare_v4_body(request, model_key, body, endpoint_path, key_mode)
    if endpoint_path != '/v1/chat/completions' or key_mode is not None:
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'e2ee',
                'reason': 'unsupported_value',
                'expected': 'Chat Completions for v3',
            },
        )
    client_key_pair = create_e2ee_client_key_pair(model_key.signing_algo)
    aad = build_e2ee_request_aad(
        ModelKey(
            signing_algo=model_key.signing_algo, public_key=client_key_pair.public_key
        )
    )
    encrypted = encrypt_e2ee_chat_request(body, model_key, aad)
    headers = _encryption_headers(
        request.headers, model_key, client_key_pair.public_key, version
    )
    headers['x-encrypt-all-fields'] = 'true'

    async def decrypt_response(response: httpx.Response) -> httpx.Response:
        return await _decrypt_response(response, client_key_pair)

    return PreparedE2eeRequest(
        request=httpx.Request(
            request.method,
            request.url,
            headers=headers,
            json=encrypted,
            extensions=dict(request.extensions),
        ),
        decrypt_response=decrypt_response,
    )


async def prepare_e2ee_v4_request(
    request: httpx.Request,
    model_key: RoutingKey,
    *,
    endpoint_path: E2eeV4EndpointPath | None = None,
    key_mode: Literal['ephemeral'] | None = None,
) -> PreparedE2eeRequest:
    """Prepare an encrypted v4 JSON request for an already selected key."""

    if request.method != 'POST':
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'request',
                'reason': 'unsupported_value',
                'expected': 'a POST JSON request',
                'actual': request.method,
            },
        )
    key_mode = resolve_key_mode(model_key, key_mode)
    resolved_path = _resolve_v4_endpoint_path(
        endpoint_path if endpoint_path is not None else request.url.path
    )
    if (
        isinstance(model_key, ModelKey)
        and key_mode is not None
        and resolved_path != '/v1/chat/completions'
    ):
        raise api_failure(
            'api.invalid_input',
            {'field': 'endpoint_path', 'reason': 'unsupported_value'},
        )
    body = await decode_inference_request(request)
    return prepare_decoded_request(
        request, model_key, body, 4, endpoint_path=resolved_path, key_mode=key_mode
    )


def _encryption_headers(
    original: httpx.Headers,
    model_key: ModelKey,
    client_public_key: str,
    version: E2eeVersion,
    *,
    key_mode: Literal['ephemeral'] | None = None,
) -> httpx.Headers:
    headers = transformed_body_headers(original)
    headers['content-type'] = 'application/json'
    remove_e2ee_headers(headers)
    headers['x-signing-algo'] = model_key.signing_algo
    headers['x-client-pub-key'] = client_public_key
    headers['x-model-pub-key'] = (
        model_key_pin(model_key) if key_mode is not None else model_key.public_key
    )
    headers['x-encryption-version'] = str(version)
    headers['x-no-aliasing'] = 'true'
    if key_mode is not None:
        headers['x-key-mode'] = key_mode
    return headers


def _prepare_v4_body(
    request: httpx.Request,
    model_key: ModelKey,
    body: dict[str, Any],
    resolved_path: E2eeV4EndpointPath,
    key_mode: Literal['ephemeral'] | None = None,
) -> PreparedE2eeRequest:
    client_key_pair = create_e2ee_client_key_pair(model_key.signing_algo)
    # The caller may include numeric literals that cannot round-trip through a float.
    encrypted = encrypt_e2ee_v4_request(
        body,
        resolved_path,
        model_key,
        client_key_pair,
        raw_body_bytes=request.content.removeprefix(codecs.BOM_UTF8),
    )
    reply_key = ModelKey(
        signing_algo=client_key_pair.signing_algo,
        public_key=client_key_pair.public_key,
    )
    headers = _encryption_headers(
        request.headers, model_key, client_key_pair.public_key, 4, key_mode=key_mode
    )

    async def decrypt_response(response: httpx.Response) -> httpx.Response:
        return await _decrypt_v4_response(
            response,
            reply_key,
            encrypted.request_shared_secret,
            encrypted.request_nonce,
            encrypted.endpoint_path,
            encrypted.outer_stream,
        )

    return PreparedE2eeRequest(
        request=httpx.Request(
            request.method,
            request.url,
            headers=headers,
            json=encrypted.body,
            extensions=dict(request.extensions),
        ),
        decrypt_response=decrypt_response,
    )


def _resolve_v4_endpoint_path(path: str) -> E2eeV4EndpointPath:
    for supported in E2EE_V4_SUPPORTED_ENDPOINTS:
        if path == supported or path.endswith(supported):
            return supported
    raise api_failure(
        'api.invalid_input',
        {
            'field': 'endpoint_path',
            'reason': 'unsupported_value',
            'expected': ', '.join(E2EE_V4_SUPPORTED_ENDPOINTS),
            'actual': path,
        },
    )


async def _decrypt_v4_response(
    response: httpx.Response,
    reply_key: ModelKey,
    request_shared_secret: bytes,
    request_nonce: bytes,
    endpoint_path: E2eeV4EndpointPath,
    outer_stream: bool,
) -> httpx.Response:
    if not response.is_success:
        return response
    headers = transformed_body_headers(response.headers)
    try:
        request = response.request
    except RuntimeError:
        request = None
    is_sse = is_server_sent_event_response(response)
    if outer_stream:
        if not is_sse:
            await response.aclose()
            raise verification_failure(
                'e2ee.decryption_failed', {'field': 'content_type'}
            )
        return httpx.Response(
            status_code=response.status_code,
            headers=headers,
            extensions=dict(response.extensions),
            request=request,
            stream=_DecryptedV4SseStream(
                response,
                reply_key,
                request_shared_secret,
                request_nonce,
                endpoint_path,
            ),
        )
    if not is_json_response(response):
        await response.aclose()
        raise verification_failure('e2ee.decryption_failed', {'field': 'content_type'})
    body = await _read_response_json(response)
    if not isinstance(body, dict):
        raise api_failure(
            'api.invalid_response',
            {
                'path': 'encrypted inference response',
                'expected': 'a JSON object response',
                'actual': 'invalid',
            },
        )
    decrypted = decrypt_e2ee_v4_response(
        body, reply_key, request_shared_secret, request_nonce, endpoint_path
    )
    headers['content-type'] = 'application/json'
    return httpx.Response(
        status_code=response.status_code,
        headers=headers,
        extensions=dict(response.extensions),
        request=request,
        content=decrypted,
    )


class _DecryptedV4SseStream(httpx.AsyncByteStream):
    def __init__(
        self,
        response: httpx.Response,
        reply_key: ModelKey,
        request_shared_secret: bytes,
        request_nonce: bytes,
        endpoint_path: E2eeV4EndpointPath,
    ):
        self.response = response
        self.reply_key = reply_key
        self.request_shared_secret = request_shared_secret
        self.request_nonce = request_nonce
        self.endpoint_path = endpoint_path

    async def __aiter__(self) -> AsyncIterator[bytes]:
        try:
            async for chunk in decrypt_e2ee_v4_sse(
                self.response.aiter_bytes(),
                self.reply_key,
                self.request_shared_secret,
                self.request_nonce,
                self.endpoint_path,
            ):
                yield chunk
        finally:
            await self.response.aclose()

    async def aclose(self) -> None:
        await self.response.aclose()


async def _read_response_json(response: httpx.Response) -> Any:
    try:
        raw = await response.aread()
    except httpx.HTTPError as cause:
        raise api_failure(
            'api.transport_failed',
            {'resource': 'completion', 'reason': 'response_body'},
            retryable=True,
            cause=cause,
        ) from cause
    finally:
        await response.aclose()
    try:
        return parse_json(raw)
    except ValueError as cause:
        raise api_failure(
            'api.invalid_response',
            {
                'path': 'encrypted inference response',
                'expected': 'a JSON object response',
                'actual': 'invalid JSON',
            },
            cause=cause,
        ) from cause


async def _decrypt_response(
    response: httpx.Response, client_key_pair: E2eeClientKeyPair
) -> httpx.Response:
    if not response.is_success:
        return response
    headers = transformed_body_headers(response.headers)
    try:
        request = response.request
    except RuntimeError:
        request = None
    if is_server_sent_event_response(response):
        return httpx.Response(
            status_code=response.status_code,
            headers=headers,
            extensions=dict(response.extensions),
            request=request,
            stream=_DecryptedSseStream(response, client_key_pair),
        )
    body = await _read_response_json(response)
    parsed = parse_e2ee_chat_response(body)
    decrypted = decrypt_e2ee_chat_response(parsed, client_key_pair)
    headers['content-type'] = 'application/json'
    return httpx.Response(
        status_code=response.status_code,
        headers=headers,
        extensions=dict(response.extensions),
        request=request,
        json=decrypted,
    )


class _DecryptedSseStream(httpx.AsyncByteStream):
    def __init__(self, response: httpx.Response, client_key_pair: E2eeClientKeyPair):
        self.response = response
        self.client_key_pair = client_key_pair

    async def __aiter__(self) -> AsyncIterator[bytes]:
        try:
            async for chunk in decrypt_e2ee_chat_sse(
                self.response.aiter_bytes(), self.client_key_pair
            ):
                yield chunk
        finally:
            await self.response.aclose()

    async def aclose(self) -> None:
        await self.response.aclose()
