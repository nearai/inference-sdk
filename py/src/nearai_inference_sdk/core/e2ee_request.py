"""Standalone encrypted Chat requests with transport-independent decryption."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any, Literal

import httpx
from pydantic import ValidationError

from ..schemas import CompletionRequestModelSchema
from ..types.e2ee import (
    E2eeModelKey,
    E2eeV4EndpointPath,
    E2eeVersion,
    PreparedE2eeChatRequest,
)
from ..utils.errors import api_failure, verification_failure
from .e2ee import (
    E2eeClientKeyPair,
    build_e2ee_request_aad,
    canonical_e2ee_public_key,
    create_e2ee_client_key_pair,
)
from .e2ee_chat import (
    decrypt_e2ee_chat_response,
    decrypt_e2ee_chat_sse,
    encrypt_e2ee_chat_request,
    parse_e2ee_chat_response,
)
from .e2ee_v4 import (
    E2EE_V4_SUPPORTED_ENDPOINTS,
    decrypt_e2ee_v4_response,
    decrypt_e2ee_v4_sse,
    encrypt_e2ee_v4_request,
)

_REPLACED_BODY_HEADERS = (
    'content-length',
    'transfer-encoding',
    'trailer',
    'content-md5',
    'digest',
    'content-digest',
    'repr-digest',
    'content-encoding',
    'etag',
    'last-modified',
)


async def prepare_e2ee_chat_request(
    request: httpx.Request,
    model_key: E2eeModelKey,
    *,
    version: E2eeVersion = 4,
    key_mode: Literal['ephemeral'] | None = None,
) -> PreparedE2eeChatRequest:
    """Encrypt Chat requests for an already-verified key; perform no network I/O.

    Every call creates a fresh encryption context. The returned decryptor handles JSON
    and streaming SSE without exposing that private key. Keep the original wire
    request and response bytes separately when verifying a completion signature.
    """

    if key_mode not in (None, 'ephemeral') or (key_mode is not None and version != 4):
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
    body = await decode_chat_request(request)
    return prepare_decoded_request(request, model_key, body, version)


def prepare_decoded_request(
    request: httpx.Request,
    model_key: E2eeModelKey,
    body: dict[str, Any],
    version: E2eeVersion,
    endpoint_path: E2eeV4EndpointPath = '/v1/chat/completions',
) -> PreparedE2eeChatRequest:
    if version == 4:
        return _prepare_v4_body(request, model_key, body, endpoint_path)
    if model_key.signing_algo not in ('ed25519', 'ecdsa'):
        raise api_failure(
            'api.invalid_input',
            {'field': 'signing_algo', 'reason': 'unsupported_value'},
        )
    client_key_pair = create_e2ee_client_key_pair(model_key.signing_algo)
    aad = build_e2ee_request_aad(
        E2eeModelKey(
            signing_algo=model_key.signing_algo, public_key=client_key_pair.public_key
        )
    )
    encrypted = encrypt_e2ee_chat_request(body, model_key, aad)
    headers = transformed_body_headers(request.headers)
    headers['content-type'] = 'application/json'
    remove_e2ee_headers(headers)
    headers['x-signing-algo'] = model_key.signing_algo
    headers['x-client-pub-key'] = client_key_pair.public_key
    headers['x-model-pub-key'] = model_key.public_key
    headers['x-encryption-version'] = '3'
    headers['x-no-aliasing'] = 'true'
    headers['x-encrypt-all-fields'] = 'true'

    async def decrypt_response(response: httpx.Response) -> httpx.Response:
        return await _decrypt_response(response, client_key_pair)

    return PreparedE2eeChatRequest(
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
    model_key: E2eeModelKey,
    *,
    endpoint_path: E2eeV4EndpointPath | None = None,
    key_mode: Literal['ephemeral'] | None = None,
) -> PreparedE2eeChatRequest:
    """Prepare v4 JSON with the keys from a verified model report."""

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
    if key_mode not in (None, 'ephemeral'):
        raise api_failure(
            'api.invalid_input', {'field': 'key_mode', 'reason': 'unsupported_value'}
        )
    resolved_path = _resolve_v4_endpoint_path(
        endpoint_path if endpoint_path is not None else request.url.path
    )
    if model_key.signing_algo in ('ml-dsa-65', 'ml-dsa-87'):
        return await _prepare_xwing(request, model_key, resolved_path)
    if model_key.signing_algo not in ('ed25519', 'ecdsa'):
        raise api_failure(
            'api.invalid_input',
            {'field': 'signing_algo', 'reason': 'unsupported_value'},
        )
    if key_mode == 'ephemeral' and resolved_path != '/v1/chat/completions':
        raise api_failure(
            'api.invalid_input',
            {'field': 'endpoint_path', 'reason': 'unsupported_value'},
        )
    try:
        raw_body = json.loads((await request.aread()).decode('utf-8'))
    except (ValueError, UnicodeError) as cause:
        raise api_failure(
            'api.invalid_input',
            {'field': 'request body', 'reason': 'invalid_json'},
            cause=cause,
        ) from cause
    if not isinstance(raw_body, dict):
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'request body',
                'reason': 'unsupported_value',
                'expected': 'a JSON object request with a string model',
            },
        )
    return _prepare_v4_body(request, model_key, raw_body, resolved_path, key_mode)


async def _prepare_xwing(
    request: httpx.Request, key: E2eeModelKey, path: E2eeV4EndpointPath
) -> PreparedE2eeChatRequest:
    try:
        from . import pq_e2ee_v4 as pq
    except ImportError as exc:
        raise ImportError(
            'Install nearai-inference-sdk[pq] to use post-quantum profiles'
        ) from exc
    from .pq_model import _model_binding

    raw = await request.aread()
    try:
        payload = pq._strict_json_loads(raw.decode())
        model = payload.get('model') if isinstance(payload, dict) else None
        if not isinstance(model, str) or not model.strip():
            raise ValueError('Expected a model name')
    except ValueError as exc:
        raise api_failure(
            'api.invalid_input',
            {'field': 'request body', 'reason': 'invalid_json'},
            cause=exc,
        ) from exc
    stream = pq._validate_stream(path, payload)
    headers = httpx.Headers(request.headers)
    for name in _REPLACED_BODY_HEADERS:
        headers.pop(name, None)
    remove_e2ee_headers(headers)
    try:
        encryption = pq._decode(key.encryption_public_key or '')
        signing = pq._decode(key.public_key)
        _, pin = _model_binding(key.signing_algo, model, encryption, signing)
        body, headers, state = pq._seal_request(
            key.signing_algo, model, path, stream, raw, pin, encryption, headers
        )
    except (ValueError, TypeError) as exc:
        raise api_failure(
            'api.invalid_input',
            {'field': 'model_key', 'reason': 'unsupported_value'},
            cause=exc,
        ) from exc
    prepared = httpx.Request(
        'POST',
        request.url,
        headers=headers,
        content=body,
        extensions=dict(request.extensions),
    )

    async def decrypt_response(response: httpx.Response) -> httpx.Response:
        if not response.is_success:
            return response
        result = pq._decrypt_response(response, prepared, state)
        if not stream:
            await result.aread()
        return result

    return PreparedE2eeChatRequest(
        request=prepared,
        decrypt_response=decrypt_response,
        endpoint_path=path,
        request_nonce=state.nonce,
    )


def _prepare_v4_body(
    request: httpx.Request,
    model_key: E2eeModelKey,
    raw_body: dict[str, Any],
    resolved_path: E2eeV4EndpointPath,
    key_mode: Literal['ephemeral'] | None = None,
) -> PreparedE2eeChatRequest:
    client_key_pair = create_e2ee_client_key_pair(model_key.signing_algo)
    encrypted = encrypt_e2ee_v4_request(
        raw_body, resolved_path, model_key, client_key_pair
    )
    reply_key = E2eeModelKey(
        signing_algo=client_key_pair.signing_algo,
        public_key=client_key_pair.public_key,
    )
    headers = httpx.Headers(request.headers)
    for name in _REPLACED_BODY_HEADERS:
        headers.pop(name, None)
    headers['content-type'] = 'application/json'
    remove_e2ee_headers(headers)
    headers['x-signing-algo'] = model_key.signing_algo
    headers['x-client-pub-key'] = client_key_pair.public_key
    headers['x-model-pub-key'] = model_key.public_key
    headers['x-encryption-version'] = '4'
    if key_mode is not None:
        _, public = canonical_e2ee_public_key(model_key)
        headers['x-model-pub-key'] = (
            public[1:] if model_key.signing_algo == 'ecdsa' else public
        ).hex()
        headers['x-key-mode'] = key_mode
    headers['x-no-aliasing'] = 'true'

    async def decrypt_response(response: httpx.Response) -> httpx.Response:
        return await _decrypt_v4_response(
            response,
            reply_key,
            encrypted.request_shared_secret,
            encrypted.request_nonce,
            encrypted.endpoint_path,
            encrypted.outer_stream,
        )

    return PreparedE2eeChatRequest(
        request=httpx.Request(
            request.method,
            request.url,
            headers=headers,
            json=encrypted.body,
            extensions=dict(request.extensions),
        ),
        decrypt_response=decrypt_response,
        request_nonce=encrypted.request_nonce,
        endpoint_path=resolved_path,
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
    reply_key: E2eeModelKey,
    request_shared_secret: bytes,
    request_nonce: bytes,
    endpoint_path: E2eeV4EndpointPath,
    outer_stream: bool,
) -> httpx.Response:
    if not response.is_success:
        return response
    headers = httpx.Headers(response.headers)
    for name in _REPLACED_BODY_HEADERS:
        headers.pop(name, None)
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
    if is_sse or not is_json_response(response):
        await response.aclose()
        raise verification_failure('e2ee.decryption_failed', {'field': 'content_type'})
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
        body = json.loads(
            raw.decode('utf-8'),
            parse_constant=reject_json_constant,
        )
    except (ValueError, UnicodeError) as cause:
        raise api_failure(
            'api.invalid_response',
            {
                'path': 'Chat Completions response',
                'expected': 'a JSON object response',
                'actual': 'invalid JSON',
            },
            cause=cause,
        ) from cause
    if not isinstance(body, dict):
        raise api_failure(
            'api.invalid_response',
            {
                'path': 'Chat Completions response',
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
        json=decrypted,
    )


class _DecryptedV4SseStream(httpx.AsyncByteStream):
    def __init__(
        self,
        response: httpx.Response,
        reply_key: E2eeModelKey,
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


async def decode_chat_request(request: httpx.Request) -> dict[str, Any]:
    """Read and validate the external HTTP request's minimal Chat boundary."""

    try:
        body = json.loads((await request.aread()).decode('utf-8'))
    except (ValueError, UnicodeError) as cause:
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


def reject_json_constant(token: str) -> Any:
    raise ValueError(f'non-finite JSON constant: {token}')


def _media_type_essence(content_type: str | None) -> str:
    if not content_type:
        return ''
    return content_type.split(';', 1)[0].strip().lower()


def is_json_response(response: httpx.Response) -> bool:
    return (
        _media_type_essence(response.headers.get('content-type')) == 'application/json'
    )


def is_server_sent_event_response(response: httpx.Response) -> bool:
    return (
        _media_type_essence(response.headers.get('content-type')) == 'text/event-stream'
    )


def remove_e2ee_headers(headers: httpx.Headers) -> None:
    for name in (
        'x-signing-algo',
        'x-client-pub-key',
        'x-model-pub-key',
        'x-encryption-version',
        'x-key-mode',
        'x-encrypt-all-fields',
    ):
        headers.pop(name, None)


def transformed_body_headers(headers: httpx.Headers) -> httpx.Headers:
    result = httpx.Headers(headers)
    for name in _REPLACED_BODY_HEADERS:
        result.pop(name, None)
    return result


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
        body = json.loads(raw.decode('utf-8'))
    except (ValueError, UnicodeError) as cause:
        raise api_failure(
            'api.invalid_response',
            {
                'path': 'Chat Completions response',
                'expected': 'a JSON Chat Completions object',
                'actual': 'invalid JSON',
            },
            cause=cause,
        ) from cause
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
