"""HTTP headers for encrypted requests and transformed response bodies."""

from __future__ import annotations

import httpx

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


def _set_json_body_headers(headers: httpx.Headers) -> None:
    for name in (
        'content-length',
        'content-encoding',
        'transfer-encoding',
        'trailer',
        'content-md5',
        'digest',
        'content-digest',
        'repr-digest',
    ):
        headers.pop(name, None)
    headers['content-type'] = 'application/json'
