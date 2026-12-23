"""E2EE v4 whole-body authenticated envelope and SSE verification."""

from __future__ import annotations

import codecs
import hmac
import json
import re
import secrets
import struct
import time
from collections.abc import AsyncIterator, Collection
from dataclasses import dataclass
from typing import Any

from ..types.e2ee import E2eeModelKey, E2eeV4EndpointPath
from ..utils.common import hex_to_bytes
from ..utils.errors import ApiError, api_failure, verification_failure
from ..utils.json import parse_json
from ..utils.sse import split_sse_lines, sse_fields, sse_record_ranges
from .e2ee import (
    E2eeClientKeyPair,
    canonical_e2ee_public_key,
    decrypt_e2ee_symmetric,
    derive_hkdf_sha256,
    encrypt_e2ee_bytes_with_shared_secret,
    encrypt_e2ee_symmetric,
    symmetric_nonce_bytes,
)
from .e2ee_v4_frames import (
    E2EE_V4_REQUEST_NONCE_BYTES,
    decode_e2ee_v4_response_frame,
    encode_e2ee_v4_request_frame,
    encode_e2ee_v4_response_frame,
)

E2EE_V4_REQUEST_DOMAIN = b'nearai-e2ee-request-v4'
E2EE_V4_RESPONSE_KEY_DOMAIN = b'nearai-e2ee-response-key-v4'
E2EE_V4_RESPONSE_DOMAIN = b'nearai-e2ee-response-v4'
E2EE_V4_RESPONSE_SALT_BYTES = 16

E2EE_V4_FRAME_KIND_RESPONSE = 1
E2EE_V4_FRAME_KIND_STREAM_EVENT = 2
E2EE_V4_FRAME_KIND_STREAM_END = 3
E2EE_V4_FRAME_KIND_STREAM_ABORT = 4

_AUTH_TAG_BYTES = 16
_SHARED_SECRET_BYTES = 32

_STREAM_ENDPOINTS = frozenset({'/v1/chat/completions', '/v1/completions'})

_ALLOWED_OUTER_METADATA_KEYS = frozenset(
    {'id', 'object', 'created', 'model', 'service_tier', 'usage'}
)


def _validate_v4_outer_envelope(
    obj: dict[str, Any],
    allowed_ciphertext_keys: Collection[str],
    *,
    is_sse: bool,
) -> None:
    for key, val in obj.items():
        if key in allowed_ciphertext_keys:
            continue
        if key not in _ALLOWED_OUTER_METADATA_KEYS:
            field_name = (
                'sse_unauthenticated_error' if is_sse and key == 'error' else key
            )
            raise verification_failure('e2ee.decryption_failed', {'field': field_name})
        if val is None:
            continue
        if key == 'id':
            if not isinstance(val, str) or not val:
                raise verification_failure('e2ee.decryption_failed', {'field': 'id'})
        elif key in ('object', 'model', 'service_tier'):
            if not isinstance(val, str):
                raise verification_failure('e2ee.decryption_failed', {'field': key})
        elif key == 'created':
            if type(val) is not int:
                raise verification_failure(
                    'e2ee.decryption_failed', {'field': 'created'}
                )
        elif key == 'usage' and not isinstance(val, dict):
            raise verification_failure('e2ee.decryption_failed', {'field': 'usage'})


E2EE_V4_SUPPORTED_ENDPOINTS: tuple[E2eeV4EndpointPath, ...] = (
    '/v1/chat/completions',
    '/v1/completions',
    '/v1/embeddings',
    '/v1/rerank',
    '/v1/score',
    '/v1/images/generations',
)


def build_e2ee_v4_request_aad(
    reply_key: E2eeModelKey,
    endpoint_path: str,
    outer_model: str,
    outer_stream: bool,
) -> bytes:
    """Build canonical E2EE v4 request AAD."""
    suite, canonical = canonical_e2ee_public_key(reply_key)
    return (
        E2EE_V4_REQUEST_DOMAIN
        + bytes([suite])
        + canonical
        + b'\x00'
        + endpoint_path.encode('utf-8')
        + b'\x00'
        + outer_model.encode('utf-8')
        + b'\x00'
        + bytes([1 if outer_stream else 0])
    )


def derive_e2ee_v4_response_key(
    shared_secret: bytes,
    response_salt: bytes,
    reply_key: E2eeModelKey,
    request_nonce: bytes,
) -> bytes:
    """Derive the per-execution symmetric response key via HKDF-SHA256."""
    if (
        len(shared_secret) != _SHARED_SECRET_BYTES
        or len(response_salt) != E2EE_V4_RESPONSE_SALT_BYTES
        or len(request_nonce) != E2EE_V4_REQUEST_NONCE_BYTES
    ):
        raise verification_failure('e2ee.decryption_failed', {'field': 'response_key'})
    suite, canonical = canonical_e2ee_public_key(reply_key)
    info = (
        E2EE_V4_RESPONSE_KEY_DOMAIN
        + bytes([suite])
        + canonical
        + b'\x00'
        + request_nonce
    )
    return derive_hkdf_sha256(shared_secret, response_salt, info, _SHARED_SECRET_BYTES)


def build_e2ee_v4_response_aad(
    reply_key: E2eeModelKey,
    request_nonce: bytes,
    response_salt: bytes,
    endpoint_path: str,
    outer_stream: bool,
    frame_kind: int,
    chunk_seq: int,
    is_final: bool,
) -> bytes:
    """Build canonical E2EE v4 response AAD."""
    if (
        len(request_nonce) != E2EE_V4_REQUEST_NONCE_BYTES
        or len(response_salt) != E2EE_V4_RESPONSE_SALT_BYTES
    ):
        raise verification_failure('e2ee.decryption_failed', {'field': 'response_aad'})
    suite, canonical = canonical_e2ee_public_key(reply_key)
    return (
        E2EE_V4_RESPONSE_DOMAIN
        + bytes([suite])
        + canonical
        + b'\x00'
        + request_nonce
        + b'\x00'
        + response_salt
        + b'\x00'
        + endpoint_path.encode('utf-8')
        + bytes([0, 1 if outer_stream else 0, 0, frame_kind, 0])
        + struct.pack('>Q', chunk_seq)
        + bytes([1 if is_final else 0])
    )


@dataclass(frozen=True)
class EncryptedE2eeV4Request:
    body: dict[str, Any]
    request_nonce: bytes
    request_shared_secret: bytes
    endpoint_path: E2eeV4EndpointPath
    outer_stream: bool


def encrypt_e2ee_v4_request(
    body: dict[str, Any],
    endpoint_path: E2eeV4EndpointPath,
    model_key: E2eeModelKey,
    client_key_pair: E2eeClientKeyPair,
    *,
    raw_body_bytes: bytes | None = None,
    client_unix_secs: int | None = None,
    request_nonce: bytes | None = None,
) -> EncryptedE2eeV4Request:
    """Wrap and encrypt a full request JSON body into a v4 outer envelope."""
    outer_model = body.get('model')
    if not isinstance(outer_model, str) or not outer_model.strip():
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'model',
                'reason': 'unsupported_value',
                'expected': 'a non-empty string model name',
            },
        )
    supports_stream = endpoint_path in _STREAM_ENDPOINTS
    raw_stream = body.get('stream')
    if supports_stream and raw_stream is not None and not isinstance(raw_stream, bool):
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'stream',
                'reason': 'unsupported_value',
                'expected': 'a boolean stream flag',
            },
        )
    outer_stream = supports_stream and raw_stream is True
    nonce = (
        request_nonce
        if request_nonce is not None
        else secrets.token_bytes(E2EE_V4_REQUEST_NONCE_BYTES)
    )
    unix_secs = client_unix_secs if client_unix_secs is not None else int(time.time())
    if raw_body_bytes is None:
        raw_body_bytes = json.dumps(
            body, separators=(',', ':'), allow_nan=False
        ).encode('utf-8')
    frame = encode_e2ee_v4_request_frame(unix_secs, nonce, raw_body_bytes)
    aad = build_e2ee_v4_request_aad(
        E2eeModelKey(
            signing_algo=client_key_pair.signing_algo,
            public_key=client_key_pair.public_key,
        ),
        endpoint_path,
        outer_model,
        outer_stream,
    )
    encrypted_request, shared_secret = encrypt_e2ee_bytes_with_shared_secret(
        frame, model_key, aad
    )
    envelope: dict[str, Any] = {'model': outer_model}
    if supports_stream:
        envelope['stream'] = outer_stream
    envelope['encrypted_request'] = encrypted_request
    return EncryptedE2eeV4Request(
        body=envelope,
        request_nonce=nonce,
        request_shared_secret=shared_secret,
        endpoint_path=endpoint_path,
        outer_stream=outer_stream,
    )


def encrypt_e2ee_v4_blob(
    payload: dict[str, Any] | bytes,
    reply_key: E2eeModelKey,
    request_shared_secret: bytes,
    request_nonce: bytes,
    response_salt: bytes,
    endpoint_path: str,
    outer_stream: bool,
    frame_kind: int,
    chunk_seq: int,
    is_final: bool,
    *,
    nonce: bytes | None = None,
) -> str:
    """Encrypt a v4 response JSON payload using the derived symmetric response key."""
    response_key = derive_e2ee_v4_response_key(
        request_shared_secret, response_salt, reply_key, request_nonce
    )
    aad = build_e2ee_v4_response_aad(
        reply_key,
        request_nonce,
        response_salt,
        endpoint_path,
        outer_stream,
        frame_kind,
        chunk_seq,
        is_final,
    )
    if not isinstance(payload, bytes):
        payload = json.dumps(payload, separators=(',', ':'), allow_nan=False).encode(
            'utf-8'
        )
    frame = encode_e2ee_v4_response_frame(payload)
    actual_nonce, ct_with_tag = encrypt_e2ee_symmetric(
        reply_key.signing_algo, response_key, frame, aad, nonce=nonce
    )
    return (response_salt + actual_nonce + ct_with_tag).hex()


@dataclass(frozen=True)
class DecryptedE2eeV4Payload:
    payload: dict[str, Any]
    response_salt: bytes
    raw_text: str


def decrypt_e2ee_v4_payload(
    ciphertext: str,
    reply_key: E2eeModelKey,
    request_shared_secret: bytes,
    request_nonce: bytes,
    endpoint_path: str,
    outer_stream: bool,
    frame_kind: int,
    chunk_seq: int,
    is_final: bool,
    field: str,
    *,
    expected_response_salt: bytes | None = None,
) -> DecryptedE2eeV4Payload:
    """Keep the authenticated JSON text alongside its parsed fields."""
    try:
        blob = hex_to_bytes(ciphertext, field)
    except Exception as cause:
        raise verification_failure(
            'e2ee.decryption_failed', {'field': field}, cause=cause
        ) from cause
    nonce_len = symmetric_nonce_bytes(reply_key.signing_algo)
    header_len = E2EE_V4_RESPONSE_SALT_BYTES + nonce_len
    if len(blob) < header_len + _AUTH_TAG_BYTES:
        raise verification_failure('e2ee.decryption_failed', {'field': field})
    response_salt = blob[:E2EE_V4_RESPONSE_SALT_BYTES]
    if expected_response_salt is not None and not hmac.compare_digest(
        response_salt, expected_response_salt
    ):
        raise verification_failure('e2ee.decryption_failed', {'field': field})
    nonce = blob[E2EE_V4_RESPONSE_SALT_BYTES:header_len]
    ct_with_tag = blob[header_len:]
    response_key = derive_e2ee_v4_response_key(
        request_shared_secret, response_salt, reply_key, request_nonce
    )
    aad = build_e2ee_v4_response_aad(
        reply_key,
        request_nonce,
        response_salt,
        endpoint_path,
        outer_stream,
        frame_kind,
        chunk_seq,
        is_final,
    )
    frame = decrypt_e2ee_symmetric(
        reply_key.signing_algo, response_key, nonce, ct_with_tag, field, aad
    )
    inner_bytes = decode_e2ee_v4_response_frame(frame, field)
    try:
        raw_text = inner_bytes.decode('utf-8-sig')
        parsed = parse_json(raw_text)
    except (ValueError, UnicodeError) as cause:
        raise verification_failure(
            'e2ee.decryption_failed', {'field': field}, cause=cause
        ) from cause
    if not isinstance(parsed, dict):
        raise verification_failure('e2ee.decryption_failed', {'field': field})
    return DecryptedE2eeV4Payload(parsed, response_salt, raw_text)


def decrypt_e2ee_v4_response(
    body: dict[str, Any],
    reply_key: E2eeModelKey,
    request_shared_secret: bytes,
    request_nonce: bytes,
    endpoint_path: str,
) -> str:
    """Decrypt a non-streaming E2EE v4 JSON response.

    Returns exclusively the authenticated inner JSON payload without merging any
    untrusted outer envelope fields.
    """
    _validate_v4_outer_envelope(body, {'encrypted_response'}, is_sse=False)
    ciphertext = body.get('encrypted_response')
    if not isinstance(ciphertext, str) or not ciphertext:
        raise verification_failure(
            'e2ee.decryption_failed', {'field': 'encrypted_response'}
        )
    decrypted = decrypt_e2ee_v4_payload(
        ciphertext,
        reply_key,
        request_shared_secret,
        request_nonce,
        endpoint_path,
        False,
        E2EE_V4_FRAME_KIND_RESPONSE,
        0,
        True,
        'encrypted_response',
    )
    outer_id = body.get('id')
    if outer_id is not None:
        inner_id = decrypted.payload.get('id')
        if not isinstance(inner_id, str) or inner_id != outer_id:
            raise verification_failure('e2ee.decryption_failed', {'field': 'id'})
    return decrypted.raw_text


_STREAM_FRAME_KINDS = {
    'encrypted_event': E2EE_V4_FRAME_KIND_STREAM_EVENT,
    'encrypted_end': E2EE_V4_FRAME_KIND_STREAM_END,
    'encrypted_abort': E2EE_V4_FRAME_KIND_STREAM_ABORT,
}


def _stream_data(record: str) -> str | None:
    event, fields = sse_fields(split_sse_lines(record))
    if event == 'error':
        raise verification_failure(
            'e2ee.decryption_failed', {'field': 'sse_unauthenticated_error'}
        )
    # Ignore keep-alive comments, but reject empty data.
    if not fields:
        return None
    data = '\n'.join(fields)
    if not data:
        raise verification_failure('e2ee.decryption_failed', {'field': 'sse_chunk'})
    return data


def _stream_envelope(data: str) -> tuple[str, str, str | None]:
    try:
        parsed = parse_json(data)
    except ValueError as cause:
        raise verification_failure(
            'e2ee.decryption_failed', {'field': 'sse_chunk'}, cause=cause
        ) from cause
    if not isinstance(parsed, dict):
        raise verification_failure('e2ee.decryption_failed', {'field': 'sse_chunk'})
    _validate_v4_outer_envelope(parsed, _STREAM_FRAME_KINDS, is_sse=True)
    fields = [field for field in _STREAM_FRAME_KINDS if field in parsed]
    if len(fields) != 1:
        raise verification_failure('e2ee.decryption_failed', {'field': 'sse_chunk'})
    field = fields[0]
    ciphertext = parsed[field]
    if not isinstance(ciphertext, str) or not ciphertext:
        raise verification_failure('e2ee.decryption_failed', {'field': field})
    return field, ciphertext, parsed.get('id')


def _stream_abort(error: object) -> ApiError:
    if not isinstance(error, dict):
        raise verification_failure(
            'e2ee.decryption_failed', {'field': 'encrypted_abort'}
        )
    message = error.get('message')
    kind = error.get('type')
    if (
        not isinstance(message, str)
        or not message
        or not isinstance(kind, str)
        or not kind
        or 'code' not in error
    ):
        raise verification_failure(
            'e2ee.decryption_failed', {'field': 'encrypted_abort'}
        )
    code = error['code']
    if code is not None and type(code) not in (str, int):
        raise verification_failure(
            'e2ee.decryption_failed', {'field': 'encrypted_abort'}
        )
    return api_failure(
        'api.stream_aborted',
        {
            'providerErrorType': kind,
            'providerErrorCode': '' if code is None else str(code),
            'providerMessage': message,
        },
    )


async def _stream_records(chunks: AsyncIterator[bytes]) -> AsyncIterator[str]:
    # A bad record must not discard authenticated events in the same chunk.
    decoder = codecs.getincrementaldecoder('utf-8-sig')()
    pending = b''
    text = ''
    try:
        async for raw in chunks:
            decoded = len(pending)
            pending += raw
            end = 0
            for _, _, end in sse_record_ranges(pending):
                yield text + decoder.decode(pending[decoded:end])
                decoded = end
                text = ''
            text += decoder.decode(pending[decoded:])
            pending = pending[end:]
        text += decoder.decode(b'', final=True)
        if text:
            yield text
    except UnicodeError as cause:
        raise api_failure(
            'api.invalid_response',
            {
                'path': 'Chat Completions SSE response',
                'expected': 'valid UTF-8 server-sent events',
                'actual': 'invalid stream encoding',
            },
            cause=cause,
        ) from cause


def _event_id(
    stream_id: str | None, inner_id: object, outer_id: str | None
) -> str | None:
    if outer_id is not None and outer_id != inner_id:
        raise verification_failure('e2ee.decryption_failed', {'field': 'id'})
    if inner_id is None:
        return stream_id
    if not isinstance(inner_id, str) or not inner_id:
        raise verification_failure('e2ee.decryption_failed', {'field': 'id'})
    if stream_id is not None and stream_id != inner_id:
        raise verification_failure('e2ee.decryption_failed', {'field': 'id'})
    return inner_id


def _verify_stream_end(
    field: str,
    frame: DecryptedE2eeV4Payload,
    chunk_seq: int,
    stream_id: str | None,
    outer_id: str | None,
) -> None:
    count = frame.payload.get('chunk_count')
    expected_fields = 1 if field == 'encrypted_end' else 2
    if (
        len(frame.payload) != expected_fields
        or type(count) is not int
        or count != chunk_seq
    ):
        raise verification_failure('e2ee.decryption_failed', {'field': field})
    if outer_id is not None and stream_id is not None and outer_id != stream_id:
        raise verification_failure('e2ee.decryption_failed', {'field': 'id'})
    if field == 'encrypted_abort':
        raise _stream_abort(frame.payload.get('error'))


async def decrypt_e2ee_v4_sse(
    chunks: AsyncIterator[bytes],
    reply_key: E2eeModelKey,
    request_shared_secret: bytes,
    request_nonce: bytes,
    endpoint_path: str,
) -> AsyncIterator[bytes]:
    """Decrypt an E2EE v4 SSE byte stream with pinned `response_salt` and monotonic `chunk_seq`."""
    chunk_seq = 0
    pinned_response_salt: bytes | None = None
    stream_id: str | None = None
    end_seen = False
    done_seen = False

    async for record in _stream_records(chunks):
        if done_seen:
            if not record.strip():
                continue
            raise verification_failure(
                'e2ee.decryption_failed', {'field': 'sse_trailing_data'}
            )
        data = _stream_data(record)
        if data is None:
            continue
        if data == '[DONE]':
            if not end_seen:
                raise verification_failure(
                    'e2ee.decryption_failed', {'field': 'encrypted_end'}
                )
            # Wait for EOF before exposing the end marker to the caller.
            done_seen = True
            continue

        field, ciphertext, outer_id = _stream_envelope(data)
        if end_seen:
            raise verification_failure(
                'e2ee.decryption_failed', {'field': 'encrypted_end'}
            )
        frame = decrypt_e2ee_v4_payload(
            ciphertext,
            reply_key,
            request_shared_secret,
            request_nonce,
            endpoint_path,
            outer_stream=True,
            frame_kind=_STREAM_FRAME_KINDS[field],
            chunk_seq=chunk_seq,
            is_final=field != 'encrypted_event',
            field=field,
            expected_response_salt=pinned_response_salt,
        )
        pinned_response_salt = frame.response_salt
        if field == 'encrypted_event':
            stream_id = _event_id(stream_id, frame.payload.get('id'), outer_id)
            chunk_seq += 1
            lines = re.split(r'\r\n|\r|\n', frame.raw_text)
            rendered = ''.join(f'data: {line}\n' for line in lines) + '\n'
            yield rendered.encode('utf-8')
        else:
            _verify_stream_end(field, frame, chunk_seq, stream_id, outer_id)
            end_seen = True

    if not end_seen or not done_seen:
        raise verification_failure('e2ee.decryption_failed', {'field': 'encrypted_end'})
    yield b'data: [DONE]\n\n'
