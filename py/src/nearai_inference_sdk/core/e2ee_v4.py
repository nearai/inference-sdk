"""E2EE v4 whole-body authenticated envelope, Padme framing, and SSE verification."""

from __future__ import annotations

import codecs
import hmac
import json
import secrets
import struct
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

from ..types.e2ee import E2eeModelKey, E2eeV4EndpointPath
from ..utils.common import hex_to_bytes
from ..utils.errors import (
    ApiError,
    VerificationError,
    api_failure,
    verification_failure,
)
from ..utils.sse import (
    get_sse_data,
    get_sse_event,
    split_sse_lines,
    take_complete_sse_records,
)
from .e2ee import (
    E2eeClientKeyPair,
    canonical_e2ee_public_key,
    decrypt_e2ee_symmetric,
    derive_hkdf_sha256,
    encrypt_e2ee_bytes_with_shared_secret,
    encrypt_e2ee_symmetric,
    symmetric_nonce_bytes,
)

E2EE_V4_REQUEST_DOMAIN = b'nearai-e2ee-request-v4'
E2EE_V4_RESPONSE_KEY_DOMAIN = b'nearai-e2ee-response-key-v4'
E2EE_V4_RESPONSE_DOMAIN = b'nearai-e2ee-response-v4'
E2EE_V4_REQUEST_MIN_PAD_BLOCK = 256
E2EE_V4_RESPONSE_MIN_PAD_BLOCK = 64
E2EE_V4_REQUEST_NONCE_BYTES = 16
E2EE_V4_RESPONSE_SALT_BYTES = 16

E2EE_V4_FRAME_KIND_RESPONSE = 1
E2EE_V4_FRAME_KIND_STREAM_EVENT = 2
E2EE_V4_FRAME_KIND_STREAM_END = 3
E2EE_V4_FRAME_KIND_STREAM_ABORT = 4

_REQUEST_FRAME_VERSION = 4
_REQUEST_FRAME_HEADER_BYTES = 1 + 8 + E2EE_V4_REQUEST_NONCE_BYTES + 4
_RESPONSE_FRAME_HEADER_BYTES = 4
_AUTH_TAG_BYTES = 16
_SHARED_SECRET_BYTES = 32

_STREAM_ENDPOINTS = frozenset({'/v1/chat/completions', '/v1/completions'})

_ALLOWED_OUTER_METADATA_KEYS = frozenset(
    {'id', 'object', 'created', 'model', 'service_tier', 'usage'}
)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f'non-finite JSON constant: {token}')


def _strict_json_loads(text: str) -> Any:
    return json.loads(text, parse_constant=_reject_json_constant)


def _validate_v4_outer_envelope(
    obj: dict[str, Any],
    allowed_ciphertext_keys: frozenset[str],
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


def padme_len(length: int) -> int:
    """Compute the monotonic Padme bucket length for `length`."""
    if length < 0:
        raise ValueError('padme_len requires a non-negative integer')
    if length <= 1:
        return length
    e = length.bit_length() - 1
    s = e.bit_length()
    z = e - s
    if z <= 0:
        return length
    mask = (1 << z) - 1
    return (length + mask) & ~mask


def padded_frame_len(unpadded_len: int, min_block: int) -> int:
    """Round `unpadded_len` up to a Padme bucket aligned to `min_block`."""
    padded = max(padme_len(unpadded_len), min_block)
    return ((padded + min_block - 1) // min_block) * min_block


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


def encode_e2ee_v4_request_frame(
    client_unix_secs: int,
    request_nonce: bytes,
    inner_json_bytes: bytes,
) -> bytes:
    """Encode and Padme-pad a v4 request plaintext frame."""
    if len(request_nonce) != E2EE_V4_REQUEST_NONCE_BYTES:
        raise ValueError('request_nonce must be 16 bytes')
    raw = (
        struct.pack('>BQ', _REQUEST_FRAME_VERSION, client_unix_secs)
        + request_nonce
        + struct.pack('>I', len(inner_json_bytes))
        + inner_json_bytes
    )
    target = padded_frame_len(len(raw), E2EE_V4_REQUEST_MIN_PAD_BLOCK)
    return raw + b'\x00' * (target - len(raw))


@dataclass(frozen=True)
class DecodedE2eeV4RequestFrame:
    client_unix_secs: int
    request_nonce: bytes
    inner_json_bytes: bytes


def decode_e2ee_v4_request_frame(frame: bytes) -> DecodedE2eeV4RequestFrame:
    """Decode and strictly validate a v4 request plaintext frame (including canonical Padme length)."""
    if len(frame) < _REQUEST_FRAME_HEADER_BYTES or frame[0] != _REQUEST_FRAME_VERSION:
        raise verification_failure(
            'e2ee.decryption_failed', {'field': 'encrypted_request'}
        )
    client_unix_secs = struct.unpack_from('>Q', frame, 1)[0]
    request_nonce = frame[9:25]
    inner_len = struct.unpack_from('>I', frame, 25)[0]
    payload_end = _REQUEST_FRAME_HEADER_BYTES + inner_len
    if (
        inner_len == 0
        or payload_end > len(frame)
        or len(frame) != padded_frame_len(payload_end, E2EE_V4_REQUEST_MIN_PAD_BLOCK)
    ):
        raise verification_failure(
            'e2ee.decryption_failed', {'field': 'encrypted_request'}
        )
    pad_nonzero = 0
    for byte in frame[payload_end:]:
        pad_nonzero |= byte
    if pad_nonzero != 0:
        raise verification_failure(
            'e2ee.decryption_failed', {'field': 'encrypted_request'}
        )
    return DecodedE2eeV4RequestFrame(
        client_unix_secs=client_unix_secs,
        request_nonce=request_nonce,
        inner_json_bytes=frame[_REQUEST_FRAME_HEADER_BYTES:payload_end],
    )


def encode_e2ee_v4_response_frame(inner_json_bytes: bytes) -> bytes:
    """Encode and Padme-pad a v4 response plaintext frame."""
    raw = struct.pack('>I', len(inner_json_bytes)) + inner_json_bytes
    target = padded_frame_len(len(raw), E2EE_V4_RESPONSE_MIN_PAD_BLOCK)
    return raw + b'\x00' * (target - len(raw))


def decode_e2ee_v4_response_frame(frame: bytes, field: str) -> bytes:
    """Decode and strictly validate a v4 response plaintext frame (including canonical Padme length)."""
    if len(frame) < _RESPONSE_FRAME_HEADER_BYTES:
        raise verification_failure('e2ee.decryption_failed', {'field': field})
    inner_len = struct.unpack_from('>I', frame, 0)[0]
    payload_end = _RESPONSE_FRAME_HEADER_BYTES + inner_len
    if (
        inner_len == 0
        or payload_end > len(frame)
        or len(frame) != padded_frame_len(payload_end, E2EE_V4_RESPONSE_MIN_PAD_BLOCK)
    ):
        raise verification_failure('e2ee.decryption_failed', {'field': field})
    pad_nonzero = 0
    for byte in frame[payload_end:]:
        pad_nonzero |= byte
    if pad_nonzero != 0:
        raise verification_failure('e2ee.decryption_failed', {'field': field})
    return frame[_RESPONSE_FRAME_HEADER_BYTES:payload_end]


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
    inner_bytes = json.dumps(body, separators=(',', ':')).encode('utf-8')
    frame = encode_e2ee_v4_request_frame(unix_secs, nonce, inner_bytes)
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
    payload: dict[str, Any],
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
    frame = encode_e2ee_v4_response_frame(
        json.dumps(payload, separators=(',', ':')).encode('utf-8')
    )
    actual_nonce, ct_with_tag = encrypt_e2ee_symmetric(
        reply_key.signing_algo, response_key, frame, aad, nonce=nonce
    )
    return (response_salt + actual_nonce + ct_with_tag).hex()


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
) -> tuple[dict[str, Any], bytes]:
    """Decrypt one v4 response blob and return `(payload_dict, response_salt)`."""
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
        parsed = _strict_json_loads(inner_bytes.decode('utf-8'))
    except (ValueError, UnicodeError) as cause:
        raise verification_failure(
            'e2ee.decryption_failed', {'field': field}, cause=cause
        ) from cause
    if not isinstance(parsed, dict):
        raise verification_failure('e2ee.decryption_failed', {'field': field})
    return parsed, response_salt


def decrypt_e2ee_v4_response(
    body: dict[str, Any],
    reply_key: E2eeModelKey,
    request_shared_secret: bytes,
    request_nonce: bytes,
    endpoint_path: str,
) -> dict[str, Any]:
    """Decrypt a non-streaming E2EE v4 JSON response.

    Returns exclusively the authenticated inner JSON payload without merging any
    untrusted outer envelope fields.
    """
    _validate_v4_outer_envelope(body, frozenset({'encrypted_response'}), is_sse=False)
    ciphertext = body.get('encrypted_response')
    if not isinstance(ciphertext, str) or not ciphertext:
        raise verification_failure(
            'e2ee.decryption_failed', {'field': 'encrypted_response'}
        )
    payload, _ = decrypt_e2ee_v4_payload(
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
        inner_id = payload.get('id')
        if not isinstance(inner_id, str) or inner_id != outer_id:
            raise verification_failure('e2ee.decryption_failed', {'field': 'id'})
    return payload


async def decrypt_e2ee_v4_sse(
    chunks: AsyncIterator[bytes],
    reply_key: E2eeModelKey,
    request_shared_secret: bytes,
    request_nonce: bytes,
    endpoint_path: str,
) -> AsyncIterator[bytes]:
    """Decrypt an E2EE v4 SSE byte stream with pinned `response_salt` and monotonic `chunk_seq`."""
    decoder = codecs.getincrementaldecoder('utf-8-sig')(errors='strict')
    pending = ''
    chunk_seq = 0
    pinned_response_salt: bytes | None = None
    stream_id: str | None = None
    end_seen = False
    done_seen = False

    def process_record(record: str) -> str | None:
        nonlocal chunk_seq, pinned_response_salt, stream_id, end_seen, done_seen
        if done_seen:
            if not record.strip():
                return None
            raise verification_failure(
                'e2ee.decryption_failed', {'field': 'sse_trailing_data'}
            )
        if get_sse_event(record) == 'error':
            raise verification_failure(
                'e2ee.decryption_failed', {'field': 'sse_unauthenticated_error'}
            )
        lines = split_sse_lines(record)
        data_lines = [line for line in lines if get_sse_data(line.content) is not None]
        if not data_lines:
            # Drop unauthenticated keep-alive comments without forwarding them.
            return None
        data = '\n'.join(get_sse_data(line.content) or '' for line in data_lines)
        if data == '':
            raise verification_failure('e2ee.decryption_failed', {'field': 'sse_chunk'})
        if data == '[DONE]':
            if not end_seen:
                raise verification_failure(
                    'e2ee.decryption_failed', {'field': 'encrypted_end'}
                )
            # Hold `[DONE]` until EOF so trailing non-whitespace fails before
            # the consumer observes stream completion.
            done_seen = True
            return None

        try:
            parsed = _strict_json_loads(data)
        except ValueError as cause:
            raise verification_failure(
                'e2ee.decryption_failed', {'field': 'sse_chunk'}, cause=cause
            ) from cause
        if not isinstance(parsed, dict):
            raise verification_failure('e2ee.decryption_failed', {'field': 'sse_chunk'})
        _validate_v4_outer_envelope(
            parsed,
            frozenset({'encrypted_event', 'encrypted_end', 'encrypted_abort'}),
            is_sse=True,
        )

        has_event = 'encrypted_event' in parsed
        has_end = 'encrypted_end' in parsed
        has_abort = 'encrypted_abort' in parsed
        if int(has_event) + int(has_end) + int(has_abort) != 1:
            raise verification_failure('e2ee.decryption_failed', {'field': 'sse_chunk'})
        if end_seen:
            raise verification_failure(
                'e2ee.decryption_failed', {'field': 'encrypted_end'}
            )

        outer_id = parsed.get('id')

        if has_event:
            ct = parsed['encrypted_event']
            if not isinstance(ct, str) or not ct:
                raise verification_failure(
                    'e2ee.decryption_failed', {'field': 'encrypted_event'}
                )
            payload, response_salt = decrypt_e2ee_v4_payload(
                ct,
                reply_key,
                request_shared_secret,
                request_nonce,
                endpoint_path,
                True,
                E2EE_V4_FRAME_KIND_STREAM_EVENT,
                chunk_seq,
                False,
                'encrypted_event',
                expected_response_salt=pinned_response_salt,
            )
            if pinned_response_salt is None:
                pinned_response_salt = response_salt
            inner_id = payload.get('id')
            if inner_id is not None:
                if not isinstance(inner_id, str) or not inner_id:
                    raise verification_failure(
                        'e2ee.decryption_failed', {'field': 'id'}
                    )
                if stream_id is not None and stream_id != inner_id:
                    raise verification_failure(
                        'e2ee.decryption_failed', {'field': 'id'}
                    )
                stream_id = inner_id
            if outer_id is not None and (
                not isinstance(inner_id, str) or inner_id != outer_id
            ):
                raise verification_failure('e2ee.decryption_failed', {'field': 'id'})
            chunk_seq += 1
            return f'data: {json.dumps(payload, separators=(",", ":"))}\n\n'

        if has_end:
            ct = parsed['encrypted_end']
            if not isinstance(ct, str) or not ct:
                raise verification_failure(
                    'e2ee.decryption_failed', {'field': 'encrypted_end'}
                )
            payload, response_salt = decrypt_e2ee_v4_payload(
                ct,
                reply_key,
                request_shared_secret,
                request_nonce,
                endpoint_path,
                True,
                E2EE_V4_FRAME_KIND_STREAM_END,
                chunk_seq,
                True,
                'encrypted_end',
                expected_response_salt=pinned_response_salt,
            )
            if pinned_response_salt is None:
                pinned_response_salt = response_salt
            count = payload.get('chunk_count')
            if len(payload) != 1 or type(count) is not int or count != chunk_seq:
                raise verification_failure(
                    'e2ee.decryption_failed', {'field': 'encrypted_end'}
                )
            if outer_id is not None and stream_id is not None and outer_id != stream_id:
                raise verification_failure('e2ee.decryption_failed', {'field': 'id'})
            end_seen = True
            return None

        ct = parsed['encrypted_abort']
        if not isinstance(ct, str) or not ct:
            raise verification_failure(
                'e2ee.decryption_failed', {'field': 'encrypted_abort'}
            )
        payload, response_salt = decrypt_e2ee_v4_payload(
            ct,
            reply_key,
            request_shared_secret,
            request_nonce,
            endpoint_path,
            True,
            E2EE_V4_FRAME_KIND_STREAM_ABORT,
            chunk_seq,
            True,
            'encrypted_abort',
            expected_response_salt=pinned_response_salt,
        )
        if pinned_response_salt is None:
            pinned_response_salt = response_salt
        count = payload.get('chunk_count')
        err_obj = payload.get('error')
        if (
            len(payload) != 2
            or type(count) is not int
            or count != chunk_seq
            or not isinstance(err_obj, dict)
        ):
            raise verification_failure(
                'e2ee.decryption_failed', {'field': 'encrypted_abort'}
            )
        if outer_id is not None and stream_id is not None and outer_id != stream_id:
            raise verification_failure('e2ee.decryption_failed', {'field': 'id'})
        raw_msg = err_obj.get('message')
        raw_type = err_obj.get('type')
        if (
            not isinstance(raw_msg, str)
            or not raw_msg
            or not isinstance(raw_type, str)
            or not raw_type
            or 'code' not in err_obj
        ):
            raise verification_failure(
                'e2ee.decryption_failed', {'field': 'encrypted_abort'}
            )
        raw_code = err_obj['code']
        if raw_code is None:
            provider_error_code = ''
        elif isinstance(raw_code, str):
            provider_error_code = raw_code
        elif type(raw_code) is int:
            provider_error_code = str(raw_code)
        else:
            raise verification_failure(
                'e2ee.decryption_failed', {'field': 'encrypted_abort'}
            )
        raise api_failure(
            'api.stream_aborted',
            {
                'providerErrorType': raw_type,
                'providerErrorCode': provider_error_code,
                'providerMessage': raw_msg,
            },
        )

    try:
        async for raw in chunks:
            pending += decoder.decode(raw, final=False)
            complete = take_complete_sse_records(pending)
            pending = complete.pending
            for rec in complete.records:
                rendered = process_record(rec.value)
                if rendered is not None:
                    yield rendered.encode('utf-8')
        pending += decoder.decode(b'', final=True)
        complete = take_complete_sse_records(pending, eof=True)
        for rec in complete.records:
            rendered = process_record(rec.value)
            if rendered is not None:
                yield rendered.encode('utf-8')
        if complete.pending:
            rendered = process_record(complete.pending)
            if rendered is not None:
                yield rendered.encode('utf-8')
        if not end_seen or not done_seen:
            raise verification_failure(
                'e2ee.decryption_failed', {'field': 'encrypted_end'}
            )
        yield b'data: [DONE]\n\n'
    except (ApiError, VerificationError):
        raise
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
