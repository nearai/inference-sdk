"""X-Wing encryption and ML-DSA model response frames for E2EE v4."""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass
from enum import IntEnum
from hashlib import sha3_256
from typing import Any

import httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pyhpke import AEADId, CipherSuite, KDFId
from pyhpke.aead import AEAD
from pyhpke.kdf import KDF

from ..attestation.pq_model import _model_binding
from ..transport.headers import (
    is_server_sent_event_response,
    remove_e2ee_headers,
    transformed_body_headers,
)
from ..types.e2ee import E2eeV4EndpointPath, PreparedE2eeRequest
from ..utils.errors import api_failure, verification_failure
from ..utils.json import parse_json
from ..utils.pq import mlkem
from .e2ee_v4 import (
    _STREAM_ENDPOINTS,
    _stream_data,
    _stream_records,
    _validate_v4_outer_envelope,
)
from .e2ee_v4_frames import decode_e2ee_v4_response_frame, encode_e2ee_v4_request_frame
from .model_key import PqModelKey


class _KemId(IntEnum):
    X_WING = 0x647A


class _XWing:
    """Sender-only KEM adapter for pyhpke Base mode."""

    id = _KemId.X_WING

    @staticmethod
    def encap(public: bytes, sender: None, ephemeral: None) -> tuple[bytes, bytes]:
        if sender is not None or ephemeral is not None or len(public) != 1216:
            raise ValueError('Invalid X-Wing parameters')
        pq = mlkem.MLKEM768PublicKey.from_public_bytes(public[:1184])
        secret, ciphertext = pq.encapsulate()
        peer = x25519.X25519PublicKey.from_public_bytes(public[1184:])
        private = x25519.X25519PrivateKey.generate()
        share = private.public_key().public_bytes_raw()
        combined = sha3_256(
            secret + private.exchange(peer) + share + public[1184:] + b'\\.//^\\'
        ).digest()
        return combined, ciphertext + share


def _compact(value: Any) -> bytes:
    return json.dumps(
        value, separators=(',', ':'), ensure_ascii=False, allow_nan=False
    ).encode()


def _decode(text: str) -> bytes:
    if not isinstance(text, str) or not re.fullmatch('[0-9a-fA-F]+', text):
        raise ValueError('Invalid v4 encoding')
    return bytes.fromhex(text)


def _check_stream_id(
    stream_id: str | None, value: dict[str, Any], outer: dict[str, Any], *, event: bool
) -> str | None:
    if event:
        identifier = value.get('id')
        if isinstance(identifier, str) and not identifier.strip():
            del value['id']
        elif identifier is not None:
            if not isinstance(identifier, str) or stream_id not in (None, identifier):
                raise ValueError('Conflicting stream identifier')
            stream_id = identifier
    expected = value.get('id') if event else stream_id
    if outer.get('id') is not None and outer['id'] != expected:
        raise ValueError('Conflicting outer identifier')
    return stream_id


def validate_stream(path: str, payload: dict[str, Any]) -> bool:
    stream = payload.get('stream', False)
    if not isinstance(stream, bool) or (
        'stream' in payload and path not in _STREAM_ENDPOINTS
    ):
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'stream',
                'reason': 'unsupported_value',
                'expected': 'a boolean' if path in _STREAM_ENDPOINTS else 'omitted',
            },
        )
    return stream


@dataclass(frozen=True, repr=False)
class _ResponseContext:
    bundle: bytes
    nonce: bytes
    path: str
    stream: bool
    sender: Any


def _seal_request(
    algorithm: str,
    model: str,
    path: str,
    stream: bool,
    raw: bytes,
    pin: str,
    encryption: bytes,
    request_headers: httpx.Headers | None,
) -> tuple[bytes, httpx.Headers, _ResponseContext]:
    bundle = bytes.fromhex(pin)
    request_id = os.urandom(16)
    frame = encode_e2ee_v4_request_frame(int(time.time()), request_id, raw)
    aad = b'\0'.join(
        [
            b'nearai-e2ee-request-v4' + bundle,
            path.encode(),
            model.encode(),
            bytes([stream]),
        ]
    )
    suite = CipherSuite(_XWing(), KDF(KDFId.HKDF_SHA256, b''), AEAD(AEADId.AES256_GCM))
    enc, context = suite.create_sender_context(encryption, aad)
    envelope: dict[str, Any] = {'model': model}
    if path in _STREAM_ENDPOINTS:
        envelope['stream'] = stream
    envelope['encrypted_request'] = (enc + context.seal(frame, aad)).hex()
    body = _compact(envelope)
    headers = httpx.Headers(request_headers)
    headers.update(
        {
            'Content-Type': 'application/json',
            'X-Encryption-Version': '4',
            'X-Key-Mode': 'ephemeral',
            'X-No-Aliasing': 'true',
            'X-Model-Pub-Key': pin,
            'X-Signing-Algo': algorithm,
        }
    )
    return body, headers, _ResponseContext(bundle, request_id, path, stream, context)


def prepare_pq_request(
    request: httpx.Request, key: PqModelKey, payload: dict, path: E2eeV4EndpointPath
) -> PreparedE2eeRequest:
    if path == '/v1/completions' or b'?' in request.url.raw_path:
        raise api_failure(
            'api.invalid_input',
            {'field': 'endpoint_path', 'reason': 'unsupported_value'},
        )
    stream = validate_stream(path, payload)
    model = payload['model']
    headers = transformed_body_headers(request.headers)
    remove_e2ee_headers(headers)
    try:
        encryption = _decode(key.encryption_public_key)
        _, pin = _model_binding(
            key.signing_algo, model, encryption, _decode(key.public_key)
        )
        if pin != key.model_key_id:
            raise ValueError('Model key ID mismatch')
        body, headers, state = _seal_request(
            key.signing_algo,
            model,
            path,
            stream,
            request.content,
            pin,
            encryption,
            headers,
        )
    except (TypeError, ValueError) as exc:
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
        extensions=request.extensions,
    )

    async def decrypt_response(response: httpx.Response) -> httpx.Response:
        if not response.is_success:
            return response
        if stream != is_server_sent_event_response(response):
            await response.aclose()
            raise verification_failure(
                'e2ee.decryption_failed', {'field': 'content_type'}
            )
        return await _decrypt_response(response, prepared, state)

    return PreparedE2eeRequest(
        request=prepared,
        decrypt_response=decrypt_response,
        endpoint_path=path,
        request_nonce=state.nonce,
    )


async def _decrypt_response(
    result: httpx.Response, request: httpx.Request, state: _ResponseContext
) -> httpx.Response:
    bundle, request_id = state.bundle, state.nonce
    path, stream, context = state.path, state.stream, state.sender
    salt = None

    stream_id = None

    def open_frame(outer: dict[str, Any], kind: int, seq: int) -> dict[str, Any]:
        nonlocal salt, stream_id
        field = {
            1: 'encrypted_response',
            2: 'encrypted_event',
            3: 'encrypted_end',
            4: 'encrypted_abort',
        }[kind]
        if stream and isinstance(outer.get('id'), str) and not outer['id'].strip():
            del outer['id']
        _validate_v4_outer_envelope(outer, frozenset([field]), is_sse=stream)
        blob = _decode(outer[field])
        if (
            len(blob) < 32
            or seq >= 0xFFFFFFFF
            or (salt is not None and salt != blob[:16])
        ):
            raise ValueError('Invalid v4 frame')
        salt = blob[:16]
        suffix = b'\0' + bundle[:1] + request_id + salt
        key = context.export(b'nearai-e2ee-response-key-v4' + suffix, 32)
        base = context.export(b'nearai-e2ee-response-nonce-v4' + suffix, 12)
        iv = (int.from_bytes(base, 'big') ^ seq).to_bytes(12, 'big')
        aad = b'\0'.join(
            [
                b'nearai-e2ee-response-v4' + bundle,
                request_id,
                salt,
                path.encode(),
                bytes([stream]),
                bytes([kind]),
                seq.to_bytes(8, 'big') + bytes([kind != 2]),
            ]
        )
        plain = AESGCM(key).decrypt(iv, blob[16:], aad)
        value = parse_json(decode_e2ee_v4_response_frame(plain, field).decode())
        if not isinstance(value, dict):
            raise TypeError('Invalid v4 result')
        if not stream and 'id' in outer and outer['id'] != value.get('id'):
            raise ValueError('Conflicting outer identifier')
        if stream:
            stream_id = _check_stream_id(stream_id, value, outer, event=kind == 2)
        lookup = stream_id if stream else value.get('id')
        if lookup is not None and (
            not isinstance(lookup, str)
            or lookup in ('.', '..')
            or not re.fullmatch(r'[a-zA-Z0-9_.:-]{1,255}', lookup)
        ):
            raise ValueError('Invalid response ID')
        return value

    async def chunks():
        size = 0
        async for chunk in result.aiter_bytes():
            size += len(chunk)
            if size > 64 * 1024 * 1024:
                raise api_failure(
                    'api.invalid_response',
                    {
                        'path': 'body',
                        'expected': 'bounded response',
                        'actual': 'response too large',
                    },
                )
            yield chunk

    async def read():
        count = 0
        ended = done = False
        try:
            if not stream:
                outer = parse_json(b''.join([chunk async for chunk in chunks()]))
                if not isinstance(outer, dict):
                    raise ValueError('Invalid response')
                value = open_frame(outer, 1, 0)
                yield _compact(value)
                return
            async for record in _stream_records(chunks()):
                data = _stream_data(record)
                if not data:
                    continue
                if done:
                    raise verification_failure(
                        'e2ee.decryption_failed', {'field': 'stream'}
                    )
                if ended and data == '[DONE]':
                    done = True
                    continue
                if ended:
                    raise verification_failure(
                        'e2ee.decryption_failed', {'field': 'stream'}
                    )
                outer = parse_json(data)
                if not isinstance(outer, dict):
                    raise verification_failure(
                        'e2ee.decryption_failed', {'field': 'stream'}
                    )
                if 'encrypted_abort' in outer or 'encrypted_end' in outer:
                    abort = 'encrypted_abort' in outer
                    end = open_frame(outer, 4 if abort else 3, count)
                    if (
                        type(end.get('chunk_count')) is not int
                        or end['chunk_count'] != count
                        or len(end) != 1 + int(abort)
                    ):
                        raise verification_failure(
                            'e2ee.decryption_failed', {'field': 'stream'}
                        )
                    if abort:
                        if not isinstance(end.get('error'), dict):
                            raise verification_failure(
                                'e2ee.decryption_failed', {'field': 'stream'}
                            )
                        raise api_failure(
                            'api.stream_aborted',
                            {
                                'providerErrorCode': 'encrypted_abort',
                                'providerMessage': 'Encrypted stream aborted',
                                'providerErrorType': 'stream_error',
                            },
                        )
                    ended = True
                    continue
                event = open_frame(outer, 2, count)
                count += 1
                yield b'data: ' + _compact(event) + b'\n\n'
            if not done or not count:
                raise verification_failure(
                    'e2ee.decryption_failed', {'field': 'stream'}
                )
            yield b'data: [DONE]\n\n'
        except (InvalidTag, ValueError, TypeError, KeyError) as exc:
            raise verification_failure(
                'e2ee.decryption_failed', {'field': 'response'}
            ) from exc
        finally:
            await result.aclose()

    class Body(httpx.AsyncByteStream):
        def __aiter__(self):
            return read()

        async def aclose(self):
            await result.aclose()

    response = httpx.Response(
        result.status_code,
        headers=transformed_body_headers(result.headers),
        stream=Body(),
        request=request,
        extensions=result.extensions,
    )
    if not stream:
        await response.aread()
    return response
