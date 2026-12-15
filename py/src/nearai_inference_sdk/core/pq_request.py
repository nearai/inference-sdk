"""Buffered, receipt-verified v4 requests with an application-supplied quote policy."""

import json
import os
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import IntEnum
from hashlib import sha3_256, sha512
from typing import Any
from weakref import WeakKeyDictionary

import httpx
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pyhpke import AEADId, CipherSuite, KDFId
from pyhpke.aead import AEAD
from pyhpke.kdf import KDF

from ..utils.sse import get_sse_record_data, take_complete_sse_records
from .e2ee_v4 import (
    _STREAM_ENDPOINTS,
    E2EE_V4_SUPPORTED_ENDPOINTS,
    _strict_json_loads,
    _validate_v4_outer_envelope,
    decode_e2ee_v4_response_frame,
    encode_e2ee_v4_request_frame,
)
from .pq_v4 import verify_pq_model_binding


@dataclass(frozen=True)
class _Evidence:
    scope: tuple[str, str, str, bytes | None]
    started: float
    nonce: bytes
    body: bytes


# Keep the original evidence and challenge, never the verifier's decision.
_cache: WeakKeyDictionary[httpx.AsyncClient, _Evidence] = WeakKeyDictionary()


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


async def pq_request(
    client: httpx.AsyncClient,
    path: str,
    payload: dict[str, Any],
    *,
    algorithm: str,
    verify_quote: Callable[[dict[str, Any]], Awaitable[bytes]],
    tls: bytes | None = None,
    attestation_cache_ttl: float = 3600,
) -> list[dict[str, Any]]:
    """Use an authenticated client rooted at the service origin, without retries.

    verify_quote must authenticate the selected quote, enforce the caller's TEE
    policy and return its report data. Supply the expected SPKI digest for TLS
    binding. Return one JSON result or the ordered SSE events after verification.
    """
    if (
        algorithm not in ('ml-dsa-65', 'ml-dsa-87')
        or path not in E2EE_V4_SUPPORTED_ENDPOINTS
    ):
        raise ValueError('Unsupported v4 request')
    model = payload['model']
    stream = payload.get('stream', False)
    if not isinstance(stream, bool) or (
        'stream' in payload and path not in _STREAM_ENDPOINTS
    ):
        raise ValueError('Invalid stream selection')
    raw = _compact(payload)
    scope = (str(client.base_url), model, algorithm, tls)
    started = time.monotonic()
    cached = _cache.get(client)
    entry = cached
    if (
        entry is None
        or entry.scope != scope
        or not started - entry.started < attestation_cache_ttl
    ):
        nonce = os.urandom(32)
        params = {
            'model': model,
            'nonce': nonce.hex(),
            'key_mode': 'ephemeral',
            'signing_algo': algorithm,
        }
        if tls is not None:
            params['include_tls_fingerprint'] = 'true'
        response = await client.get(
            '/v1/attestation/report',
            params=params,
            follow_redirects=False,
        )
        entry = _Evidence(scope, started, nonce, response.raise_for_status().content)

    evidence = json.loads(entry.body)
    report = evidence.get('model_attestations', [evidence])[0]
    if (report['signing_algo'], report['key_mode'], report['model_name']) != (
        algorithm,
        'ephemeral',
        model,
    ):
        raise ValueError('Unexpected attestation profile')
    encryption = _decode(report['encryption_public_key'])
    signing = _decode(report['signing_public_key'])
    address = sha512(signing).hexdigest()
    if report['signing_address'] != address:
        raise ValueError('Unexpected signing address')
    pin = verify_pq_model_binding(
        algorithm=algorithm,
        model=model,
        encryption=encryption,
        signing=signing,
        nonce=entry.nonce,
        tls=tls,
        report_data=await verify_quote(report),
    )

    if attestation_cache_ttl > 0 and entry is not cached:
        _cache[client] = entry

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
    envelope: dict[str, Any] = {
        'model': model,
        'encrypted_request': (enc + context.seal(frame, aad)).hex(),
    }
    if path in _STREAM_ENDPOINTS:
        envelope['stream'] = stream
    body = _compact(envelope)
    result = await client.post(
        path,
        content=body,
        headers={
            'Content-Type': 'application/json',
            'X-Encryption-Version': '4',
            'X-Key-Mode': 'ephemeral',
            'X-No-Aliasing': 'true',
            'X-Model-Pub-Key': pin,
            'X-Signing-Algo': algorithm,
        },
        follow_redirects=False,
    )
    if not result.is_success:
        _cache.pop(client, None)
    wire = result.raise_for_status().content
    salt = None

    def open_frame(outer: dict[str, Any], kind: int, seq: int) -> dict[str, Any]:
        nonlocal salt
        field = {1: 'encrypted_response', 2: 'encrypted_event', 3: 'encrypted_end'}[
            kind
        ]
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
        value = _strict_json_loads(decode_e2ee_v4_response_frame(plain, field).decode())
        if not isinstance(value, dict):
            raise TypeError('Invalid v4 result')
        return value

    if stream:
        records = take_complete_sse_records(wire.decode('utf-8-sig'), eof=True)
        data = [d for r in records.records if (d := get_sse_record_data(r.value))]
        if records.pending or len(data) < 3 or data[-1] != '[DONE]':
            raise ValueError('Incomplete v4 stream')
        values = [
            open_frame(_strict_json_loads(d), 2, i) for i, d in enumerate(data[:-2])
        ]
        end = open_frame(_strict_json_loads(data[-2]), 3, len(values))
        if type(end.get('chunk_count')) is not int or end != {
            'chunk_count': len(values)
        }:
            raise ValueError('Unexpected v4 stream length')
    else:
        values = [open_frame(_strict_json_loads(wire.decode()), 1, 0)]

    lookup = values[0]['id']
    if not re.fullmatch(r'[a-zA-Z0-9_-]+', lookup):
        raise ValueError('Invalid receipt identifier')
    response = await client.get(
        f'/v1/signature/{lookup}',
        params={'signing_algo': algorithm},
        follow_redirects=False,
    )
    receipt = response.raise_for_status().json()
    expected = _compact(
        [
            'nearai-e2ee-receipt-v1',
            algorithm,
            address,
            pin[2:],
            request_id.hex(),
            path,
            model,
            stream,
            'success',
            sha512(body).hexdigest(),
            sha512(wire).hexdigest(),
        ]
    )
    if (receipt['signing_algo'], receipt['signing_address'], receipt['text']) != (
        algorithm,
        address,
        expected.decode(),
    ):
        raise ValueError('Invalid v4 receipt')
    key_type = (
        mldsa.MLDSA65PublicKey if algorithm == 'ml-dsa-65' else mldsa.MLDSA87PublicKey
    )
    key_type.from_public_bytes(signing).verify(_decode(receipt['signature']), expected)
    return values
