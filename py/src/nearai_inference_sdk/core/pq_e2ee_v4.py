"""Receipt-verified v4 requests with incremental delivery."""

import asyncio
import codecs
import json
import os
import random
import re
import time
from collections.abc import Awaitable, Callable
from copy import deepcopy
from dataclasses import dataclass, replace
from enum import IntEnum
from hashlib import sha3_256, sha512
from typing import Any
from weakref import WeakKeyDictionary, WeakValueDictionary

import httpx
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pyhpke import AEADId, CipherSuite, KDFId
from pyhpke.aead import AEAD
from pyhpke.kdf import KDF

from ..schemas import CloudModelAttestationSchema
from ..types.verification import ModelClientBinding, VerifiedModelAttestation
from ..utils.errors import (
    VerificationError,
    api_failure,
    verification_failure,
)
from ..utils.sse import get_sse_event, get_sse_record_data, take_complete_sse_records
from .attestation_model import verify_model_attestation
from .cloud_api import _map_model_attestation
from .e2ee_v4 import (
    _STREAM_ENDPOINTS,
    E2EE_V4_SUPPORTED_ENDPOINTS,
    _strict_json_loads,
    _validate_v4_outer_envelope,
    decode_e2ee_v4_response_frame,
    encode_e2ee_v4_request_frame,
)
from .embeddings import embedding_receipt_id
from .images import image_receipt_id
from .pq_model import _verify_model_binding
from .retry import InferenceStatusError, dispatch

_Candidate = tuple[bytes, bytes, str, VerifiedModelAttestation | None]


def _choose_active(candidates, previous=()):
    """Keep the active key first unless it has been retired or rejected."""
    if len(candidates) < 2:
        return tuple(candidates)
    active = previous[0][:2] if previous else None
    index = next((i for i, item in enumerate(candidates) if item[:2] == active), None)
    if index is None:
        index = random.randrange(len(candidates))
    candidates[0], candidates[index] = candidates[index], candidates[0]
    return tuple(candidates)


@dataclass(frozen=True)
class _Evidence:
    scope: tuple[str, str, str]
    started: float
    nonce: bytes
    body: bytes

    verified: tuple[_Candidate, ...] = ()
    policy: Any = None
    verifiers: Any = None
    retired: frozenset[tuple[bytes, bytes]] = frozenset()


_attesting: WeakValueDictionary[tuple, asyncio.Lock] = WeakValueDictionary()
_cache: WeakKeyDictionary[httpx.AsyncClient, dict[tuple, _Evidence]] = (
    WeakKeyDictionary()
)


async def _select(entry, verify_quote, policy, verifiers):
    _, model, algorithm = entry.scope
    try:
        evidence = _strict_json_loads(entry.body.decode())
    except ValueError as error:
        raise api_failure(
            'api.invalid_json', {'resource': 'model_attestation'}, cause=error
        ) from error
    if not isinstance(evidence, dict):
        raise verification_failure('binding.model_public_key_mismatch')
    reports = evidence.get('model_attestations')
    if not isinstance(reports, list):
        raise verification_failure('binding.model_public_key_mismatch')

    async def check(report):
        if not isinstance(report, dict) or (
            report.get('signing_algo'),
            report.get('key_mode'),
            report.get('model_name'),
            report.get('request_nonce'),
        ) != (algorithm, 'ephemeral', model, entry.nonce.hex()):
            return None
        encryption = _decode(report.get('encryption_public_key'))
        signing = _decode(report.get('signing_public_key'))
        if (encryption, signing) in entry.retired:
            return None
        if report.get('signing_address') != sha512(signing).hexdigest():
            raise ValueError('Signing address does not match the signing key')
        if verify_quote is not None:
            verified = None
            data = await verify_quote(deepcopy(report), entry.nonce)
        else:
            evidence = _map_model_attestation(
                CloudModelAttestationSchema.model_validate(report), 'model'
            )
            verified = await verify_model_attestation(
                evidence,
                ModelClientBinding(
                    nonce=entry.nonce.hex(),
                    ephemeral_model=model,
                    ephemeral_signing_algo=algorithm,
                ),
                policy=policy,
                verifiers=verifiers,
            )
            return encryption, signing, verified.model_key_id, verified
        pin = _verify_model_binding(
            algorithm=algorithm,
            model=model,
            encryption=encryption,
            signing=signing,
            nonce=entry.nonce,
            report_data=data,
        )
        return encryption, signing, pin, verified

    results = await asyncio.gather(
        *(check(report) for report in reports), return_exceptions=True
    )
    verified = []
    collateral_error = None
    failure = None
    for result in results:
        if (
            isinstance(result, VerificationError)
            and result.failure.code == 'quote.collateral_unavailable'
            and result.retryable
        ):
            collateral_error = result
        elif isinstance(result, Exception):
            failure = result
        elif isinstance(result, BaseException):
            raise result
        elif result is not None:
            verified.append(result)
    if verified or entry.retired:
        return _choose_active(verified, entry.verified)
    if failure is None and collateral_error is not None:
        raise collateral_error
    raise verification_failure(
        'binding.model_public_key_mismatch', cause=failure
    ) from failure


def _model_receipt_text(
    algorithm, address, pin, request_id, path, model, stream, body, response_hash
):
    return _compact(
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
            response_hash,
        ]
    ).decode()


def _verify_receipt(record, receipt):
    """Verify a later lookup against a locally retained verification record."""
    try:
        algorithm = record['algorithm']
        if (
            not isinstance(receipt, dict)
            or receipt.get('signature_kind', 'provider_tee') != 'provider_tee'
            or receipt.get('signing_algo') != algorithm
            or receipt.get('text') != record['text']
            or receipt.get('signing_address') != record['address']
        ):
            raise verification_failure(
                'signature.invalid', {'signingAlgo': record.get('algorithm')}
            )
        public = _decode(record['public_key'])
        if sha512(public).hexdigest() != record['address']:
            raise verification_failure(
                'signature.invalid', {'signingAlgo': record.get('algorithm')}
            )
        key_type = {
            'ml-dsa-65': mldsa.MLDSA65PublicKey,
            'ml-dsa-87': mldsa.MLDSA87PublicKey,
        }[algorithm]
        key_type.from_public_bytes(public).verify(
            _decode(receipt.get('signature')), record['text'].encode()
        )
    except (InvalidSignature, KeyError, ValueError, TypeError) as exc:
        raise verification_failure(
            'signature.invalid', {'signingAlgo': record.get('algorithm')}
        ) from exc


async def _read_metadata(response: httpx.Response, limit: int = 8 << 20) -> bytes:
    data = bytearray()
    async for chunk in response.aiter_bytes():
        if len(data) + len(chunk) > limit:
            raise api_failure(
                'api.invalid_response',
                {
                    'path': 'body',
                    'expected': 'bounded response',
                    'actual': 'response too large',
                },
            )
        data.extend(chunk)
    return bytes(data)


async def _lookup(client, record):
    for attempt in range(3):
        if attempt:
            await asyncio.sleep(0.05 * attempt)
        allow_retry = True
        try:
            async with client.stream(
                'GET',
                'signature/' + record['id'],
                params={'signing_algo': record['algorithm']},
                follow_redirects=False,
            ) as response:
                allow_retry = response.headers.get('x-should-retry') != 'false'
                if allow_retry and response.status_code in (
                    404,
                    408,
                    429,
                    500,
                    502,
                    503,
                    504,
                ):
                    continue
                if not response.is_success:
                    raise api_failure(
                        'api.http_status',
                        {
                            'resource': 'completion_signature',
                            'status': response.status_code,
                        },
                    )
                body = await _read_metadata(response)
        except httpx.TransportError:
            if not allow_retry:
                break
            continue
        try:
            receipt = _strict_json_loads(body.decode())
        except ValueError as exc:
            raise verification_failure(
                'signature.invalid', {'signingAlgo': record.get('algorithm')}
            ) from exc
        if (
            isinstance(receipt, dict)
            and (
                receipt.get('status') == 'unavailable'
                or isinstance(receipt.get('error_code'), str)
                and isinstance(receipt.get('message'), str)
            )
            and receipt.keys().isdisjoint(
                {
                    'signature',
                    'text',
                    'signing_algo',
                    'signing_address',
                    'signature_kind',
                }
            )
        ):
            if not allow_retry:
                break
            continue
        if (
            not isinstance(receipt, dict)
            or receipt.get('signature_kind') != 'provider_tee'
        ):
            raise verification_failure(
                'signature.invalid', {'signingAlgo': record.get('algorithm')}
            )
        _verify_receipt(record, receipt)
        return receipt
    raise api_failure(
        'api.completion_signature_unavailable',
        {
            'providerErrorCode': 'receipt_unavailable',
            'providerMessage': 'Model receipt unavailable',
        },
    )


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


def _stream_data(record: str) -> str:
    if get_sse_event(record) == 'error':
        raise verification_failure(
            'e2ee.decryption_failed', {'field': 'sse_unauthenticated_error'}
        )
    return get_sse_record_data(record)


def _validate_stream(path: str, payload: dict[str, Any]) -> bool:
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


@dataclass(frozen=True)
class _Selection:
    keys: tuple[bytes, bytes, str, VerifiedModelAttestation | None]
    cache_key: tuple[str, str, str, bytes | None, bool]
    cached: bool


async def _prepare(
    client,
    model,
    algorithm,
    policy,
    verifiers,
    attestation_cache_ttl,
    *,
    force_refresh=False,
    verifier=None,
) -> _Selection:
    scope = (str(client.base_url), model, algorithm)
    cache = _cache.setdefault(client, {})
    cache_key = (*scope, verifier is not None)

    # Serialize the cache fill, never the encrypted request or receipt lookup.
    lock = asyncio.Lock()
    if attestation_cache_ttl > 0 and verifier is None:
        lock = _attesting.setdefault((client, scope), lock)
    async with lock:
        started = time.monotonic()
        cached = cache.get(cache_key)
        entry = cached
        verified = ()
        if (
            not force_refresh
            and entry is not None
            and entry.scope == scope
            and entry.policy is policy
            and entry.verifiers is verifiers
            and started - entry.started < attestation_cache_ttl
        ):
            verified = entry.verified
            if verifier is not None:
                verified = await _select(entry, verifier, policy, verifiers)

        hit = bool(verified)
        if not verified:
            nonce = os.urandom(32)
            params = {
                'model': model,
                'nonce': nonce.hex(),
                'key_mode': 'ephemeral',
                'signing_algo': algorithm,
            }
            async with client.stream(
                'GET',
                'attestation/report',
                params=params,
                follow_redirects=False,
            ) as response:
                if not response.is_success:
                    raise api_failure(
                        'api.http_status',
                        {
                            'resource': 'model_attestation',
                            'status': response.status_code,
                        },
                        retryable=response.status_code
                        in (408, 429, 500, 502, 503, 504),
                    )
                body = await _read_metadata(response)
            entry = _Evidence(
                scope, started, nonce, body, policy=policy, verifiers=verifiers
            )
            verified = await _select(entry, verifier, policy, verifiers)

        selected = verified[0]

        current = cache.get(cache_key)
        if (
            current is not None
            and current is not cached
            and selected[:2] in current.retired
        ):
            raise verification_failure('binding.model_public_key_mismatch')
        if attestation_cache_ttl > 0 and current is cached:
            if cached is None and len(cache) >= 32:
                cache.pop(next(iter(cache)))
            if entry.verified is not verified:
                entry = replace(entry, verified=verified)
            cache[cache_key] = entry

    return _Selection(selected, cache_key, hit)


async def _exchange(
    client: httpx.AsyncClient,
    path: str,
    payload: dict[str, Any],
    *,
    algorithm: str,
    verify_quote: Callable[[dict[str, Any]], Awaitable[bytes]] | None = None,
    verify_quote_with_challenge: Callable[[dict[str, Any], bytes], Awaitable[bytes]]
    | None = None,
    policy=None,
    verifiers=None,
    register=None,
    reserve=None,
    request_headers=None,
    selection: _Selection | None = None,
    attestation_cache_ttl: float = 3600,
):
    """Verify the model before sending. Bind the receipt to the exact encrypted bytes."""
    if (
        algorithm not in ('ml-dsa-65', 'ml-dsa-87')
        or path not in E2EE_V4_SUPPORTED_ENDPOINTS
    ):
        raise ValueError('Unsupported v4 request')
    model = payload.get('model')
    if not isinstance(model, str) or not model:
        raise verification_failure('binding.model_public_key_mismatch')
    stream = _validate_stream(path, payload)
    verifier = verify_quote_with_challenge
    if verify_quote is not None:
        if verifier is not None:
            raise ValueError('Specify only one quote verifier')

        async def verifier(report, _challenge):
            return await verify_quote(report)

    raw = _compact(payload)
    if selection is None:
        selection = await _prepare(
            client,
            model,
            algorithm,
            policy,
            verifiers,
            attestation_cache_ttl,
            verifier=verifier,
        )
    cache = _cache.setdefault(client, {})
    cache_key = selection.cache_key
    selected = selection.keys
    current = cache.get(cache_key)
    if cache_key != (
        str(client.base_url),
        model,
        algorithm,
        verifier is not None,
    ) or (current and selected[:2] in current.retired):
        raise verification_failure('binding.model_public_key_mismatch')
    encryption, signing, pin, verified = selected
    address = sha512(signing).hexdigest()
    body, headers, response_context = _seal_request(
        algorithm, model, path, stream, raw, pin, encryption, request_headers
    )
    request = client.build_request(
        'POST', path.removeprefix('/v1/'), content=body, headers=headers
    )
    result = await dispatch(client, request, 'completion', follow_redirects=False)
    try:
        if not result.is_success:
            code = None
            if result.status_code in (409, 429, 503):
                try:
                    error = _strict_json_loads(
                        (await _read_metadata(result, 64 << 10)).decode()
                    )
                    code = error.get('error', {}).get('code')
                except (ValueError, AttributeError):
                    pass
            stale = result.status_code == 409 and code == 'stale_model_key'
            unavailable = (
                result.status_code in (429, 503)
                and code == 'ephemeral_replica_unavailable'
            )
            current = cache.get(cache_key)
            if (stale or unavailable) and current is not None:
                failed = (encryption, signing)
                remaining = [item for item in current.verified if item[:2] != failed]
                cache[cache_key] = replace(
                    current,
                    verified=_choose_active(remaining, current.verified),
                    retired=current.retired | {failed},
                )
            failure = api_failure(
                'api.http_status',
                {'resource': 'completion', 'status': result.status_code},
                retryable=stale or result.status_code in (408, 429, 500, 502, 503, 504),
            )
            if stale or unavailable:
                raise failure
            raise InferenceStatusError(failure, result)
    except BaseException:
        await result.aclose()
        raise

    def complete(lookup, response_hash):
        expected = _model_receipt_text(
            algorithm,
            address,
            pin,
            response_context.nonce,
            path,
            model,
            stream,
            body,
            response_hash,
        )
        record = {
            'id': lookup,
            'algorithm': algorithm,
            'address': address,
            'text': expected,
            'public_key': signing.hex(),
        }

        if lookup and register is not None:
            register(record, deepcopy(verified))

    return _decrypt_response(
        result, request, response_context, reserve, complete if register else None
    )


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
    envelope: dict[str, Any] = {
        'model': model,
        'encrypted_request': (enc + context.seal(frame, aad)).hex(),
    }
    if path in _STREAM_ENDPOINTS:
        envelope['stream'] = stream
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


def _decrypt_response(
    result: httpx.Response,
    request: httpx.Request,
    state: _ResponseContext,
    reserve=None,
    complete=None,
) -> httpx.Response:
    bundle, request_id = state.bundle, state.nonce
    path, stream, context = state.path, state.stream, state.sender
    salt = None

    stream_id = None
    release = None

    def open_frame(outer: dict[str, Any], kind: int, seq: int) -> dict[str, Any]:
        nonlocal salt, stream_id, release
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
        value = _strict_json_loads(decode_e2ee_v4_response_frame(plain, field).decode())
        if not isinstance(value, dict):
            raise TypeError('Invalid v4 result')
        if not stream and 'id' in outer and outer['id'] != value.get('id'):
            raise ValueError('Conflicting outer identifier')
        if stream:
            identifier = _check_stream_id(stream_id, value, outer, event=kind == 2)
            if identifier and stream_id is None and reserve is not None:
                if identifier in ('.', '..') or not re.fullmatch(
                    r'[a-zA-Z0-9_.:-]{1,255}', identifier
                ):
                    raise ValueError('Invalid response ID')
                release = reserve(identifier)
            stream_id = identifier
        return value

    digest = sha512() if complete else None

    async def read():
        count = 0
        ended = done = False
        pending = ''
        decoder = codecs.getincrementaldecoder('utf-8-sig')()
        try:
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
                if digest is not None:
                    digest.update(chunk)
                pending += decoder.decode(chunk)
                if not stream:
                    continue
                records = take_complete_sse_records(pending)
                pending = records.pending
                for record in records.records:
                    data = _stream_data(record.value)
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
                    outer = _strict_json_loads(data)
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
            pending += decoder.decode(b'', final=True)
            if stream:
                if not done or pending or not count:
                    raise verification_failure(
                        'e2ee.decryption_failed', {'field': 'stream'}
                    )
            else:
                value = open_frame(_strict_json_loads(pending), 1, 0)
        except (InvalidTag, ValueError, TypeError, KeyError) as exc:
            raise verification_failure(
                'e2ee.decryption_failed', {'field': 'response'}
            ) from exc
        finally:
            try:
                await result.aclose()
            finally:
                if release is not None:
                    release()

        if complete is not None and path == '/v1/embeddings':
            lookup = embedding_receipt_id(value)
        elif complete is not None and path == '/v1/images/generations':
            lookup = image_receipt_id(value)
        else:
            lookup = stream_id if stream else value.get('id')
        if lookup is not None and (
            not isinstance(lookup, str)
            or lookup in ('.', '..')
            or not re.fullmatch(r'[a-zA-Z0-9_.:-]{1,255}', lookup)
        ):
            raise verification_failure('e2ee.decryption_failed', {'field': 'response'})
        if lookup and complete is not None:
            complete(lookup, digest.hexdigest())
        if stream:
            yield b'data: [DONE]\n\n'
        else:
            yield _compact(value)

    class Body(httpx.AsyncByteStream):
        def __aiter__(self):
            return read()

        async def aclose(self):
            if release is not None:
                release()
            await result.aclose()

    headers = {'content-type': 'text/event-stream' if stream else 'application/json'}
    if 'x-receipt-status' in result.headers:
        headers['x-receipt-status'] = result.headers['x-receipt-status']
    return httpx.Response(
        result.status_code, headers=headers, stream=Body(), request=request
    )
