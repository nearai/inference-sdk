"""Cross-language vector and security tests for E2EE v4."""

from __future__ import annotations

import json
import secrets
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from nacl.signing import SigningKey

from nearai_inference_sdk.core.e2ee import (
    E2eeClientKeyPair,
    EcdsaE2eeClientKeyPair,
    Ed25519E2eeClientKeyPair,
    decrypt_e2ee_bytes_with_shared_secret,
    encrypt_e2ee_symmetric,
)
from nearai_inference_sdk.core.e2ee_request import (
    prepare_e2ee_chat_request,
    prepare_e2ee_v4_request,
)
from nearai_inference_sdk.core.e2ee_v4 import (
    E2EE_V4_FRAME_KIND_RESPONSE,
    E2EE_V4_FRAME_KIND_STREAM_ABORT,
    E2EE_V4_FRAME_KIND_STREAM_END,
    E2EE_V4_FRAME_KIND_STREAM_EVENT,
    E2EE_V4_REQUEST_MIN_PAD_BLOCK,
    E2EE_V4_RESPONSE_MIN_PAD_BLOCK,
    build_e2ee_v4_request_aad,
    build_e2ee_v4_response_aad,
    decode_e2ee_v4_request_frame,
    decode_e2ee_v4_response_frame,
    decrypt_e2ee_v4_payload,
    derive_e2ee_v4_response_key,
    encode_e2ee_v4_request_frame,
    encode_e2ee_v4_response_frame,
    encrypt_e2ee_v4_blob,
    padded_frame_len,
    padme_len,
)
from nearai_inference_sdk.core.inference_client import InferenceClient
from nearai_inference_sdk.types.attestation_common import SigningAlgo
from nearai_inference_sdk.types.e2ee import E2eeModelKey
from nearai_inference_sdk.utils.errors import ApiError, VerificationError
from nearai_inference_sdk.utils.sse import (
    get_sse_record_data,
    take_complete_sse_records,
)

from .support.paths import SHARED_FIXTURES

FIXTURE_PATH = SHARED_FIXTURES / 'e2ee-v4.json'
FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text('utf-8'))
SUITE_VECTORS: list[dict[str, Any]] = [
    FIXTURE['suites']['ecdsa'],
    FIXTURE['suites']['ed25519'],
]


def _pair_from_secret(
    algo: SigningAlgo, secret_hex: str, public_hex: str
) -> E2eeClientKeyPair:
    if algo == 'ecdsa':
        priv = ec.derive_private_key(int(secret_hex, 16), ec.SECP256K1())
        return EcdsaE2eeClientKeyPair(public_key=public_hex, private_key=priv)
    sk = SigningKey(bytes.fromhex(secret_hex))
    return Ed25519E2eeClientKeyPair(
        public_key=public_hex,
        x25519_secret_key=bytes(sk.to_curve25519_private_key()),
    )


def test_padme_vectors_and_canonical_framing() -> None:
    for pv in FIXTURE['padme_cases']:
        assert padme_len(pv['input']) == pv['padme']
        assert (
            padded_frame_len(pv['input'], E2EE_V4_REQUEST_MIN_PAD_BLOCK)
            == pv['req_padded']
        )
        assert (
            padded_frame_len(pv['input'], E2EE_V4_RESPONSE_MIN_PAD_BLOCK)
            == pv['resp_padded']
        )

    nonce = b'\xaa' * 16
    req_frame = bytearray(
        encode_e2ee_v4_request_frame(1_700_000_000, nonce, b'{"model":"m"}')
    )
    bad_pad = bytearray(req_frame)
    bad_pad[-1] = 1
    with pytest.raises(VerificationError):
        decode_e2ee_v4_request_frame(bytes(bad_pad))
    with pytest.raises(VerificationError):
        decode_e2ee_v4_request_frame(bytes(req_frame) + b'\x00')

    resp_frame = bytearray(encode_e2ee_v4_response_frame(b'{}'))
    bad_resp_pad = bytearray(resp_frame)
    bad_resp_pad[-1] = 1
    with pytest.raises(VerificationError):
        decode_e2ee_v4_response_frame(bytes(bad_resp_pad), 'encrypted_end')
    with pytest.raises(VerificationError):
        decode_e2ee_v4_response_frame(bytes(resp_frame) + b'\x00', 'encrypted_end')


def test_rejects_non_contributory_x25519_key() -> None:
    ed_suite = FIXTURE['suites']['ed25519']
    model_pair = _pair_from_secret(
        'ed25519',
        ed_suite['model_private_key_hex'],
        ed_suite['model_public_key_hex'],
    )
    bad_ct = FIXTURE['non_contributory_x25519_pub_hex'] + '01' * 24 + '02' * 16
    with pytest.raises(VerificationError) as exc:
        decrypt_e2ee_bytes_with_shared_secret(bad_ct, model_pair, 'encrypted_request')
    assert exc.value.failure.code == 'e2ee.decryption_failed'


@pytest.mark.asyncio
async def test_strict_e2ee_version_validation() -> None:
    ed_suite = FIXTURE['suites']['ed25519']
    req = httpx.Request(
        'POST',
        'https://example.test/v1/chat/completions',
        json={'model': 'm', 'messages': []},
    )
    model_key = E2eeModelKey(
        signing_algo='ed25519', public_key=ed_suite['model_public_key_hex']
    )
    for bad_ver in ('4', 2, True):
        with pytest.raises(ApiError) as exc:
            await prepare_e2ee_chat_request(req, model_key, version=bad_ver)  # type: ignore[arg-type]
        assert exc.value.failure.code == 'api.invalid_input'

        with pytest.raises(ApiError) as client_exc:
            InferenceClient(e2ee=True, e2ee_version=bad_ver)  # type: ignore[arg-type]
        assert client_exc.value.failure.code == 'api.invalid_input'


@pytest.mark.parametrize('suite', SUITE_VECTORS, ids=lambda s: s['signing_algo'])
def test_shared_v4_vectors(suite: dict[str, Any]) -> None:
    algo: SigningAlgo = suite['signing_algo']
    model_pair = _pair_from_secret(
        algo, suite['model_private_key_hex'], suite['model_public_key_hex']
    )
    reply_key = E2eeModelKey(
        signing_algo=algo, public_key=suite['client_public_key_header_hex']
    )
    req_nonce = bytes.fromhex(suite['request_nonce_hex'])
    resp_salt = bytes.fromhex(suite['response_salt_hex'])

    # Non-streaming request + json_response
    req_aad = build_e2ee_v4_request_aad(
        reply_key,
        suite['endpoint_path'],
        suite['model'],
        suite['request']['stream'],
    )
    assert req_aad.hex() == suite['request']['aad_hex']
    req_frame, req_secret = decrypt_e2ee_bytes_with_shared_secret(
        suite['request']['ciphertext_hex'], model_pair, 'encrypted_request', req_aad
    )
    assert req_secret.hex() == suite['request']['shared_secret_hex']
    decoded = decode_e2ee_v4_request_frame(req_frame)
    assert decoded.client_unix_secs == suite['unix_secs']
    assert decoded.request_nonce == req_nonce
    assert (
        json.loads(decoded.inner_json_bytes.decode('utf-8'))
        == suite['request']['inner_json']
    )

    jr = suite['json_response']
    assert (
        derive_e2ee_v4_response_key(req_secret, resp_salt, reply_key, req_nonce).hex()
        == jr['response_key_hex']
    )
    assert (
        build_e2ee_v4_response_aad(
            reply_key,
            req_nonce,
            resp_salt,
            suite['endpoint_path'],
            False,
            jr['frame_kind'],
            jr['chunk_seq'],
            jr['is_final'],
        ).hex()
        == jr['aad_hex']
    )
    payload, got_salt = decrypt_e2ee_v4_payload(
        jr['ciphertext_hex'],
        reply_key,
        req_secret,
        req_nonce,
        suite['endpoint_path'],
        False,
        E2EE_V4_FRAME_KIND_RESPONSE,
        0,
        True,
        'encrypted_response',
    )
    assert got_salt == resp_salt
    assert payload == jr['plaintext']

    # Tampered endpoint / outer_stream / frame_kind must fail.
    with pytest.raises(VerificationError):
        decrypt_e2ee_v4_payload(
            jr['ciphertext_hex'],
            reply_key,
            req_secret,
            req_nonce,
            '/v1/embeddings',
            False,
            E2EE_V4_FRAME_KIND_RESPONSE,
            0,
            True,
            'encrypted_response',
        )
    with pytest.raises(VerificationError):
        decrypt_e2ee_v4_payload(
            jr['ciphertext_hex'],
            reply_key,
            req_secret,
            req_nonce,
            suite['endpoint_path'],
            True,
            E2EE_V4_FRAME_KIND_RESPONSE,
            0,
            True,
            'encrypted_response',
        )

    # Streaming request + SSE events / end / abort
    stream_aad = build_e2ee_v4_request_aad(
        reply_key, suite['endpoint_path'], suite['model'], True
    )
    assert stream_aad.hex() == suite['stream_request']['aad_hex']
    _, stream_secret = decrypt_e2ee_bytes_with_shared_secret(
        suite['stream_request']['ciphertext_hex'],
        model_pair,
        'encrypted_request',
        stream_aad,
    )
    assert stream_secret.hex() == suite['stream_request']['shared_secret_hex']
    assert (
        derive_e2ee_v4_response_key(
            stream_secret, resp_salt, reply_key, req_nonce
        ).hex()
        == suite['sse']['response_key_hex']
    )

    for fv in [*suite['sse']['events'], suite['sse']['end'], suite['sse']['abort']]:
        assert (
            build_e2ee_v4_response_aad(
                reply_key,
                req_nonce,
                resp_salt,
                suite['endpoint_path'],
                True,
                fv['frame_kind'],
                fv['chunk_seq'],
                fv['is_final'],
            ).hex()
            == fv['aad_hex']
        )
        got, _ = decrypt_e2ee_v4_payload(
            fv['ciphertext_hex'],
            reply_key,
            stream_secret,
            req_nonce,
            suite['endpoint_path'],
            True,
            fv['frame_kind'],
            fv['chunk_seq'],
            fv['is_final'],
            'sse_frame',
            expected_response_salt=resp_salt,
        )
        assert got == fv['plaintext']


@pytest.mark.asyncio
@pytest.mark.parametrize('suite', SUITE_VECTORS, ids=lambda s: s['signing_algo'])
async def test_roundtrip_and_malicious_responses(suite: dict[str, Any]) -> None:
    algo: SigningAlgo = suite['signing_algo']
    model_pair = _pair_from_secret(
        algo, suite['model_private_key_hex'], suite['model_public_key_hex']
    )
    model_key = E2eeModelKey(
        signing_algo=algo, public_key=suite['model_public_key_hex']
    )

    # 1. Non-streaming chat JSON round-trip
    json_req = httpx.Request(
        'POST',
        'https://example.test/v1/chat/completions',
        json={
            'model': 'test-model',
            'stream': None,
            'messages': [{'role': 'user', 'content': 'secret prompt'}],
            'tools': [{'type': 'web_context_search'}],
        },
    )
    prepared_json = await prepare_e2ee_chat_request(json_req, model_key)
    assert prepared_json.request.headers['x-encryption-version'] == '4'
    assert 'x-encrypt-all-fields' not in prepared_json.request.headers
    wire_json = json.loads(prepared_json.request.content.decode('utf-8'))
    assert sorted(wire_json.keys()) == ['encrypted_request', 'model', 'stream']
    assert wire_json['stream'] is False
    reply_key = E2eeModelKey(
        signing_algo=algo, public_key=prepared_json.request.headers['x-client-pub-key']
    )
    req_frame, req_secret = decrypt_e2ee_bytes_with_shared_secret(
        wire_json['encrypted_request'],
        model_pair,
        'encrypted_request',
        build_e2ee_v4_request_aad(
            reply_key, '/v1/chat/completions', 'test-model', False
        ),
    )
    decoded_req = decode_e2ee_v4_request_frame(req_frame)
    inner_req = json.loads(decoded_req.inner_json_bytes.decode('utf-8'))
    assert inner_req['tools'] == [{'type': 'web_context_search'}]

    auth_inner = {
        'id': 'chatcmpl-real',
        'object': 'chat.completion',
        'created': 123,
        'model': 'test-model',
        'choices': [
            {
                'index': 0,
                'finish_reason': 'stop',
                'message': {'role': 'assistant', 'content': 'secret reply'},
                'logprobs': {'content': [{'token': 'secret', 'logprob': -0.1}]},
            }
        ],
        'usage': {'prompt_tokens': 2, 'completion_tokens': 3, 'total_tokens': 5},
    }
    enc_resp = encrypt_e2ee_v4_blob(
        auth_inner,
        reply_key,
        req_secret,
        decoded_req.request_nonce,
        secrets.token_bytes(16),
        '/v1/chat/completions',
        False,
        E2EE_V4_FRAME_KIND_RESPONSE,
        0,
        True,
    )
    dec_json_resp = await prepared_json.decrypt_response(
        httpx.Response(
            200,
            headers={'content-type': 'application/json; charset=utf-8'},
            json={
                'id': 'chatcmpl-real',
                'model': 'outer-model-override',
                'created': 999,
                'usage': {'total_tokens': 999},
                'service_tier': None,
                'encrypted_response': enc_resp,
            },
        )
    )
    assert dec_json_resp.json() == auth_inner

    # Omitted outer id also succeeds.
    dec_omitted = await prepared_json.decrypt_response(
        httpx.Response(
            200,
            headers={'content-type': 'application/json'},
            json={'encrypted_response': enc_resp},
        )
    )
    assert dec_omitted.json() == auth_inner

    # Explicit unsupported endpoint_path must be rejected.
    with pytest.raises(ApiError) as bad_ep_exc:
        await prepare_e2ee_v4_request(
            httpx.Request(
                'POST',
                'https://example.test/v1/chat/completions',
                json={'model': 'test-model', 'messages': []},
            ),
            model_key,
            endpoint_path='/v1/not-supported',  # type: ignore[arg-type]
        )
    assert bad_ep_exc.value.failure.code == 'api.invalid_input'

    # Malicious non-streaming JSON responses must fail closed.
    for bad_body in (
        {'encrypted_response': enc_resp, 'choices': [{'index': 0}]},
        {'choices': [{'index': 0, 'message': {'content': 'forged'}}]},
        {'encrypted_response': enc_resp, 'error': {'message': 'forged'}},
        {'id': 'chatcmpl-real'},
        {'id': 'tampered-outer-id', 'encrypted_response': enc_resp},
        {'id': '', 'encrypted_response': enc_resp},
        {'created': 'yesterday', 'encrypted_response': enc_resp},
        {'usage': [], 'encrypted_response': enc_resp},
        {'untrusted_extra': 'evil', 'encrypted_response': enc_resp},
    ):
        with pytest.raises(VerificationError, match='e2ee.decryption_failed'):
            await prepared_json.decrypt_response(
                httpx.Response(
                    200,
                    headers={'content-type': 'application/json'},
                    json=bad_body,
                )
            )
    # Non-finite JSON constant (NaN) in outer or inner response must fail closed.
    with pytest.raises(ApiError):
        await prepared_json.decrypt_response(
            httpx.Response(
                200,
                headers={'content-type': 'application/json'},
                content=f'{{"created":NaN,"encrypted_response":"{enc_resp}"}}'.encode(),
            )
        )
    # Wrong / spoofed media types on non-streaming JSON must fail closed.
    for bad_ct in ('text/event-stream', 'text/plain', 'application/json-evil'):
        with pytest.raises(VerificationError):
            await prepared_json.decrypt_response(
                httpx.Response(
                    200,
                    headers={'content-type': bad_ct},
                    json={'encrypted_response': enc_resp},
                )
            )

    # 2. Streaming SSE round-trip + malicious stream checks
    sse_req = httpx.Request(
        'POST',
        'https://example.test/v1/chat/completions',
        json={
            'model': 'test-model',
            'stream': True,
            'messages': [{'role': 'user', 'content': 'stream me'}],
        },
    )
    prepared_sse = await prepare_e2ee_chat_request(sse_req, model_key, version=4)
    wire_sse = json.loads(prepared_sse.request.content.decode('utf-8'))
    sse_reply_key = E2eeModelKey(
        signing_algo=algo, public_key=prepared_sse.request.headers['x-client-pub-key']
    )
    sse_frame, sse_secret = decrypt_e2ee_bytes_with_shared_secret(
        wire_sse['encrypted_request'],
        model_pair,
        'encrypted_request',
        build_e2ee_v4_request_aad(
            sse_reply_key, '/v1/chat/completions', 'test-model', True
        ),
    )
    decoded_sse_req = decode_e2ee_v4_request_frame(sse_frame)
    sse_salt = secrets.token_bytes(16)

    def enc_sse(
        payload: dict[str, Any],
        frame_kind: int,
        chunk_seq: int,
        is_final: bool,
        salt: bytes = sse_salt,
    ) -> str:
        return encrypt_e2ee_v4_blob(
            payload,
            sse_reply_key,
            sse_secret,
            decoded_sse_req.request_nonce,
            salt,
            '/v1/chat/completions',
            True,
            frame_kind,
            chunk_seq,
            is_final,
        )

    ev0 = enc_sse(
        {
            'id': 'c1',
            'object': 'chat.completion.chunk',
            'created': 1,
            'model': 'test-model',
            'choices': [
                {
                    'index': 0,
                    'delta': {'role': 'assistant', 'content': 'Hi'},
                    'finish_reason': None,
                }
            ],
        },
        E2EE_V4_FRAME_KIND_STREAM_EVENT,
        0,
        False,
    )
    ev1 = enc_sse(
        {
            'id': 'c1',
            'object': 'chat.completion.chunk',
            'created': 1,
            'model': 'test-model',
            'choices': [
                {
                    'index': 0,
                    'delta': {'content': ' there'},
                    'finish_reason': 'stop',
                }
            ],
        },
        E2EE_V4_FRAME_KIND_STREAM_EVENT,
        1,
        False,
    )
    end1 = enc_sse({'chunk_count': 1}, E2EE_V4_FRAME_KIND_STREAM_END, 1, True)
    end2 = enc_sse({'chunk_count': 2}, E2EE_V4_FRAME_KIND_STREAM_END, 2, True)
    # Include initial UTF-8 BOM and two consecutive events to verify delimiter
    # preservation and BOM stripping.
    full_sse = b'\xef\xbb\xbf' + (
        ': keep-alive\n\n'
        + f'data: {json.dumps({"id": "c1", "model": "outer-model", "encrypted_event": ev0})}\n\n'
        + f'data: {json.dumps({"encrypted_event": ev1})}\n\n'
        + f'data: {json.dumps({"id": "c1", "encrypted_end": end2})}\n\n'
        + 'data: [DONE]\n\n'
    ).encode('utf-8')
    dec_sse = await prepared_sse.decrypt_response(
        httpx.Response(
            200,
            headers={'content-type': 'text/event-stream; charset=utf-8'},
            content=full_sse,
        )
    )
    sse_text = (await dec_sse.aread()).decode('utf-8')
    reparsed = take_complete_sse_records(sse_text, eof=True)
    assert reparsed.pending == ''
    records = [get_sse_record_data(rec.value) for rec in reparsed.records]
    assert len(records) == 3
    assert json.loads(records[0])['id'] == 'c1'
    assert json.loads(records[0])['model'] == 'test-model'
    assert json.loads(records[1])['choices'][0]['delta']['content'] == ' there'
    assert records[2] == '[DONE]'
    assert 'outer-model' not in sse_text
    assert 'encrypted_end' not in sse_text

    # Unexpected or spoofed media type for streaming request fails closed.
    for bad_ct in ('application/json', 'text/event-stream-evil'):
        with pytest.raises(VerificationError):
            await prepared_sse.decrypt_response(
                httpx.Response(
                    200,
                    headers={'content-type': bad_ct},
                    json={'encrypted_response': enc_resp},
                )
            )

    def enc_raw_sse(
        raw_json: str, frame_kind: int, chunk_seq: int, is_final: bool
    ) -> str:
        resp_key = derive_e2ee_v4_response_key(
            sse_secret, sse_salt, sse_reply_key, decoded_sse_req.request_nonce
        )
        aad = build_e2ee_v4_response_aad(
            sse_reply_key,
            decoded_sse_req.request_nonce,
            sse_salt,
            '/v1/chat/completions',
            True,
            frame_kind,
            chunk_seq,
            is_final,
        )
        frame = encode_e2ee_v4_response_frame(raw_json.encode('utf-8'))
        nonce, ct_with_tag = encrypt_e2ee_symmetric(algo, resp_key, frame, aad)
        return (sse_salt + nonce + ct_with_tag).hex()

    float_end = enc_raw_sse(
        '{"chunk_count":1.0}', E2EE_V4_FRAME_KIND_STREAM_END, 1, True
    )
    nan_ev0 = enc_raw_sse(
        '{"id":"c1","x":NaN}', E2EE_V4_FRAME_KIND_STREAM_EVENT, 0, False
    )

    # Malicious SSE streams must fail closed with VerificationError.
    for bad_sse in (
        f'data: {json.dumps({"encrypted_event": ev0})}\n\ndata: [DONE]\n\n',
        f'data: {json.dumps({"encrypted_event": ev0})}\n\n',
        # Missing [DONE] after encrypted_end
        f'data: {json.dumps({"encrypted_event": ev0})}\n\ndata: {json.dumps({"encrypted_end": end1})}\n\n',
        # Trailing garbage after [DONE]
        f'data: {json.dumps({"encrypted_event": ev0})}\n\ndata: {json.dumps({"encrypted_end": end1})}\n\ndata: [DONE]\n\ntrailing garbage',
        # Mismatched outer id != inner id
        f'data: {json.dumps({"id": "outer-tamper", "encrypted_event": ev0})}\n\ndata: {json.dumps({"encrypted_end": end1})}\n\ndata: [DONE]\n\n',
        # An event and a terminal frame cannot share one SSE record.
        f'data: {json.dumps({"encrypted_event": ev0, "encrypted_end": end1})}\n\ndata: {json.dumps({"encrypted_end": end1})}\n\ndata: [DONE]\n\n',
        # Unknown outer field
        f'data: {json.dumps({"encrypted_event": ev0, "untrusted_extra": 1})}\n\ndata: {json.dumps({"encrypted_end": end1})}\n\ndata: [DONE]\n\n',
        f'data: {json.dumps({"encrypted_event": ev0})}\n\nevent: error\ndata: {{"error":{{"message":"forged"}}}}\n\n',
        f'data: {json.dumps({"encrypted_event": ev0})}\n\ndata: {{"error":{{"message":"forged"}}}}\n\n',
        f'data: {json.dumps({"encrypted_event": ev0, "choices": [{"index": 0}]})}\n\ndata: {json.dumps({"encrypted_end": end1})}\n\ndata: [DONE]\n\n',
        f'data: {json.dumps({"encrypted_event": ev0})}\n\ndata: {json.dumps({"encrypted_end": enc_sse({"chunk_count": 99}, E2EE_V4_FRAME_KIND_STREAM_END, 1, True)})}\n\ndata: [DONE]\n\n',
        # Float chunk_count: 1.0
        f'data: {json.dumps({"encrypted_event": ev0})}\n\ndata: {json.dumps({"encrypted_end": float_end})}\n\ndata: [DONE]\n\n',
        # Non-finite NaN inside decrypted payload
        f'data: {json.dumps({"encrypted_event": nan_ev0})}\n\ndata: {json.dumps({"encrypted_end": end1})}\n\ndata: [DONE]\n\n',
        # Incomplete abort error schema (missing code)
        f'data: {json.dumps({"encrypted_event": ev0})}\n\ndata: {json.dumps({"encrypted_abort": enc_sse({"chunk_count": 1, "error": {"message": "boom", "type": "upstream_error"}}, E2EE_V4_FRAME_KIND_STREAM_ABORT, 1, True)})}\n\ndata: [DONE]\n\n',
        f'data: {json.dumps({"encrypted_event": ev0})}\n\ndata: {json.dumps({"encrypted_end": enc_sse({"chunk_count": 1, "extra": True}, E2EE_V4_FRAME_KIND_STREAM_END, 1, True)})}\n\ndata: [DONE]\n\n',
        f'data: {json.dumps({"encrypted_event": ev0})}\n\ndata: {json.dumps({"encrypted_end": end1})}\n\ndata: {json.dumps({"encrypted_event": ev0})}\n\ndata: [DONE]\n\n',
        f'data: {json.dumps({"encrypted_event": ev0})}\n\ndata: {json.dumps({"encrypted_end": enc_sse({"chunk_count": 1}, E2EE_V4_FRAME_KIND_STREAM_END, 1, True, secrets.token_bytes(16))})}\n\ndata: [DONE]\n\n',
    ):
        bad_resp = await prepared_sse.decrypt_response(
            httpx.Response(
                200,
                headers={'content-type': 'text/event-stream'},
                content=bad_sse.encode('utf-8'),
            )
        )
        with pytest.raises(VerificationError, match='e2ee.decryption_failed'):
            await bad_resp.aread()

    # Authenticated encrypted_abort raises ApiError with code api.stream_aborted.
    abort1 = enc_sse(
        {
            'chunk_count': 1,
            'error': {
                'message': 'Upstream request failed',
                'type': 'upstream_error',
                'code': 502,
            },
        },
        E2EE_V4_FRAME_KIND_STREAM_ABORT,
        1,
        True,
    )
    abort_resp = await prepared_sse.decrypt_response(
        httpx.Response(
            200,
            headers={'content-type': 'text/event-stream'},
            content=(
                f'data: {json.dumps({"encrypted_event": ev0})}\n\n'
                f'data: {json.dumps({"encrypted_abort": abort1})}\n\n'
                'data: [DONE]\n\n'
            ).encode(),
        )
    )
    with pytest.raises(ApiError) as abort_exc:
        await abort_resp.aread()
    assert abort_exc.value.failure.code == 'api.stream_aborted'
    assert abort_exc.value.failure.details == {
        'providerErrorType': 'upstream_error',
        'providerErrorCode': '502',
        'providerMessage': 'Upstream request failed',
    }

    # 3. Passthrough endpoint (/v1/embeddings)
    emb_req = httpx.Request(
        'POST',
        'https://example.test/v1/embeddings',
        json={'model': 'embed-model', 'input': 'hello'},
    )
    prepared_emb = await prepare_e2ee_v4_request(emb_req, model_key)
    wire_emb = json.loads(prepared_emb.request.content.decode('utf-8'))
    assert sorted(wire_emb.keys()) == ['encrypted_request', 'model']
    emb_reply_key = E2eeModelKey(
        signing_algo=algo, public_key=prepared_emb.request.headers['x-client-pub-key']
    )
    emb_frame, emb_secret = decrypt_e2ee_bytes_with_shared_secret(
        wire_emb['encrypted_request'],
        model_pair,
        'encrypted_request',
        build_e2ee_v4_request_aad(
            emb_reply_key, '/v1/embeddings', 'embed-model', False
        ),
    )
    decoded_emb = decode_e2ee_v4_request_frame(emb_frame)
    inner_emb = {
        'object': 'list',
        'model': 'embed-model',
        'data': [{'index': 0, 'embedding': [0.1, 0.2]}],
        'usage': {'prompt_tokens': 1, 'total_tokens': 1},
    }
    emb_ct = encrypt_e2ee_v4_blob(
        inner_emb,
        emb_reply_key,
        emb_secret,
        decoded_emb.request_nonce,
        secrets.token_bytes(16),
        '/v1/embeddings',
        False,
        E2EE_V4_FRAME_KIND_RESPONSE,
        0,
        True,
    )
    dec_emb = await prepared_emb.decrypt_response(
        httpx.Response(
            200,
            headers={'content-type': 'application/json'},
            json={
                'object': 'list',
                'model': 'embed-model',
                'usage': {'prompt_tokens': 1, 'total_tokens': 1},
                'encrypted_response': emb_ct,
            },
        )
    )
    assert dec_emb.json() == inner_emb
