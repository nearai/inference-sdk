"""Chat requests, verified connections and stream completion."""

from __future__ import annotations

import asyncio
import json
from dataclasses import replace

import httpx
import pytest

from nearai_inference_sdk import (
    ApiError,
    CpuVerifiers,
    GatewayAttestationVerifiers,
    GatewayVerificationOptions,
    ModelKey,
    VerificationError,
)
from nearai_inference_sdk.encryption.classical import (
    decrypt_e2ee_bytes_with_shared_secret,
)
from nearai_inference_sdk.encryption.v4.classical import (
    E2EE_V4_FRAME_KIND_STREAM_END,
    E2EE_V4_FRAME_KIND_STREAM_EVENT,
    build_e2ee_v4_request_aad,
    encrypt_e2ee_v4_blob,
)
from nearai_inference_sdk.encryption.v4.frames import decode_e2ee_v4_request_frame

from .support import gateway as gateway_module
from .support.attestation import TLS_FINGERPRINT
from .support.gateway import BASE_URL, MESSAGES, MODEL, ChunkStream, Gateway
from .support.inference import chat_request
from .support.stream_receipts import stream_receipt_cases


async def test_first_encrypted_chat_defaults_to_v4(monkeypatch):
    gateway = Gateway()
    handle = gateway.handle

    async def capture(request):
        if request.url.path != '/v1/chat/completions':
            return await handle(request)
        gateway.completion_requests.append(request)
        return httpx.Response(400)

    monkeypatch.setattr(gateway, 'handle', capture)
    gateway.install(monkeypatch)
    async with gateway.build_client(e2ee=True) as client:
        response = await client.send(chat_request())
    assert response.status_code == 400
    assert len(gateway.completion_requests) == 1
    assert gateway.completion_requests[0].headers['x-encryption-version'] == '4'
    assert gateway.gateway_requests == 1
    assert gateway.model_requests == [MODEL]


async def test_pin_rotation_drains_active_streams_and_keeps_old_receipts(
    monkeypatch, gateway
):
    transports = gateway.transports
    checks = GatewayVerificationOptions(
        verifiers=GatewayAttestationVerifiers(
            cpu=CpuVerifiers(intel=gateway.quotes.__getitem__)
        )
    )
    async with gateway.client(gateway_verification=checks) as client:
        first = await client.send(chat_request(stream=True))
        second = await client.send(chat_request(stream=True))
        new_pin = '44' * 32
        monkeypatch.setattr(gateway_module, 'TLS_FINGERPRINT', new_pin)
        gateway.peer_spki_fingerprint = new_pin
        await client.verify_deployment('other-model')
        assert gateway.pins == [TLS_FINGERPRINT, new_pin]
        await second.aclose()
        assert not transports[0].is_closed
        assert b'chatcmpl-1' in await first.aread()
        assert transports[0].is_closed

        await client.verify_response('chatcmpl-1')
        await client.chat.completions.create(model=MODEL, messages=MESSAGES)
        assert gateway.model_requests == [MODEL, 'other-model']
        assert gateway.pins[2:] == [TLS_FINGERPRINT, TLS_FINGERPRINT]
        assert transports[2].is_closed and transports[3].is_closed
        assert not transports[1].is_closed

        monkeypatch.setattr(gateway_module, 'TLS_FINGERPRINT', TLS_FINGERPRINT)
        gateway.peer_spki_fingerprint = TLS_FINGERPRINT
        await client.verify_deployment('other-model', force_refresh=True)
        assert transports[1].is_closed
    assert all(transport.is_closed for transport in transports)


@pytest.mark.parametrize('endpoint', ['chat/completions', 'responses'])
async def test_done_without_id_is_rejected_before_exposing_it(monkeypatch, endpoint):
    gateway = Gateway()
    original_handle = gateway.handle
    payload = (
        {'response': {'id': 'late-id'}}
        if endpoint == 'responses'
        else {'id': 'late-id'}
    )

    async def handle(request):
        if request.url.path == '/v1/' + endpoint:
            return httpx.Response(
                200,
                headers={'content-type': 'text/event-stream'},
                stream=ChunkStream(
                    [b'data: [DONE]\n\n', f'data: {json.dumps(payload)}\n\n'.encode()]
                ),
            )
        return await original_handle(request)

    monkeypatch.setattr(gateway, 'handle', handle)
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        async with client.http_client.stream(
            'POST',
            BASE_URL + endpoint,
            json={
                'model': MODEL,
                'messages': MESSAGES,
                'input': 'Hello',
                'stream': True,
            },
        ) as response:
            with pytest.raises(ApiError, match='api.invalid_response'):
                await anext(response.aiter_bytes())
        with pytest.raises(ApiError, match='api.completion_not_found'):
            await client.verify_response('late-id')


@pytest.mark.parametrize('peer_fingerprint', [None, '44' * 32])
async def test_unverified_tls_peer_never_allows_chat(monkeypatch, peer_fingerprint):
    gateway = Gateway()
    gateway.peer_spki_fingerprint = peer_fingerprint
    gateway.install(monkeypatch)
    async with gateway.client(
        gateway_verification=GatewayVerificationOptions(
            verifiers=GatewayAttestationVerifiers(
                cpu=CpuVerifiers(intel=gateway.quotes.__getitem__)
            )
        )
    ) as client:
        with pytest.raises(VerificationError) as raised:
            await client.send(chat_request())
        assert raised.value.failure.code == (
            'binding.spki_fingerprint_required'
            if peer_fingerprint is None
            else 'binding.spki_fingerprint_mismatch'
        )
    # A rejected peer is never used for authenticated evidence requests.
    assert gateway.pins == []
    assert gateway.headers == []
    assert gateway.completion_requests == []


@pytest.mark.parametrize('reject_gateway', [False, True])
async def test_gateway_verification_precedes_authenticated_requests(
    gateway, reject_gateway
):
    async def verify_quote(quote):
        await asyncio.sleep(0)
        assert gateway.headers == []
        assert gateway.model_requests == []
        return replace(gateway.quotes[quote], debug_enabled=reject_gateway)

    async with gateway.client(
        gateway_verification=GatewayVerificationOptions(
            include_spki_fingerprint=False,
            verifiers=GatewayAttestationVerifiers(cpu=CpuVerifiers(intel=verify_quote)),
        )
    ) as client:
        if reject_gateway:
            with pytest.raises(VerificationError) as raised:
                await client.verify_deployment(MODEL)
            assert raised.value.failure.code == 'policy.debug_enabled'
            assert gateway.headers == []
        else:
            await client.verify_deployment(MODEL)
            assert gateway.model_requests == [MODEL]
            assert all(h['authorization'] == 'Bearer test-key' for h in gateway.headers)


async def test_configured_authentication_is_omitted_only_from_gateway_attestation(
    monkeypatch,
    gateway,
):
    monkeypatch.setenv('OPENAI_CUSTOM_HEADERS', 'X-Provider-Only: ambient')
    monkeypatch.setenv('OPENAI_ORG_ID', 'ambient-org')
    monkeypatch.setenv('OPENAI_PROJECT_ID', 'ambient-project')

    async with gateway.client(
        headers={'x-aggregator': 'app', 'Api-Key': 'stale-key'}
    ) as client:
        completion = await client.chat.completions.create(
            model=MODEL,
            messages=MESSAGES,
            extra_headers={
                'authorization': 'Bearer per-request',
                'Api-Key': 'fallback',
                'x-tenant': 'alice',
            },
        )
        await client.verify_response(completion.id)

    assert all(
        headers['authorization'] == 'Bearer test-key' for headers in gateway.headers
    )
    assert all(headers['x-aggregator'] == 'app' for headers in gateway.headers)
    assert len(gateway.attestation_headers) == 1
    assert all(
        headers['x-aggregator'] == 'app' for headers in gateway.attestation_headers
    )
    assert all('api-key' not in headers for headers in gateway.headers)
    assert gateway.completion_requests[0].headers['x-provider-only'] == 'ambient'
    for headers in gateway.headers:
        assert 'openai-organization' not in headers
        assert 'openai-project' not in headers
    assert gateway.completion_requests[0].headers['x-tenant'] == 'alice'


@pytest.mark.parametrize('adapter_name', ['http_client', 'httpx2_client'])
async def test_borrowed_adapter_uses_configured_header_only_authentication(
    gateway, adapter_name
):
    async with gateway.client(
        api_key=None, headers={'X-API-Key': 'aggregator-key'}
    ) as client:
        async with getattr(client, adapter_name) as adapter:
            response = await adapter.post(
                BASE_URL + 'chat/completions',
                headers={'Authorization': 'Bearer placeholder'},
                json={'model': MODEL, 'messages': MESSAGES},
            )
        await client.verify_response(response.json()['id'])

    assert all(headers['x-api-key'] == 'aggregator-key' for headers in gateway.headers)
    assert all('authorization' not in headers for headers in gateway.headers)
    assert len(gateway.attestation_headers) == 1


@pytest.mark.parametrize('e2ee', [False, True])
async def test_async_request_body_is_sent_with_buffered_framing(gateway, e2ee):
    body = json.dumps({'model': MODEL, 'messages': MESSAGES}).encode()

    async with gateway.client(e2ee=e2ee) as client:
        request = httpx.Request(
            'POST',
            BASE_URL + 'chat/completions',
            content=ChunkStream([body[:10], body[10:]]),
            headers={'Content-Type': 'application/json', 'Trailer': 'Digest'},
        )
        response = await client.http_client.send(request)
        await client.verify_response(response.json()['id'])

    sent = gateway.completion_requests[0]
    assert 'transfer-encoding' not in sent.headers
    assert 'trailer' not in sent.headers
    assert sent.headers['content-length'] == str(len(sent.content))
    assert gateway.plaintexts == ['Hello']


@pytest.mark.parametrize(
    'ending, error',
    stream_receipt_cases('chat', names={'invalid_json', 'malformed_error'}),
)
async def test_chat_stream_reports_malformed_json_after_its_first_id(
    gateway, ending, error
):
    gateway.chat_body = b'data: {"id":"chat-1","choices":[]}\n\n' + ending
    async with gateway.client(e2ee=False) as client:
        stream = await client.chat.completions.create(
            model=MODEL, messages=MESSAGES, stream=True
        )
        async with stream:
            assert (await anext(stream)).id == 'chat-1'
            with pytest.raises(ApiError, match=error):
                await anext(stream)
        with pytest.raises(ApiError, match=error):
            await client.verify_response('chat-1')
        assert len(gateway.completion_requests) == 1
        assert gateway.signature_requests == 0


@pytest.mark.parametrize('ending, error', stream_receipt_cases('chat'))
async def test_inference_retry_chat_stream_receipt(gateway, ending, error):
    gateway.chat_body = b'data: {"id":"chat-1","choices":[]}\n\n' + ending
    for e2ee in (False, True):
        async with gateway.client(e2ee=e2ee, max_retries=1) as client:
            response = await client.send(chat_request(stream=True))
            if error is None:
                assert b'data: not-json' not in await response.aread()
                assert (await client.verify_response('chat-1')).id == 'chat-1'
            else:
                with pytest.raises(ApiError) as read_error:
                    await response.aread()
                assert read_error.value.failure.code == error
                with pytest.raises(ApiError) as verification_error:
                    await client.verify_response('chat-1')
                assert verification_error.value.failure.code == error
            with pytest.raises(ApiError, match='api.completion_not_found'):
                await client.verify_response('other')
    assert gateway.signature_requests == (2 if error is None else 0)
    assert len(gateway.completion_requests) == 2


@pytest.mark.parametrize('event,error', stream_receipt_cases('chat_v4'))
async def test_v4_stream_after_authenticated_id(monkeypatch, event, error):
    gateway = Gateway()
    original = gateway.handle
    path = '/v1/chat/completions'

    async def handle(request):
        if request.url.path != path:
            return await original(request)
        gateway.completion_requests.append(request)
        key = ModelKey(
            signing_algo='ed25519', public_key=request.headers['x-client-pub-key']
        )
        frame, secret = decrypt_e2ee_bytes_with_shared_secret(
            json.loads(request.content)['encrypted_request'],
            gateway.encryption_key,
            'encrypted_request',
            build_e2ee_v4_request_aad(key, path, MODEL, True),
        )
        nonce = decode_e2ee_v4_request_frame(frame).request_nonce

        def record(payload, seq, final=False):
            blob = encrypt_e2ee_v4_blob(
                payload,
                key,
                secret,
                nonce,
                bytes(16),
                path,
                True,
                E2EE_V4_FRAME_KIND_STREAM_END
                if final
                else E2EE_V4_FRAME_KIND_STREAM_EVENT,
                seq,
                final,
            )
            field = 'encrypted_end' if final else 'encrypted_event'
            return f'data: {json.dumps({field: blob})}\n\n'.encode()

        first = record({'id': 'chat-1', 'choices': []}, 0)
        if event is None:
            chunks = [first + b'data: \xff\n\n']
        else:
            end = record({'chunk_count': 2}, 2, True)
            chunks = [first + record(event, 1) + end, b'data: [DONE]\n\n']
        return gateway.signed_chat_response(
            request, 'chat-1', chunks, 'text/event-stream'
        )

    monkeypatch.setattr(gateway, 'handle', handle)
    gateway.install(monkeypatch)
    async with gateway.client(e2ee_version=4, max_retries=1) as client:
        response = await client.send(chat_request(stream=True))
        chunks = response.aiter_bytes()

        async def next_event():
            chunk = await anext(chunks)
            assert chunk.startswith(b'data: ') and chunk.endswith(b'\n\n')
            return json.loads(chunk.removeprefix(b'data: '))

        assert await next_event() == {'id': 'chat-1', 'choices': []}
        if error is None or (event is not None and 'error' in event):
            assert await next_event() == event
        if error is None:
            assert [chunk async for chunk in chunks] == [b'data: [DONE]\n\n']
            assert (await client.verify_response('chat-1')).id == 'chat-1'
        else:
            with pytest.raises((ApiError, VerificationError)) as read_error:
                await anext(chunks)
            assert read_error.value.failure.code == error
            with pytest.raises((ApiError, VerificationError)) as receipt_error:
                await client.verify_response('chat-1')
            assert receipt_error.value.failure.code == error
        with pytest.raises(ApiError, match='api.completion_not_found'):
            await client.verify_response('other')
    assert len(gateway.completion_requests) == 1
    assert gateway.signature_requests == (1 if error is None else 0)


@pytest.mark.parametrize('stream', [False, True], ids=['json', 'stream'])
async def test_inference_retry_decryption_failure_does_not_replay(gateway, stream):
    gateway.chat_body = (
        b'data: {"id":"chat-1","choices":[]}\n\n'
        b'data: {"id":"chat-1","choices":[{"delta":{"content":"invalid"}}]}\n\n'
        b'data: [DONE]\n\n'
        if stream
        else b'{"id":"chat-1","choices":[{"message":{"content":"invalid"}}]}'
    )
    async with gateway.client(e2ee=True, max_retries=2) as client:
        with pytest.raises(VerificationError, match='e2ee.decryption_failed'):
            response = await client.send(chat_request(stream=stream))
            await response.aread()
        with pytest.raises((ApiError, VerificationError)) as receipt_error:
            await client.verify_response('chat-1')
        assert receipt_error.value.failure.code == (
            'e2ee.decryption_failed' if stream else 'api.completion_not_found'
        )
    assert len(gateway.completion_requests) == 1
    assert gateway.signature_requests == 0


async def test_early_stream_close_is_not_a_verifiable_receipt(gateway):
    async with gateway.client() as client:
        stream = await client.chat.completions.create(
            model=MODEL, messages=MESSAGES, stream=True
        )
        chunk = await anext(stream)
        await stream.close()
        with pytest.raises(ApiError):
            await client.verify_response(chunk.id)

    assert gateway.signature_requests == 0


async def test_chat_finishes_after_capturing_the_signed_tail(gateway):
    gateway.tail_gate = asyncio.Event()

    async with gateway.client() as client:
        stream = await client.chat.completions.create(
            model=MODEL, messages=MESSAGES, stream=True
        )
        try:
            first = await anext(stream)
            finished = asyncio.create_task(anext(stream, None))
            await asyncio.sleep(0)
            assert not finished.done()
            gateway.tail_gate.set()
            assert await finished is None
            verified = await client.verify_response(first.id)
            assert verified.signature_kind == 'provider_tee'
        finally:
            gateway.tail_gate.set()
