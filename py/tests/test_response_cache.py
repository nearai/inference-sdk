"""Receipt lifetime, verification and cache invalidation."""

from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import replace

import httpx
import pytest

from nearai_inference_sdk import (
    ApiError,
    VerificationError,
)

from .support.attestation import APP_COMPOSE
from .support.gateway import BASE_URL, MESSAGES, MODEL, Gateway
from .support.inference import eager_tasks


@pytest.mark.parametrize(
    'signing_algo,kind,e2ee',
    [
        ('ed25519', 'provider_tee', True),
        ('ed25519', 'gateway', False),
        ('ecdsa', 'provider_tee', False),
        ('ecdsa', 'gateway', True),
    ],
)
async def test_chat_json_and_stream_receipts_keep_their_preflight_snapshot(
    monkeypatch, signing_algo, kind, e2ee
):
    gateway = Gateway(signing_algo, kind)
    gateway.model_report_count = 2
    original_attestation = gateway.attestation

    def distinct_deployment(nonce):
        report = original_attestation(nonce)
        quote_id = report['intel_quote']
        compose = json.dumps({**json.loads(APP_COMPOSE), 'name': quote_id})
        report['info']['tcb_info']['app_compose'] = compose
        gateway.quotes[quote_id] = replace(
            gateway.quotes[quote_id],
            mr_config_id=b'\x01'
            + hashlib.sha256(compose.encode()).digest()
            + bytes(15),
        )
        return report

    monkeypatch.setattr(gateway, 'attestation', distinct_deployment)
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=e2ee) as client:
        preflight = await client.verify_deployment(MODEL)
        assert len({item.deployment.app_compose for item in preflight.models}) == 2
        completion = await client.chat.completions.create(
            model=MODEL, messages=MESSAGES
        )
        assert completion.choices[0].message.content == 'Hello back'
        stream = await client.chat.completions.create(
            model=MODEL, messages=MESSAGES, stream=True
        )
        chunks = [chunk async for chunk in stream]
        assert (
            ''.join(chunk.choices[0].delta.content or '' for chunk in chunks)
            == 'Hello back'
        )
        assert await client.verify_deployment(MODEL) == preflight
        assert gateway.model_requests == [MODEL]

        gateway.model_report_count = 3
        refreshed = await client.verify_deployment(MODEL, force_refresh=True)
        assert len(refreshed.models) == 3
        for completion_id in (completion.id, chunks[0].id):
            receipt, concurrent = await asyncio.gather(
                client.verify_response(completion_id),
                client.verify_response(completion_id),
            )
            assert receipt.id == completion_id
            assert receipt.signature_kind == kind
            assert concurrent == receipt
            assert await client.verify_response(completion_id) == receipt
            if kind == 'provider_tee':
                assert receipt.attestations == preflight.models
            else:
                assert receipt.attestation == preflight.gateway

    assert gateway.plaintexts == ['Hello', 'Hello']
    assert gateway.gateway_requests == 2
    assert gateway.model_requests == [MODEL, MODEL]
    assert gateway.signature_requests == 2
    assert all(
        ('x-client-pub-key' in request.headers) == e2ee
        and (b'Hello' not in request.content) == e2ee
        for request in gateway.completion_requests
    )


@pytest.mark.parametrize('tee', [False, True])
async def test_clear_response_cache_preserves_session(monkeypatch, tee):
    gateway = Gateway(kind='provider_tee' if tee else 'gateway')
    gateway.metadata = {
        'providerType': 'vllm' if tee else 'openai',
        'attestationSupported': tee,
    }
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=tee) as client:
        first = await client.chat.completions.create(model=MODEL, messages=MESSAGES)
        await client.verify_response(first.id)

        client.clear_response_cache()
        with pytest.raises(ApiError) as error:
            await client.verify_response(first.id)
        assert error.value.failure.code == 'api.completion_not_found'

        next_response = await client.chat.completions.create(
            model=MODEL, messages=MESSAGES
        )
        await client.verify_response(next_response.id)
        assert gateway.gateway_requests == 1
        assert gateway.model_requests == ([MODEL] if tee else [])


async def test_clear_response_cache_ignores_a_late_response(monkeypatch):
    ready, resume = asyncio.Event(), asyncio.Event()

    class PausedGateway(Gateway):
        async def handle(self, request):
            response = await super().handle(request)
            if request.url.path == '/v1/chat/completions':
                ready.set()
                await resume.wait()
            return response

    gateway = PausedGateway()
    gateway.install(monkeypatch)
    async with gateway.client() as client:
        task = asyncio.create_task(
            client.chat.completions.create(model=MODEL, messages=MESSAGES)
        )
        try:
            await ready.wait()
            client.clear_response_cache()
        finally:
            resume.set()
        completion = await task
        with pytest.raises(ApiError) as error:
            await client.verify_response(completion.id)
        assert error.value.failure.code == 'api.completion_not_found'


async def test_stream_completion_does_not_restore_cleared_receipt(monkeypatch):
    gateway = Gateway()
    gateway.tail_gate = asyncio.Event()
    gateway.install(monkeypatch)
    async with gateway.client() as client:
        stream = await client.chat.completions.create(
            model=MODEL, messages=MESSAGES, stream=True
        )
        try:
            first = await anext(stream)
            client.clear_response_cache()
            gateway.tail_gate.set()
            assert first.choices[0].delta.content == 'Hello back'
            async for _ in stream:
                pass
            with pytest.raises(ApiError) as error:
                await client.verify_response(first.id)
            assert error.value.failure.code == 'api.completion_not_found'
        finally:
            gateway.tail_gate.set()
            await stream.close()


@pytest.mark.parametrize('adapter_name', ['http_client', 'httpx2_client'])
async def test_closing_a_borrowed_adapter_preserves_receipts_and_owner(
    gateway, adapter_name
):
    async with gateway.client() as client:
        async with getattr(client, adapter_name) as adapter:
            response = await adapter.post(
                BASE_URL + 'chat/completions',
                json={'model': MODEL, 'messages': MESSAGES},
            )
        verified = await client.verify_response(response.json()['id'])
        assert verified.id == response.json()['id']

        # Both the built-in Chat client and a new external adapter still work.
        completion = await client.chat.completions.create(
            model=MODEL, messages=MESSAGES
        )
        await client.verify_response(completion.id)
        async with getattr(client, adapter_name) as adapter:
            response = await adapter.post(
                BASE_URL + 'chat/completions',
                json={'model': MODEL, 'messages': MESSAGES},
            )
        await client.verify_response(response.json()['id'])

    assert gateway.gateway_requests == 1
    assert len(gateway.completion_requests) == 3


async def test_cancelling_one_receipt_waiter_preserves_shared_verification(
    monkeypatch, gateway
):
    entered = asyncio.Event()
    release = asyncio.Event()
    handle = gateway.handle

    async def pause_signature(request):
        if request.url.path.startswith('/v1/signature/'):
            entered.set()
            await release.wait()
        return await handle(request)

    monkeypatch.setattr(gateway, 'handle', pause_signature)
    async with gateway.client() as client:
        completion = await client.chat.completions.create(
            model=MODEL, messages=MESSAGES
        )
        first = asyncio.create_task(client.verify_response(completion.id))
        async with asyncio.timeout(1):
            await entered.wait()
        second = asyncio.create_task(client.verify_response(completion.id))
        await asyncio.sleep(0)
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        assert not second.done()
        release.set()
        receipt = await second
        assert receipt.id == completion.id
    assert gateway.signature_requests == 1
    assert len(gateway.completion_requests) == 1


@pytest.mark.parametrize('invalid_signature', [False, True])
async def test_terminal_verification_releases_bodies_and_reuses_result(
    monkeypatch, invalid_signature
):
    gateway = Gateway()
    gateway.install(monkeypatch)
    async with gateway.client() as client:
        result = await client.chat.completions.create(model=MODEL, messages=MESSAGES)
        if invalid_signature:
            gateway.signatures[result.id]['signature'] = '00' * 64

        for _ in range(2):
            if invalid_signature:
                with pytest.raises(VerificationError) as caught:
                    await client.verify_response(result.id)
                assert caught.value.failure.code == 'signature.invalid'
            else:
                verified = await client.verify_response(result.id)
                assert verified.id == result.id
                assert verified.attestation.report.event_log
                verified.attestation.report.event_log.clear()

        assert gateway.signature_requests == 1
        record = client._receipts.records[result.id]
        assert not record.request_body
        assert record.response_body is None and record.binding is None


@pytest.mark.parametrize(
    'status,code',
    [(503, 'api.http_status'), (200, 'api.completion_signature_unavailable')],
)
async def test_transient_receipt_failure_retries_only_the_signature(
    monkeypatch, status, code
):
    gateway = Gateway()
    handle = gateway.handle

    async def fail_first_signature(request):
        response = await handle(request)
        if (
            request.url.path.startswith('/v1/signature/')
            and gateway.signature_requests == 1
        ):
            return httpx.Response(
                status, json={'error_code': 'pending', 'message': 'Try later'}
            )
        return response

    monkeypatch.setattr(gateway, 'handle', fail_first_signature)
    gateway.install(monkeypatch)
    async with gateway.client() as client:
        completion = await client.chat.completions.create(
            model=MODEL, messages=MESSAGES
        )
        with eager_tasks():
            with pytest.raises(ApiError) as error:
                await client.verify_response(completion.id)
            assert error.value.failure.code == code
            assert (await client.verify_response(completion.id)).id == completion.id
    assert gateway.signature_requests == 2
    assert len(gateway.completion_requests) == 1
