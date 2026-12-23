"""Use the public Chat client against an in-memory, cryptographically signed Gateway."""

from __future__ import annotations

import asyncio
import hashlib
import json
from contextlib import contextmanager
from dataclasses import replace

import httpx
import pytest

from nearai_inference_sdk import (
    ApiError,
    ApiFailure,
    CpuVerifiers,
    E2eeModelKey,
    GatewayAttestationVerifiers,
    GatewayVerificationOptions,
    GatewayVerificationPolicy,
    GpuVerifiers,
    ModelAttestationVerifiers,
    ModelVerificationOptions,
    ModelVerificationPolicy,
    VerificationError,
    VerificationFailure,
)
from nearai_inference_sdk.inference.e2ee import decrypt_e2ee_bytes_with_shared_secret
from nearai_inference_sdk.inference.e2ee_v4 import (
    E2EE_V4_FRAME_KIND_STREAM_END,
    E2EE_V4_FRAME_KIND_STREAM_EVENT,
    build_e2ee_v4_request_aad,
    encrypt_e2ee_v4_blob,
)
from nearai_inference_sdk.inference.e2ee_v4_frames import decode_e2ee_v4_request_frame
from nearai_inference_sdk.session import gateway as session_module
from nearai_inference_sdk.session import preflight as preflight_cache

from .support import gateway as gateway_module
from .support.attestation import APP_COMPOSE, TLS_FINGERPRINT
from .support.gateway import BASE_URL, MESSAGES, MODEL, ChunkStream, Gateway
from .support.gateway_ohttp import ObliviousGateway
from .support.stream_receipts import stream_receipt_cases


def chat_request(*, stream: bool = False) -> httpx.Request:
    body = {'model': MODEL, 'messages': MESSAGES}
    if stream:
        body['stream'] = True
    return httpx.Request('POST', BASE_URL + 'chat/completions', json=body)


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


@pytest.fixture(params=[Gateway, ObliviousGateway], ids=['direct', 'ohttp'])
def gateway(request, monkeypatch):
    instance = request.param()
    instance.install(monkeypatch)
    return instance


async def test_concurrent_chats_reuse_the_verified_transport(gateway):
    async with gateway.client() as client:
        first, second = await asyncio.gather(
            client.chat.completions.create(model=MODEL, messages=MESSAGES),
            client.chat.completions.create(model=MODEL, messages=MESSAGES),
        )
        await asyncio.gather(
            client.verify_response(first.id), client.verify_response(second.id)
        )

    assert gateway.gateway_requests == 1
    assert gateway.model_requests == [MODEL]
    assert len(gateway.completion_requests) == 2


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


async def test_cancelling_one_chat_preserves_shared_preflight(monkeypatch, gateway):
    preflight_started = asyncio.Event()
    release_preflight = asyncio.Event()
    handle = gateway.handle

    async def hold_preflight(request):
        if (
            request.url.path == '/v1/attestation/report'
            and 'model' not in request.url.params
        ):
            preflight_started.set()
            await release_preflight.wait()
        return await handle(request)

    monkeypatch.setattr(gateway, 'handle', hold_preflight)

    async with gateway.client() as client:
        cancelled = asyncio.create_task(
            client.chat.completions.create(model=MODEL, messages=MESSAGES)
        )
        await preflight_started.wait()
        continuing = asyncio.create_task(
            client.chat.completions.create(model=MODEL, messages=MESSAGES)
        )
        await asyncio.sleep(0)
        cancelled.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled
        release_preflight.set()
        completion = await continuing
        await client.verify_response(completion.id)

    assert gateway.gateway_requests == 1
    assert gateway.model_requests == [MODEL]
    assert len(gateway.completion_requests) == 1
    assert gateway.signature_requests == 1


async def test_attestation_cache_is_scoped_to_the_requested_model(gateway):
    checked = []
    checks = model_checks(gateway, lambda model, _: checked.append(model))
    async with gateway.client(model_verification=checks) as client:
        for model in [MODEL, 'another-model', MODEL]:
            await client.chat.completions.create(model=model, messages=MESSAGES)

    assert checked == gateway.model_requests == [MODEL, 'another-model']


@contextmanager
def eager_tasks():
    loop = asyncio.get_running_loop()
    previous = loop.get_task_factory()
    try:
        loop.set_task_factory(asyncio.eager_task_factory)
        yield
    finally:
        loop.set_task_factory(previous)


async def test_eager_preflight_failure_does_not_block_refresh(monkeypatch):
    attempts = 0

    async def fail(*args, **kwargs):
        nonlocal attempts
        attempts += 1
        raise VerificationError(VerificationFailure(code='policy.debug_enabled'))

    monkeypatch.setattr(session_module, 'establish_session', fail)
    async with Gateway().client() as client:
        with eager_tasks():
            for force in (False, True):
                with pytest.raises(VerificationError, match='policy.debug_enabled'):
                    await client.verify_deployment(MODEL, force_refresh=force)
    assert attempts == 2


async def test_cancelled_preflight_waiter_leaves_no_unhandled_failure(monkeypatch):
    started, release = asyncio.Event(), asyncio.Event()
    failures = []
    loop = asyncio.get_running_loop()
    previous = loop.get_exception_handler()

    async def fail(*args, **kwargs):
        started.set()
        await release.wait()
        raise VerificationError(VerificationFailure(code='policy.debug_enabled'))

    monkeypatch.setattr(session_module, 'establish_session', fail)
    async with Gateway().client() as client:
        loop.set_exception_handler(lambda _, context: failures.append(context))
        try:
            waiter = asyncio.create_task(client.verify_deployment(MODEL))
            await asyncio.wait_for(started.wait(), timeout=2)
            waiter.cancel()
            with pytest.raises(asyncio.CancelledError):
                await waiter
            release.set()
            async with asyncio.timeout(2):
                while client._sessions.pending:
                    await asyncio.sleep(0)
            assert failures == []
        finally:
            loop.set_exception_handler(previous)


async def test_forced_refresh_shares_verification_while_the_cached_session_is_valid(
    monkeypatch,
):
    gateway = Gateway()
    gateway.install(monkeypatch)
    async with gateway.client() as client:
        original = await client.verify_deployment(MODEL)
        other = await client.verify_deployment('another-model')
        gateway.model_report_count = 2
        fresh, cached, joined = await asyncio.gather(
            client.verify_deployment(MODEL, force_refresh=True),
            client.verify_deployment(MODEL),
            client.verify_deployment(MODEL, force_refresh=True),
        )

        assert cached == original
        assert len(fresh.models) == 2
        assert joined == fresh
        assert await client.verify_deployment(MODEL) == fresh
        assert await client.verify_deployment('another-model') == other
    assert gateway.model_requests == [MODEL, 'another-model', MODEL]


async def test_failed_refresh_preserves_the_cached_session_and_can_be_retried(
    monkeypatch,
):
    gateway = Gateway()
    gateway.install(monkeypatch)
    async with gateway.client() as client:
        original = await client.verify_deployment(MODEL)
        gateway.bad_quote = True
        with pytest.raises(VerificationError) as rejected:
            await client.verify_deployment(MODEL, force_refresh=True)
        assert rejected.value.failure.code == 'policy.debug_enabled'
        assert await client.verify_deployment(MODEL) == original

        gateway.bad_quote = False
        gateway.model_report_count = 2
        fresh = await client.verify_deployment(MODEL, force_refresh=True)
        assert len(fresh.models) == 2
    assert gateway.gateway_requests == 3


async def test_expired_attestations_are_refreshed_before_sending_chat(
    monkeypatch, gateway
):
    now = 0
    monkeypatch.setattr(preflight_cache, 'monotonic', lambda: now)
    monkeypatch.setattr(session_module, 'time', lambda: 1_700_000_000 + now)

    async with gateway.client(attestation_cache_time_to_live_ms=1000) as client:
        await client.chat.completions.create(model=MODEL, messages=MESSAGES)
        original = await client.verify_deployment(MODEL)
        now = 2
        await client.chat.completions.create(model=MODEL, messages=MESSAGES)
        refreshed = await client.verify_deployment(MODEL)

    assert original.verified_at == 1_700_000_000_000
    assert refreshed.verified_at == 1_700_000_002_000
    assert gateway.model_requests == [MODEL, MODEL]


@pytest.mark.parametrize('ttl_ms', [0, 60_000])
async def test_verify_checks_deployments_without_chat_and_obeys_cache_ttl(
    monkeypatch, gateway, ttl_ms
):
    now = 1_700_000_000
    monkeypatch.setattr(session_module, 'time', lambda: now)
    async with gateway.client(attestation_cache_time_to_live_ms=ttl_ms) as client:
        first = await client.verify_deployment(MODEL)
        assert first.gateway.tcb_status == 'UpToDate'
        assert len(first.models) == 1
        assert first.models[0].signer.signing_address == gateway.address
        now += 1
        second = await client.verify_deployment(MODEL)
        if ttl_ms == 0:
            assert second.verified_at == first.verified_at + 1000
        else:
            assert second == first
            assert second.verified_at == 1_700_000_000_000
        assert gateway.completion_requests == []
        completion = await client.chat.completions.create(
            model=MODEL, messages=MESSAGES
        )
        receipt = await client.verify_response(completion.id)
        if ttl_ms != 0:
            assert receipt.attestations[0] == first.models[0]
    assert gateway.gateway_requests == (3 if ttl_ms == 0 else 1)
    assert len(gateway.model_requests) == gateway.gateway_requests


@pytest.mark.parametrize('attestation_supported', [True, False])
async def test_verify_returns_all_model_reports_or_gateway_only_results(
    monkeypatch, attestation_supported
):
    gateway = Gateway()
    gateway.model_report_count = 2
    gateway.metadata['attestationSupported'] = attestation_supported
    gateway.install(monkeypatch)

    async with gateway.client(e2ee=False) as client:
        first, second = await asyncio.gather(
            client.verify_deployment(MODEL), client.verify_deployment(MODEL)
        )

    assert second == first
    assert first.gateway.signer.signing_address == gateway.address
    assert len(first.models) == (2 if attestation_supported else 0)
    assert all(item.tcb_status == 'UpToDate' for item in first.models)
    assert gateway.gateway_requests == 1
    assert gateway.model_requests == ([MODEL] if attestation_supported else [])
    assert gateway.completion_requests == []


@pytest.mark.parametrize('signing_algo', ['ed25519', 'ecdsa'])
@pytest.mark.parametrize('e2ee', [False, True])
@pytest.mark.parametrize('alternate_signer', [False, True])
async def test_response_stays_bound_to_selected_key_in_a_mixed_signer_group(
    monkeypatch, signing_algo, e2ee, alternate_signer
):
    gateway = Gateway(signing_algo)
    other = Gateway(signing_algo, seed=bytes([8]) * 32)
    other.quotes = gateway.quotes
    original_handle = gateway.handle

    async def handle(request):
        response = await original_handle(request)
        if (
            request.url.path == '/v1/attestation/report'
            and 'model' in request.url.params
        ):
            reports = response.json()['model_attestations']
            nonce = request.url.params['nonce']
            no_public_key = other.attestation(nonce)
            no_public_key.pop('signing_public_key')
            reports.insert(0, no_public_key)
            reports.extend([other.attestation(nonce), gateway.attestation(nonce)])
            return httpx.Response(200, json={'model_attestations': reports})
        if alternate_signer and request.url.path.startswith('/v1/signature/'):
            signature = response.json()
            signature['signature'] = other.sign(signature['text'])
            signature['signing_address'] = other.address
            return httpx.Response(200, json=signature)
        return response

    monkeypatch.setattr(gateway, 'handle', handle)
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=e2ee) as client:
        preflight = await client.verify_deployment(MODEL)
        assert preflight.models[0].signing_public_key is None
        assert [report.signer.signing_address for report in preflight.models] == [
            other.address,
            gateway.address,
            other.address,
            gateway.address,
        ]
        completion = await client.chat.completions.create(
            model=MODEL, messages=MESSAGES
        )
        assert (
            gateway.completion_requests[0].headers['x-model-pub-key']
            == gateway.public_key
        )
        if alternate_signer:
            with pytest.raises(VerificationError) as rejected:
                await client.verify_response(completion.id)
            assert rejected.value.failure.code == 'signature.signer_mismatch'
        else:
            receipt = await client.verify_response(completion.id)
            assert receipt.attestations == (preflight.models[1], preflight.models[3])


@pytest.mark.parametrize('e2ee', [False, True])
async def test_empty_model_reports_never_fall_back_to_gateway_only(monkeypatch, e2ee):
    gateway = Gateway()
    gateway.model_report_count = 0
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=e2ee) as client:
        with pytest.raises(VerificationError) as rejected:
            await client.send(chat_request())
    assert rejected.value.failure.code == 'policy.model_attestation_required'
    assert gateway.completion_requests == []


def model_checks(gateway, deployment):
    return ModelVerificationOptions(
        verifiers=ModelAttestationVerifiers(
            cpu=CpuVerifiers(intel=gateway.quotes.__getitem__)
        ),
        policy=ModelVerificationPolicy(deployment=deployment),
    )


@pytest.mark.parametrize(
    ('fault', 'code', 'policies'),
    [
        ('debug', 'policy.debug_enabled', 1),
        ('quote', 'quote.verification_failed', 1),
        ('policy', 'policy.deployment_rejected', 2),
    ],
)
async def test_only_first_report_survives_second_shared_signer_failure(
    monkeypatch, fault, code, policies
):
    gateway = Gateway()
    gateway.model_report_count = 2
    gateway.install(monkeypatch)
    quotes = []
    checked = []
    rejection = ValueError('second report rejected')

    async def verify_quote(quote):
        quotes.append(quote)
        result = gateway.quotes[quote]
        if len(quotes) == 2:
            if fault == 'quote':
                raise rejection
            if fault == 'debug':
                return replace(result, debug_enabled=True)
        return result

    def deployment_policy(model, deployment):
        checked.append((model, deployment))
        if len(checked) == 2:
            raise rejection

    checks = ModelVerificationOptions(
        verifiers=ModelAttestationVerifiers(cpu=CpuVerifiers(intel=verify_quote)),
        policy=ModelVerificationPolicy(deployment=deployment_policy),
    )
    async with gateway.client(model_verification=checks) as client, asyncio.timeout(1):
        with pytest.raises(VerificationError) as rejected:
            await client.send(chat_request())
    error = rejected.value
    assert error.failure.code == code
    if fault != 'debug':
        assert isinstance(error.cause, ValueError)
        assert str(error.cause) == str(rejection)
    assert len(quotes) == 2
    assert [model for model, _ in checked] == [MODEL] * policies
    assert error.partial_result.gateway is not None
    (first,) = error.partial_result.models
    assert first.report.intel_quote == quotes[0]
    assert first.deployment == checked[0][1]
    assert 'partial_result' not in error.to_dict()
    assert gateway.gateway_requests == 1
    assert gateway.model_requests == [MODEL]
    assert not gateway.completion_requests
    assert gateway.signature_requests == 0


async def test_failed_preverification_is_not_cached(monkeypatch):
    gateway = Gateway()
    gateway.bad_quote = True
    gateway.install(monkeypatch)
    async with gateway.client() as client:
        with pytest.raises(VerificationError) as raised:
            await client.verify_deployment(MODEL)
        assert raised.value.failure.code == 'policy.debug_enabled'
        gateway.bad_quote = False
        await client.verify_deployment(MODEL)
        completion = await client.chat.completions.create(
            model=MODEL, messages=MESSAGES
        )
        await client.verify_response(completion.id)
    assert gateway.gateway_requests == 2
    assert len(gateway.completion_requests) == 1


async def test_shared_verifier_failure_keeps_each_models_gateway_evidence(monkeypatch):
    gateway = Gateway()
    gateway.install(monkeypatch)
    shared = VerificationError(VerificationFailure(code='quote.collateral_unavailable'))
    barrier = asyncio.Barrier(2)

    async def reject(quote):
        await barrier.wait()
        raise shared

    checks = ModelVerificationOptions(
        verifiers=ModelAttestationVerifiers(cpu=CpuVerifiers(intel=reject))
    )
    async with gateway.client(model_verification=checks) as client, asyncio.timeout(5):
        errors = await asyncio.gather(
            client.verify_deployment('model-a'),
            client.verify_deployment('model-b'),
            return_exceptions=True,
        )

    for error in errors:
        assert isinstance(error, VerificationError)
        assert error.failure == shared.failure
        assert not error.partial_result.models
    assert len({e.partial_result.gateway.report.intel_quote for e in errors}) == 2
    assert shared.partial_result is None


async def test_preflight_attaches_evidence_and_preserves_verifier_failure(monkeypatch):
    gateway = Gateway()
    gateway.install(monkeypatch)
    cause = TimeoutError()

    original = ApiError(
        ApiFailure(code='api.transport_failed', retryable=True), cause=cause
    )

    def check(gateway, models, **options):
        raise original from cause

    async with gateway.client(golden_measurements=check) as client:
        with pytest.raises(ApiError) as caught:
            await client.verify_deployment(MODEL)

    error = caught.value
    assert error.failure == original.failure
    assert isinstance(error.cause, TimeoutError)
    assert error.partial_result.gateway and error.partial_result.models
    assert original.partial_result is None


async def test_preflight_preserves_hardware_verifiers_with_deployment_policy(
    monkeypatch,
):
    gateway = Gateway()
    gateway.install(monkeypatch)
    attestation = gateway.attestation
    checked = []
    deployments = []

    def report(nonce):
        return {**attestation(nonce), 'nvidia_payload': json.dumps({'nonce': nonce})}

    def check_deployment(model, deployment):
        assert model == MODEL
        assert checked
        deployments.append(deployment)

    monkeypatch.setattr(gateway, 'attestation', report)
    async with gateway.client(
        model_verification=ModelVerificationOptions(
            policy=ModelVerificationPolicy(
                gpu_evidence='required', deployment=check_deployment
            ),
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=gateway.quotes.__getitem__),
                gpu=GpuVerifiers(nvidia=checked.append),
            ),
        ),
    ) as client:
        result = await client.verify_deployment(MODEL)
    assert checked == [result.models[0].report.nvidia_payload]
    assert result.models[0].gpu_evidence == 'verified'
    assert deployments == [result.models[0].deployment]


async def test_preflight_awaits_gateway_then_model_deployment_policies(monkeypatch):
    gateway = Gateway()
    gateway.install(monkeypatch)
    release_gateway = asyncio.Event()
    gateway_started = asyncio.Event()
    model_verified = asyncio.Event()
    release_model = asyncio.Event()
    checked = []

    async def check_gateway(deployment):
        gateway_started.set()
        await release_gateway.wait()
        checked.append(('gateway', deployment))

    async def check_model(model, deployment):
        assert model == MODEL
        model_verified.set()
        await release_model.wait()
        checked.append(('model', deployment))

    async with gateway.client(
        gateway_verification=GatewayVerificationOptions(
            policy=GatewayVerificationPolicy(deployment=check_gateway),
            verifiers=GatewayAttestationVerifiers(
                cpu=CpuVerifiers(intel=gateway.quotes.__getitem__)
            ),
        ),
        model_verification=model_checks(gateway, check_model),
    ) as client:
        preflight = asyncio.create_task(client.verify_deployment(MODEL))
        async with asyncio.timeout(1):
            await gateway_started.wait()
        chat = asyncio.create_task(
            client.chat.completions.create(model=MODEL, messages=MESSAGES)
        )
        await asyncio.sleep(0)
        assert not preflight.done()
        assert not chat.done()
        assert gateway.completion_requests == []
        assert gateway.pins == []
        assert gateway.headers == []
        assert gateway.model_requests == []

        release_gateway.set()
        async with asyncio.timeout(1):
            await model_verified.wait()
        assert [phase for phase, _ in checked] == ['gateway']
        assert gateway.completion_requests == []
        assert not preflight.done() and not chat.done()
        release_model.set()
        result = await preflight
        assert checked == [
            ('gateway', result.gateway.deployment),
            ('model', result.models[0].deployment),
        ]
        completion = await chat
        await client.verify_response(completion.id)

    assert gateway.gateway_requests == 1
    assert gateway.model_requests == [MODEL]
    assert len(gateway.completion_requests) == 1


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


@pytest.mark.parametrize('failure', ['quote', 'gateway_policy', 'model_policy'])
async def test_failed_preflight_never_sends_the_chat_request(monkeypatch, failure):
    gateway = Gateway()
    gateway.install(monkeypatch)
    gateway.bad_quote = failure == 'quote'

    def reject_deployment(*_args):
        raise ValueError('Deployment is not approved')

    options = {}
    if failure == 'gateway_policy':
        options['gateway_verification'] = GatewayVerificationOptions(
            policy=GatewayVerificationPolicy(deployment=reject_deployment),
            verifiers=GatewayAttestationVerifiers(
                cpu=CpuVerifiers(intel=gateway.quotes.__getitem__)
            ),
        )
    elif failure == 'model_policy':
        options['model_verification'] = model_checks(gateway, reject_deployment)
    async with gateway.client(**options) as client:
        with pytest.raises(VerificationError) as raised:
            await client.send(chat_request())

    assert raised.value.failure.code == (
        'policy.debug_enabled' if failure == 'quote' else 'policy.deployment_rejected'
    )
    if failure != 'quote':
        assert isinstance(raised.value.cause, ValueError)
    if failure == 'gateway_policy':
        assert gateway.headers == []
        assert gateway.model_requests == []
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
    for headers in gateway.headers:
        assert 'x-provider-only' not in headers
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
        key = E2eeModelKey(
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
