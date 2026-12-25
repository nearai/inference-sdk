"""Session sharing, refresh and deployment policy checks."""

from __future__ import annotations

import asyncio
import json

import pytest

from nearai_inference_sdk import (
    ApiError,
    ApiFailure,
    CpuVerifiers,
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
from nearai_inference_sdk.client import deployments as deployment_cache
from nearai_inference_sdk.deployment import session as session_module

from .support.gateway import MESSAGES, MODEL, Gateway
from .support.inference import chat_request, eager_tasks, model_checks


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
    monkeypatch.setattr(deployment_cache, 'monotonic', lambda: now)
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
