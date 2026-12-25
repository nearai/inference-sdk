"""Routing and receipt verification with multiple model reports."""

from __future__ import annotations

import asyncio
from dataclasses import replace

import httpx
import pytest

from nearai_inference_sdk import (
    CpuVerifiers,
    ModelAttestationVerifiers,
    ModelVerificationOptions,
    ModelVerificationPolicy,
    VerificationError,
)

from .support.gateway import MESSAGES, MODEL, Gateway
from .support.inference import chat_request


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
