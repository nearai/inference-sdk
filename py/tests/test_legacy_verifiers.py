"""Compatibility for the former quote, GPU and deployment callbacks."""

import json
from unittest.mock import ANY, AsyncMock, Mock

import pytest

from nearai_inference_sdk import (
    CpuVerifiers,
    GatewayAttestationVerifiers,
    GatewayClientBinding,
    GatewayVerificationOptions,
    GatewayVerificationPolicy,
    GpuEvidenceVerifier,
    GpuVerifiers,
    ModelAttestationVerifiers,
    ModelCollateral,
    ModelVerificationOptions,
    ModelVerificationPolicy,
    TdxQuoteVerifier,
    VerificationError,
    create_gpu_evidence_verifier,
    create_tdx_quote_verifier,
    verify_gateway_attestation,
    verify_model_attestation,
)
from nearai_inference_sdk.hardware import intel, nvidia

from .support.attestation import (
    APP_COMPOSE,
    MODEL_CLIENT_BINDING,
    NONCE,
    TLS_FINGERPRINT,
    create_gateway_attestation,
    create_gateway_tls_quote,
    create_model_attestation,
    create_model_quote,
)
from .support.gateway import MODEL, Gateway
from .test_local_attestation import cpu_collateral


async def test_legacy_factories_preserve_positional_urls(monkeypatch):
    dcap = AsyncMock(return_value=create_model_quote())
    nras = AsyncMock(return_value=None)
    monkeypatch.setattr(intel, 'verify_dcap_quote', dcap)
    monkeypatch.setattr(nvidia, 'verify_nvidia_nras', nras)
    pccs = 'https://proxy.example/pccs'
    gpu = 'https://proxy.example/gpu'
    keys = 'https://proxy.example/keys'
    with pytest.warns(DeprecationWarning, match='create_default_intel_cpu_verifier'):
        quote: TdxQuoteVerifier = create_tdx_quote_verifier(pccs)
    with pytest.warns(DeprecationWarning, match='create_default_nvidia_gpu_verifier'):
        evidence: GpuEvidenceVerifier = create_gpu_evidence_verifier(gpu, keys)
    payload = json.dumps({'nonce': NONCE})
    await verify_model_attestation(
        create_model_attestation(nvidia_payload=payload),
        MODEL_CLIENT_BINDING,
        verifiers=ModelAttestationVerifiers(tdx_quote=quote, gpu_evidence=evidence),
    )
    dcap.assert_awaited_once_with('aa', pccs, ANY)
    nras.assert_awaited_once_with(payload, NONCE, gpu, keys, ANY)


@pytest.mark.parametrize('use_intel', [True, False])
@pytest.mark.parametrize('use_nvidia', [True, False])
async def test_grouped_verifiers_take_precedence_per_vendor(use_intel, use_nvidia):
    quote = Mock(return_value=create_model_quote())
    evidence = Mock(return_value=None)
    intel = Mock(return_value=create_model_quote())
    nvidia = Mock(return_value=None)
    payload = json.dumps({'nonce': NONCE})
    await verify_model_attestation(
        create_model_attestation(nvidia_payload=payload),
        MODEL_CLIENT_BINDING,
        verifiers=ModelAttestationVerifiers(
            cpu=CpuVerifiers(intel=intel if use_intel else None),
            gpu=GpuVerifiers(nvidia=nvidia if use_nvidia else None),
            tdx_quote=quote,
            gpu_evidence=evidence,
        ),
    )
    (intel if use_intel else quote).assert_called_once_with('aa')
    (nvidia if use_nvidia else evidence).assert_called_once_with(payload)
    (quote if use_intel else intel).assert_not_called()
    (evidence if use_nvidia else nvidia).assert_not_called()


async def test_gateway_legacy_quote_verifier():
    quote = Mock(return_value=create_gateway_tls_quote())
    await verify_gateway_attestation(
        create_gateway_attestation(),
        GatewayClientBinding(nonce=NONCE, spki_fingerprint=TLS_FINGERPRINT),
        verifiers=GatewayAttestationVerifiers(tdx_quote=quote),
    )
    quote.assert_called_once_with('aa')


@pytest.mark.parametrize('field', ['tdx_quote', 'gpu_evidence'])
async def test_legacy_callbacks_conflict_with_supplied_collateral(field):
    callback = Mock()
    with pytest.raises(VerificationError, match='input.invalid'):
        await verify_model_attestation(
            create_model_attestation(),
            MODEL_CLIENT_BINDING,
            collateral=ModelCollateral(cpu=cpu_collateral()),
            verifiers=ModelAttestationVerifiers(**{field: callback}),
        )
    callback.assert_not_called()


async def test_gateway_attestation_normalizes_a_rejected_deployment_verifier() -> None:
    async def reject(_) -> None:
        raise RuntimeError('deployment rejected')

    with pytest.raises(VerificationError) as rejected:
        await verify_gateway_attestation(
            create_gateway_attestation(),
            GatewayClientBinding(
                nonce=NONCE,
                spki_fingerprint=TLS_FINGERPRINT,
            ),
            verifiers=GatewayAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_gateway_tls_quote()),
                deployment=reject,
            ),
        )

    assert rejected.value.failure.code == 'policy.deployment_rejected'


@pytest.mark.parametrize(
    'reject', [None, 'gateway verifier', 'model verifier', 'top level']
)
async def test_legacy_deployment_checks_remain_in_force(monkeypatch, reject):
    gateway = Gateway()
    gateway.install(monkeypatch)
    cpu = CpuVerifiers(intel=gateway.quotes.__getitem__)
    calls = []

    def check(stage, deployment):
        calls.append((stage, deployment))
        if stage == reject:
            raise ValueError(stage)

    async def legacy_policy(model, deployment):
        assert model == MODEL
        check('top level', deployment)

    async with gateway.client(
        gateway_verification=GatewayVerificationOptions(
            verifiers=GatewayAttestationVerifiers(
                cpu=cpu, deployment=lambda d: check('gateway verifier', d)
            ),
            policy=GatewayVerificationPolicy(
                deployment=lambda d: check('gateway policy', d)
            ),
        ),
        model_verification=ModelVerificationOptions(
            verifiers=ModelAttestationVerifiers(
                cpu=cpu, deployment=lambda d: check('model verifier', d)
            ),
            policy=ModelVerificationPolicy(
                deployment=lambda _, d: check('model policy', d)
            ),
        ),
        deployment_policy=legacy_policy,
    ) as client:
        expected = [
            'gateway verifier',
            'gateway policy',
            'model verifier',
            'top level',
            'model policy',
        ]
        if reject is not None:
            with pytest.raises(
                VerificationError, match='policy.deployment_rejected'
            ) as raised:
                await client.verify_deployment(MODEL)
            assert str(raised.value.cause) == reject
            expected = expected[: expected.index(reject) + 1]
        else:
            verified = await client.verify_deployment(MODEL)
            assert calls[0][1] == calls[1][1] == verified.gateway.deployment
            assert (
                calls[2][1]
                == calls[3][1]
                == calls[4][1]
                == verified.models[0].deployment
            )
        assert [stage for stage, _ in calls] == expected


@pytest.mark.parametrize('top_level', [False, True])
async def test_legacy_model_checks_still_require_model_reports(monkeypatch, top_level):
    gateway = Gateway(kind='gateway')
    gateway.metadata = {'providerType': 'openai', 'attestationSupported': False}
    gateway.install(monkeypatch)
    options = (
        {'deployment_policy': lambda *_: None}
        if top_level
        else {
            'model_verification': ModelVerificationOptions(
                verifiers=ModelAttestationVerifiers(deployment=lambda _: None)
            ),
        }
    )
    async with gateway.client(e2ee=False, **options) as client:
        with pytest.raises(
            VerificationError, match='policy.model_attestation_required'
        ):
            await client.verify_deployment(MODEL)


async def test_model_legacy_deployment_verifier_rejects_before_gpu():
    gpu = Mock()

    async def reject(deployment):
        assert deployment.app_compose == APP_COMPOSE
        raise ValueError('rejected')

    with pytest.raises(VerificationError, match='policy.deployment_rejected') as raised:
        await verify_model_attestation(
            create_model_attestation(nvidia_payload=json.dumps({'nonce': NONCE})),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: create_model_quote()),
                gpu=GpuVerifiers(nvidia=gpu),
                deployment=reject,
            ),
        )
    assert isinstance(raised.value.cause, ValueError)
    gpu.assert_not_called()
