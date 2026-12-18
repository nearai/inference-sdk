"""Compatibility for the former quote and GPU verifier options."""

import json
from unittest.mock import AsyncMock, Mock

import pytest

from nearai_inference_sdk import (
    AttestationVerifiers,
    CpuVerifiers,
    GatewayClientBinding,
    GpuEvidenceVerifier,
    GpuVerifiers,
    ModelAttestationVerifiers,
    ModelCollateral,
    TdxQuoteVerifier,
    VerificationError,
    create_gpu_evidence_verifier,
    create_tdx_quote_verifier,
    verify_gateway_attestation,
    verify_model_attestation,
)
from nearai_inference_sdk.utils import intel, nvidia

from .support.attestation import (
    MODEL_CLIENT_BINDING,
    NONCE,
    TLS_FINGERPRINT,
    create_gateway_attestation,
    create_gateway_tls_quote,
    create_model_attestation,
    create_model_quote,
)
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
    dcap.assert_awaited_once_with('aa', pccs)
    nras.assert_awaited_once_with(payload, NONCE, gpu, keys)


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
        verifiers=AttestationVerifiers(tdx_quote=quote),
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
