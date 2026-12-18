import json
import socket
from dataclasses import replace
from pathlib import Path
from urllib.parse import quote

import pytest

from nearai_inference_sdk import (
    AmdSnpCollateralParams,
    ComposeManagerAttestation,
    CpuCollateral,
    CpuVerifiers,
    GatewayClientBinding,
    GatewayCollateral,
    GpuCollateral,
    GpuVerifiers,
    IntelPcsResponse,
    IntelTdxCollateral,
    ModelAttestationPolicy,
    ModelAttestationVerifiers,
    ModelCollateral,
    VerificationError,
    model_intel_quote,
    parse_intel_collateral_params,
    parse_model_collateral_params,
    parse_model_cpu_collateral_params,
    verify_gateway_attestation,
    verify_model_attestation,
)
from nearai_inference_sdk.utils import intel

from .support.attestation import (
    MODEL_CLIENT_BINDING,
    NONCE,
    TLS_FINGERPRINT,
    create_gateway_attestation,
    create_gateway_tls_quote,
    create_model_attestation,
    create_model_quote,
)
from .test_model_attestation import NRAS_TEST_JWK, nras_jwt

FIXTURES = Path(__file__).resolve().parents[2] / 'go/internal/dcap/testdata'


def cpu_collateral(space: str = '%20') -> CpuCollateral:
    sample = json.loads((FIXTURES / 'tdx_quote_collateral.json').read_bytes())

    def response(body: bytes, name: str, chain: str) -> IntelPcsResponse:
        return IntelPcsResponse(
            body=body,
            headers={name: quote(sample[chain], safe='+').replace('%20', space)},
        )

    def signed(field: str, key: str) -> bytes:
        return (
            '{"signature":"'
            + sample[key + '_signature']
            + '","'
            + field
            + '":'
            + sample[key]
            + '}'
        ).encode()

    return CpuCollateral(
        collateral=IntelTdxCollateral(
            root_ca_crl=sample['root_ca_crl'].encode(),
            pck_crl=response(
                bytes.fromhex(sample['pck_crl']),
                'sgx-pck-crl-issuer-chain',
                'pck_crl_issuer_chain',
            ),
            tcb_info=response(
                signed('tcbInfo', 'tcb_info'),
                'TCB-Info-Issuer-Chain',
                'tcb_info_issuer_chain',
            ),
            qe_identity=response(
                signed('enclaveIdentity', 'qe_identity'),
                'SGX-Enclave-Identity-Issuer-Chain',
                'qe_identity_issuer_chain',
            ),
        )
    )


def test_model_intel_quote_for_collateral():
    quote = (FIXTURES / 'tdx_quote').read_bytes().hex()
    report = create_model_attestation(intel_quote=quote)
    assert model_intel_quote(report) == quote
    intel = parse_intel_collateral_params(quote)
    assert parse_model_collateral_params(report).cpu == intel
    snp = replace(
        report,
        dstack_attestation=(
            FIXTURES.parents[3] / 'test-fixtures/turin-with-chain.scale'
        )
        .read_bytes()
        .hex(),
        compose_manager_attestation=ComposeManagerAttestation(
            actions=(),
            actions_hash='',
            nonce=NONCE,
            intel_quote=quote,
            event_log=[],
        ),
    )
    with_manager = parse_model_collateral_params(snp)
    assert snp.compose_manager_attestation is not None
    ppid = (
        (FIXTURES.parents[3] / 'test-fixtures/tdx-quote-encrypted-ppid')
        .read_bytes()
        .hex()
    )
    snp = replace(
        snp,
        compose_manager_attestation=replace(
            snp.compose_manager_attestation, intel_quote=ppid
        ),
    )
    assert parse_model_cpu_collateral_params(snp) == with_manager.cpu
    with pytest.raises(ValueError):
        parse_model_collateral_params(snp)
    assert with_manager.cpu == AmdSnpCollateralParams('/vcek/v1/Turin/crl', None, None)
    assert with_manager.compose_manager == intel
    envelope = (
        (FIXTURES.parents[3] / 'test-fixtures/tdx-quote.scale').read_bytes().hex()
    )
    embedded = replace(report, intel_quote='', dstack_attestation=envelope)
    assert model_intel_quote(embedded) == quote
    assert parse_intel_collateral_params(
        model_intel_quote(embedded)
    ) == parse_intel_collateral_params(quote)


@pytest.mark.parametrize('space', ['%20', '+'])
def test_local_quote_verifies_signature_and_expiry(monkeypatch, space):
    verify = intel.local_quote_verifier(cpu_collateral(space))
    quote_hex = (FIXTURES / 'tdx_quote').read_bytes().hex()
    monkeypatch.setattr(intel, '_unix_time', lambda: 1751328000)  # 2025-07-01
    assert verify(quote_hex).tcb_status == 'UpToDate'
    monkeypatch.setattr(intel, '_unix_time', lambda: 1798761600)
    with pytest.raises(VerificationError, match='quote.verification_failed'):
        verify(quote_hex)


@pytest.mark.asyncio
@pytest.mark.parametrize('gateway', [False, True])
async def test_falsy_verifiers_with_collateral(monkeypatch, gateway):
    class FalsyVerifiers(ModelAttestationVerifiers):
        def __bool__(self):
            return False

    def reject(_deployment):
        raise ValueError('deployment rejected')

    cpu = cpu_collateral()
    quote = (FIXTURES / 'tdx_quote').read_bytes().hex()
    if gateway:
        verify = verify_gateway_attestation
        report = create_gateway_attestation(intel_quote=quote)
        binding = GatewayClientBinding(nonce=NONCE, spki_fingerprint=TLS_FINGERPRINT)
        collateral = GatewayCollateral(cpu=cpu)
        result = create_gateway_tls_quote()
    else:
        verify = verify_model_attestation
        report = create_model_attestation(intel_quote=quote)
        binding = MODEL_CLIENT_BINDING
        collateral = ModelCollateral(cpu=cpu)
        result = create_model_quote()
    monkeypatch.setattr(intel, '_verify_with_collateral', lambda *_: result)
    with pytest.raises(VerificationError, match='provenance.verification_failed'):
        await verify(
            report,
            binding,
            collateral=collateral,
            verifiers=FalsyVerifiers(
                cpu=CpuVerifiers(), gpu=GpuVerifiers(), deployment=reject
            ),
        )
    with pytest.raises(VerificationError, match='input.invalid'):
        await verify(
            report,
            binding,
            collateral=collateral,
            verifiers=FalsyVerifiers(
                cpu=CpuVerifiers(intel=intel.local_quote_verifier(cpu))
            ),
        )
    with pytest.raises(VerificationError, match='input.invalid'):
        await verify(
            report,
            binding,
            collateral=collateral,
            verifiers=FalsyVerifiers(gpu=GpuVerifiers(nvidia=lambda _: None)),
        )


@pytest.mark.asyncio
async def test_intel_collateral_rejects_snp_without_fetching(monkeypatch):
    def unexpected(*args):
        pytest.fail('unexpected AMD KDS request')

    monkeypatch.setattr(
        'nearai_inference_sdk.core.model_hardware.fetch_snp_collateral', unexpected
    )
    report = Path(__file__).resolve().parents[2] / 'rs/src/dstack/fixtures/turin.scale'
    with pytest.raises(VerificationError) as exc:
        await verify_model_attestation(
            create_model_attestation(dstack_attestation=report.read_bytes().hex()),
            MODEL_CLIENT_BINDING,
            collateral=ModelCollateral(cpu=cpu_collateral()),
        )
    assert exc.value.failure.code == 'input.invalid'


@pytest.mark.asyncio
async def test_manager_collateral_requires_a_manager_report():
    cpu = cpu_collateral()
    with pytest.raises(VerificationError) as exc:
        await verify_model_attestation(
            create_model_attestation(),
            MODEL_CLIENT_BINDING,
            collateral=ModelCollateral(cpu=cpu, compose_manager=cpu),
        )
    assert exc.value.failure.code == 'input.invalid'
    assert (
        exc.value.failure.details['field'] == 'attestation.compose_manager_attestation'
    )


@pytest.mark.asyncio
async def test_local_model_binds_signed_gpu_verdict_and_skips_unsupplied_manager(
    monkeypatch,
):
    quote = (FIXTURES / 'tdx_quote').read_bytes()

    def cpu_quote(quote_bytes, _collateral):
        assert quote_bytes == quote
        return create_model_quote()

    monkeypatch.setattr(intel, '_verify_with_collateral', cpu_quote)
    attestation = create_model_attestation(
        intel_quote=quote.hex(),
        nvidia_payload=json.dumps({'nonce': NONCE}),
        compose_manager_attestation=ComposeManagerAttestation(
            actions=(), actions_hash='', nonce=NONCE, intel_quote='bb', event_log=[]
        ),
    )
    cpu = cpu_collateral()

    def model_collateral(claims):
        return ModelCollateral(
            cpu=cpu,
            gpu=GpuCollateral(
                request_payload=attestation.nvidia_payload,
                attestation_jwt=nras_jwt(claims),
                trusted_jwks={'keys': [NRAS_TEST_JWK]},
            ),
        )

    def unexpected_connection(*args):
        pytest.fail('unexpected network connection')

    monkeypatch.setattr(socket.socket, 'connect', unexpected_connection)
    paired = model_collateral({})
    with pytest.raises(VerificationError) as conflict:
        await verify_model_attestation(
            attestation,
            MODEL_CLIENT_BINDING,
            collateral=paired,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=intel.local_quote_verifier(cpu))
            ),
        )
    assert conflict.value.failure.code == 'input.invalid'

    verified = await verify_model_attestation(
        attestation,
        MODEL_CLIENT_BINDING,
        collateral=paired,
        policy=ModelAttestationPolicy(gpu_evidence='required'),
    )
    assert verified.report is attestation
    assert verified.deployment.compose_manager is None
    assert verified.gpu_evidence == 'verified'
    other = replace(
        attestation, nvidia_payload=json.dumps({'nonce': NONCE, 'evidence': 'other'})
    )
    with pytest.raises(VerificationError) as exc:
        await verify_model_attestation(other, MODEL_CLIENT_BINDING, collateral=paired)
    assert exc.value.failure.code == 'input.invalid'
    assert exc.value.failure.details == {
        'field': 'collateral.gpu',
        'reason': 'invalid_collateral',
    }
    with pytest.raises(VerificationError) as exc:
        await verify_model_attestation(
            attestation,
            MODEL_CLIENT_BINDING,
            collateral=model_collateral({'eat_nonce': '00' * 32}),
        )
    assert exc.value.failure.code == 'gpu.jwt_verification_failed'
    with pytest.raises(VerificationError) as exc:
        await verify_model_attestation(
            attestation, MODEL_CLIENT_BINDING, collateral=ModelCollateral(cpu=cpu)
        )
    assert exc.value.failure.code == 'input.invalid'
    assert exc.value.failure.details == {
        'field': 'collateral.gpu',
        'reason': 'invalid_collateral',
    }


async def test_gateway_checks_pck_tcb_before_quote_verification():
    quote = (
        FIXTURES.parents[3] / 'test-fixtures/tdx-quote-encrypted-ppid'
    ).read_bytes()
    report = replace(create_gateway_attestation(), intel_quote=quote.hex())
    cpu = cpu_collateral()
    matched = '000102030405060708090a0b0c0d0e0f1234'
    for level in (matched, 'ff' + matched[2:], matched[:-2] + 'ff', 'xx', '00'):
        pck = IntelPcsResponse(
            body=b'leaf',
            headers={
                'SGX-PCK-Certificate-Issuer-Chain': 'issuer',
                'sgx-tcbm': level,
            },
        )
        collateral = GatewayCollateral(
            cpu=replace(cpu, collateral=replace(cpu.collateral, pck_certificate=pck))
        )
        with pytest.raises(VerificationError) as exc:
            await verify_gateway_attestation(
                report, GatewayClientBinding(nonce=NONCE), collateral=collateral
            )
        # Only matching metadata reaches signature verification of the unsigned fixture.
        assert exc.value.failure.code == (
            'quote.verification_failed' if level == matched else 'input.invalid'
        )
