import json
from pathlib import Path
from urllib.parse import quote

import pytest

from nearai_inference_sdk import (
    ComposeManagerAttestation,
    CpuVerificationMaterials,
    GpuVerificationMaterials,
    IntelPcsResponse,
    IntelTdxCollateral,
    ModelVerificationMaterials,
    VerificationError,
    verify_model_attestation_local,
)
from nearai_inference_sdk.utils import intel

from .support.attestation import (
    MODEL_CLIENT_BINDING,
    NONCE,
    create_model_attestation,
    create_model_quote,
)
from .test_model_attestation import NRAS_TEST_JWK, nras_jwt

FIXTURES = Path(__file__).resolve().parents[2] / 'go/internal/dcap/testdata'


def cpu_materials() -> CpuVerificationMaterials:
    sample = json.loads((FIXTURES / 'tdx_quote_collateral.json').read_bytes())

    def response(body: bytes, name: str, chain: str) -> IntelPcsResponse:
        return IntelPcsResponse(
            body=body, headers={name: quote(sample[chain], safe='')}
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

    return CpuVerificationMaterials(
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


def test_local_quote_verifies_signature_and_expiry(monkeypatch):
    verify = intel.local_quote_verifier(cpu_materials())
    quote_hex = (FIXTURES / 'tdx_quote').read_bytes().hex()
    monkeypatch.setattr(intel, '_unix_time', lambda: 1751328000)  # 2025-07-01
    assert verify(quote_hex).tcb_status == 'UpToDate'
    monkeypatch.setattr(intel, '_unix_time', lambda: 1798761600)
    with pytest.raises(VerificationError, match='quote.verification_failed'):
        verify(quote_hex)


@pytest.mark.asyncio
async def test_manager_materials_require_a_manager_report():
    cpu = cpu_materials()
    with pytest.raises(VerificationError) as exc:
        await verify_model_attestation_local(
            create_model_attestation(),
            MODEL_CLIENT_BINDING,
            ModelVerificationMaterials(cpu=cpu, compose_manager=cpu),
        )
    assert exc.value.failure.code == 'input.invalid'


@pytest.mark.asyncio
async def test_local_model_binds_signed_gpu_verdict_and_skips_unsupplied_manager(
    monkeypatch,
):
    def cpu_quote(quote_bytes, _collateral):
        assert quote_bytes == bytes.fromhex('aa')
        return create_model_quote()

    monkeypatch.setattr(intel, '_verify_with_collateral', cpu_quote)
    attestation = create_model_attestation(
        nvidia_payload=json.dumps({'nonce': NONCE}),
        compose_manager_attestation=ComposeManagerAttestation(
            actions=(), actions_hash='', nonce=NONCE, intel_quote='bb', event_log=[]
        ),
    )
    cpu = cpu_materials()

    def materials(claims):
        return ModelVerificationMaterials(
            cpu=cpu,
            gpu=GpuVerificationMaterials(
                attestation_jwt=nras_jwt(claims), trusted_jwks={'keys': [NRAS_TEST_JWK]}
            ),
        )

    verified = await verify_model_attestation_local(
        attestation, MODEL_CLIENT_BINDING, materials({})
    )
    assert verified.report is attestation
    assert verified.deployment.compose_manager is None
    assert verified.gpu_evidence == 'verified'
    with pytest.raises(VerificationError) as exc:
        await verify_model_attestation_local(
            attestation, MODEL_CLIENT_BINDING, materials({'eat_nonce': '00' * 32})
        )
    assert exc.value.failure.code == 'gpu.jwt_verification_failed'
    with pytest.raises(VerificationError) as exc:
        await verify_model_attestation_local(
            attestation, MODEL_CLIENT_BINDING, ModelVerificationMaterials(cpu=cpu)
        )
    assert exc.value.failure.code == 'input.invalid'
