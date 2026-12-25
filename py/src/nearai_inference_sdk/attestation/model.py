"""Model-serving TEE attestation verification."""

from __future__ import annotations

from dataclasses import replace
from hashlib import sha256
from typing import Literal

from cryptography.hazmat.primitives.asymmetric import ec
from eth_utils.crypto import keccak

from ..hardware.amd import local_amd_cpu_verifier
from ..hardware.intel import create_default_intel_cpu_verifier, local_quote_verifier
from ..hardware.nvidia import (
    create_default_nvidia_gpu_verifier,
    decode_nvidia_payload_nonce,
    local_gpu_verifier,
)
from ..types.attestation_common import CLASSICAL_ALGORITHMS, ClassicalSigningAlgo, is_pq
from ..types.attestation_model import ModelAttestation
from ..types.collateral import ModelCollateral
from ..types.verification import (
    CpuVerifiers,
    IntelCpuVerifier,
    MeasuredDeployment,
    ModelAttestationPolicy,
    ModelAttestationVerifiers,
    ModelClientBinding,
    NvidiaGpuVerifier,
    VerifiedModelAttestation,
)
from ..utils.common import hex_to_bytes, maybe_await
from ..utils.errors import VerificationError, verification_failure
from .bindings import (
    verify_quote_report_data_nonce,
    verify_report_data_binding,
    verify_report_data_claim,
    verify_reported_nonce,
    verify_signer,
)
from .cpu import verify_model_hardware
from .deployment import check_deployment, legacy_deployment, validate_attestation_policy
from .manager import verify_compose_manager_attestation
from .verifiers import cpu_verifiers, has_hardware_verifiers, nvidia_verifier


async def verify_model_attestation(
    attestation: ModelAttestation,
    client_binding: ModelClientBinding,
    *,
    policy: ModelAttestationPolicy | None = None,
    verifiers: ModelAttestationVerifiers | None = None,
    collateral: ModelCollateral | None = None,
) -> VerifiedModelAttestation:
    """Verify model evidence using supplied collateral or the default providers."""
    validate_attestation_policy(policy)
    if verifiers is None:
        verifiers = ModelAttestationVerifiers()
    cpu, gpu, manager_verifier = _model_verifiers(attestation, verifiers, collateral)
    manager_report = attestation.compose_manager_attestation
    nonce = client_binding.nonce
    signer = verify_signer(attestation, nonce)
    data, status, advisories, measurements, boot = await verify_model_hardware(
        attestation, policy, cpu
    )
    key, pin = _verify_model_binding(attestation, client_binding, data)
    manager = None
    if manager_report is not None and manager_verifier is not None:
        manager = await verify_compose_manager_attestation(
            manager_report,
            attestation.app_compose,
            nonce,
            policy,
            manager_verifier,
            model_boot=boot,
            model_measurements=measurements,
        )
    deployment = MeasuredDeployment(
        app_compose=attestation.app_compose,
        runtime_measurements=measurements,
        compose_manager=manager,
    )
    await check_deployment(deployment, legacy_deployment(verifiers))
    gpu_evidence = await _verify_gpu_evidence(
        payload=attestation.nvidia_payload,
        nonce=nonce,
        policy=policy,
        verifier=gpu,
    )
    return VerifiedModelAttestation(
        report=attestation,
        gpu_evidence=gpu_evidence,
        signing_public_key=key,
        model_key_id=pin,
        signer=signer,
        boot_measurements=boot,
        tcb_status=status,
        advisory_ids=advisories,
        deployment=deployment,
    )


def _model_verifiers(
    attestation: ModelAttestation,
    verifiers: ModelAttestationVerifiers,
    collateral: ModelCollateral | None,
) -> tuple[CpuVerifiers, NvidiaGpuVerifier | None, IntelCpuVerifier | None]:
    manager_report = attestation.compose_manager_attestation
    if collateral is None:
        cpu = cpu_verifiers(verifiers)
        gpu = nvidia_verifier(verifiers)
        if manager_report is not None and cpu.intel is None:
            # A standalone call shares its Intel cache between model and Manager.
            cpu = replace(cpu, intel=create_default_intel_cpu_verifier())
        return cpu, gpu, cpu.intel

    if collateral.cpu is None or has_hardware_verifiers(verifiers):
        raise verification_failure(
            'input.invalid', {'field': 'collateral', 'reason': 'invalid_collateral'}
        )
    if collateral.compose_manager is not None and manager_report is None:
        raise verification_failure(
            'input.invalid',
            {
                'field': 'attestation.compose_manager_attestation',
                'reason': 'invalid_collateral',
            },
        )
    cpu = CpuVerifiers(
        intel=local_quote_verifier(collateral.cpu),
        amd=local_amd_cpu_verifier(collateral.cpu),
    )
    gpu = local_gpu_verifier(collateral.gpu)
    manager_verifier = (
        local_quote_verifier(collateral.compose_manager)
        if collateral.compose_manager is not None
        else None
    )
    return cpu, gpu, manager_verifier


def _verify_model_binding(
    attestation: ModelAttestation, client_binding: ModelClientBinding, data: bytes
) -> tuple[str | None, str | None]:
    nonce = client_binding.nonce
    signer = attestation.signer
    verify_report_data_claim(attestation.reported_quote_data, data)
    if is_pq(signer.signing_algo):
        from .pq_model import verify_model_keys

        return verify_model_keys(attestation, client_binding, data)
    key = _verify_signing_public_key(attestation)
    if client_binding.ephemeral_model is None:
        if attestation.key_mode is not None:
            raise verification_failure('binding.model_public_key_mismatch')
        verify_report_data_binding(report_data=data, nonce=nonce, signer=signer)
    else:
        if (
            attestation.key_mode != 'ephemeral'
            or attestation.reported_model_name != client_binding.ephemeral_model
            or signer.signing_algo
            != (client_binding.ephemeral_signing_algo or 'ed25519')
            or key is None
        ):
            raise verification_failure('binding.model_public_key_mismatch')
        verify_ephemeral_model_report_data(
            data,
            nonce,
            key,
            client_binding.ephemeral_model,
            signer.signing_algo,
        )
    return key, None


def verify_ephemeral_model_report_data(
    report_data: bytes,
    nonce: str,
    public_key: str,
    model: str,
    signing_algo: ClassicalSigningAlgo = 'ed25519',
) -> None:
    verify_quote_report_data_nonce(report_data, nonce)
    if signing_algo not in CLASSICAL_ALGORITHMS:
        raise verification_failure('binding.model_public_key_mismatch')
    key = hex_to_bytes(public_key, 'attestation.signing_public_key')
    model_bytes = model.encode('utf-8')
    if len(key) != (64 if signing_algo == 'ecdsa' else 32):
        raise verification_failure('binding.model_public_key_mismatch')
    domain = f'nearai-ephemeral-{signing_algo}-model-key-v1\0'.encode()
    binding = sha256(
        domain + key + len(model_bytes).to_bytes(4, 'big') + model_bytes + b'\0'
    ).digest()
    if report_data[:32] != binding:
        raise verification_failure('binding.model_public_key_mismatch')


def _verify_signing_public_key(attestation: ModelAttestation) -> str | None:
    """Bind an optional E2EE key to the quote-authenticated model signer."""

    if attestation.signing_public_key is None:
        return None
    public_key = hex_to_bytes(
        attestation.signing_public_key, 'attestation.signing_public_key'
    )
    address = hex_to_bytes(attestation.signer.signing_address, 'signer.signing_address')
    if attestation.signer.signing_algo == 'ed25519':
        matches = len(public_key) == 32 and public_key == address
    else:
        if len(public_key) == 65 and public_key[0] == 4:
            public_key = public_key[1:]
        matches = False
        if len(public_key) == 64:
            try:
                ec.EllipticCurvePublicKey.from_encoded_point(
                    ec.SECP256K1(), b'\x04' + public_key
                )
                matches = keccak(public_key)[-20:] == address
            except ValueError:
                pass
    if not matches:
        raise verification_failure('binding.model_public_key_mismatch')
    return public_key.hex()


async def _verify_gpu_evidence(
    *,
    payload: str | None,
    nonce: str,
    policy: ModelAttestationPolicy | None,
    verifier: NvidiaGpuVerifier | None,
) -> Literal['not_provided', 'verified']:
    requirement = 'if-present' if policy is None else policy.gpu_evidence
    if payload is None:
        if requirement == 'required':
            raise verification_failure('policy.gpu_evidence_required')
        return 'not_provided'

    payload_nonce = decode_nvidia_payload_nonce(payload)
    verify_reported_nonce(payload_nonce, nonce, 'nvidiaPayload')

    if verifier is None:
        verifier = create_default_nvidia_gpu_verifier()
    try:
        await maybe_await(verifier(payload))
    except VerificationError:
        raise
    except Exception as error:
        raise verification_failure(
            'gpu.attestation_rejected',
            {'source': 'custom_verifier'},
            cause=error,
        ) from error
    return 'verified'
