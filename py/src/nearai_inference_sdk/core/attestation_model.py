"""Model-serving TEE attestation verification."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256, sha512
from typing import Literal

from cryptography.hazmat.primitives.asymmetric import ec
from eth_utils.crypto import keccak

from ..types.attestation_common import ClassicalSigningAlgo
from ..types.attestation_model import ModelAttestation
from ..types.collateral import ModelCollateral
from ..types.verification import (
    CpuVerifiers,
    GpuVerifiers,
    MeasuredDeployment,
    ModelAttestationPolicy,
    ModelAttestationVerifiers,
    ModelClientBinding,
    NvidiaGpuVerifier,
    RuntimeMeasurements,
    VerifiedAttestationEvidence,
    VerifiedModelAttestation,
)
from ..utils.common import (
    gather_cancel_on_error,
    hex_to_bytes,
    maybe_await,
    require_byte_length,
    trim_hex_prefix,
)
from ..utils.errors import (
    VerificationError,
    verification_failure,
)
from ..utils.intel import local_quote_verifier
from ..utils.nvidia import (
    create_default_nvidia_gpu_verifier,
    decode_nvidia_payload_nonce,
    local_gpu_verifier,
)
from .amd import local_amd_cpu_verifier
from .attestation_common import (
    _verify_quote_report_data_length_and_nonce,
    verify_report_data_binding,
    verify_report_data_binding_with_tls_fingerprint,
    verify_report_data_claim,
    verify_reported_nonce,
)
from .compose_manager_attestation import verify_compose_manager_attestation
from .deployment_verifier import run_deployment_verifier
from .model_hardware import verify_model_hardware


async def verify_model_attestation(
    attestation: ModelAttestation,
    client_binding: ModelClientBinding,
    *,
    policy: ModelAttestationPolicy | None = None,
    verifiers: ModelAttestationVerifiers | None = None,
    collateral: ModelCollateral | None = None,
) -> VerifiedModelAttestation:
    """Verify model evidence using supplied collateral or the default providers."""
    return await _verify_model_evidence(
        attestation, client_binding, policy, verifiers, collateral
    )


async def _verify_model_evidence(
    attestation: ModelAttestation,
    client_binding: ModelClientBinding,
    policy: ModelAttestationPolicy | None,
    verifiers: ModelAttestationVerifiers | None,
    collateral: ModelCollateral | None = None,
    fingerprint: str | None = None,
) -> VerifiedModelAttestation:
    if verifiers is None:
        verifiers = ModelAttestationVerifiers()
    if collateral is not None:
        if collateral.cpu is None or verifiers._has_hardware_verifiers():
            raise verification_failure(
                'input.invalid', {'field': 'collateral', 'reason': 'invalid_collateral'}
            )
        if (
            collateral.compose_manager is not None
            and attestation.compose_manager_attestation is None
        ):
            raise verification_failure(
                'input.invalid',
                {
                    'field': 'attestation.compose_manager_attestation',
                    'reason': 'invalid_collateral',
                },
            )
        verifiers = ModelAttestationVerifiers(
            cpu=CpuVerifiers(
                intel=local_quote_verifier(collateral.cpu),
                amd=local_amd_cpu_verifier(collateral.cpu),
            ),
            gpu=GpuVerifiers(nvidia=local_gpu_verifier(collateral.gpu)),
            deployment=verifiers.deployment,
        )
    evidence, gpu_evidence = await gather_cancel_on_error(
        verify_model_cpu_attestation(
            attestation,
            client_binding,
            policy,
            verifiers,
            fingerprint,
            local=collateral,
        ),
        _verify_gpu_evidence(
            payload=attestation.nvidia_payload,
            nonce=client_binding.nonce,
            policy=policy,
            verifier=verifiers._nvidia_verifier(),
        ),
    )
    return VerifiedModelAttestation(
        report=attestation,
        boot_measurements=evidence.boot_measurements,
        signer=evidence.signer,
        tcb_status=evidence.tcb_status,
        advisory_ids=evidence.advisory_ids,
        deployment=evidence.deployment,
        deployment_provenance=evidence.deployment_provenance,
        gpu_evidence=gpu_evidence,
        signing_public_key=attestation.signing_public_key
        if evidence.model_key_id
        else _verify_signing_public_key(attestation),
        model_key_id=evidence.model_key_id,
    )


@dataclass(frozen=True, kw_only=True)
class _ModelEvidence(VerifiedAttestationEvidence):
    model_key_id: str | None


async def verify_model_cpu_attestation(
    attestation: ModelAttestation,
    client_binding: ModelClientBinding,
    policy: ModelAttestationPolicy | None,
    verifiers: ModelAttestationVerifiers,
    fingerprint: str | None = None,
    local: ModelCollateral | None = None,
) -> _ModelEvidence:
    nonce = client_binding.nonce
    verify_reported_nonce(attestation.nonce, nonce)
    signer = attestation.signer
    algorithm = signer.signing_algo
    require_byte_length(
        signer.signing_address,
        20 if algorithm == 'ecdsa' else 32 if algorithm == 'ed25519' else 64,
        'attestation.signer.signing_address',
    )
    cpu = verifiers._cpu_verifiers()
    data, status, advisories, measurements, boot = await verify_model_hardware(
        attestation, policy, cpu
    )
    verify_report_data_claim(attestation.reported_quote_data, data)
    pin = None
    if algorithm in ('ml-dsa-65', 'ml-dsa-87'):
        from .pq_model import _verify_model_binding

        model = client_binding.ephemeral_model
        if (
            not model
            or attestation.reported_model_name != model
            or attestation.key_mode != 'ephemeral'
            or client_binding.ephemeral_signing_algo != algorithm
            or not attestation.encryption_public_key
            or not attestation.signing_public_key
        ):
            raise verification_failure('binding.model_public_key_mismatch')
        signing = hex_to_bytes(
            attestation.signing_public_key, 'attestation.signing_public_key'
        )
        if sha512(signing).hexdigest() != signer.signing_address:
            raise verification_failure('binding.model_public_key_mismatch')
        try:
            pin = _verify_model_binding(
                algorithm=algorithm,
                model=model,
                signing=signing,
                encryption=hex_to_bytes(
                    attestation.encryption_public_key,
                    'attestation.encryption_public_key',
                ),
                nonce=bytes.fromhex(nonce),
                report_data=data,
                tls=bytes.fromhex(fingerprint) if fingerprint is not None else None,
            )
        except ValueError as exc:
            raise verification_failure(
                'binding.model_public_key_mismatch', cause=exc
            ) from exc
    elif algorithm not in (
        'ecdsa',
        'ed25519',
    ) or client_binding.ephemeral_signing_algo in ('ml-dsa-65', 'ml-dsa-87'):
        raise verification_failure('binding.model_public_key_mismatch')
    elif client_binding.ephemeral_model is None:
        if attestation.key_mode is not None:
            raise verification_failure('binding.model_public_key_mismatch')
        if fingerprint is None:
            verify_report_data_binding(report_data=data, nonce=nonce, signer=signer)
        else:
            verify_report_data_binding_with_tls_fingerprint(
                report_data=data,
                nonce=nonce,
                signer=signer,
                reported_spki_fingerprint=fingerprint,
            )
    else:
        if (
            attestation.key_mode != 'ephemeral'
            or attestation.reported_model_name != client_binding.ephemeral_model
            or signer.signing_algo
            != (client_binding.ephemeral_signing_algo or 'ed25519')
        ):
            raise verification_failure('binding.model_public_key_mismatch')
        key = _verify_signing_public_key(attestation)
        if key is None:
            raise verification_failure('binding.model_public_key_mismatch')
        verify_ephemeral_model_report_data(
            data,
            nonce,
            key,
            client_binding.ephemeral_model,
            signer.signing_algo,
            fingerprint,
        )
    manager = None
    if attestation.compose_manager_attestation is not None and (
        local is None or local.compose_manager is not None
    ):
        manager, manager_boot = await verify_compose_manager_attestation(
            attestation.compose_manager_attestation,
            attestation.app_compose,
            nonce,
            policy,
            local_quote_verifier(local.compose_manager)
            if local is not None and local.compose_manager is not None
            else cpu.intel,
        )
        if measurements.snp_launch_measurement is None and (
            manager_boot != boot
            or (
                boot is not None
                and any(
                    len(register) != 48
                    for register in (boot.mr_td, boot.rt_mr0, boot.rt_mr1, boot.rt_mr2)
                )
            )
            or _boot_identity(manager.runtime_measurements)
            != _boot_identity(measurements)
        ):
            raise verification_failure('binding.compose_manager_boot_mismatch')
    deployment = MeasuredDeployment(
        app_compose=attestation.app_compose,
        runtime_measurements=measurements,
        compose_manager=manager,
    )
    provenance = await run_deployment_verifier(deployment, verifiers.deployment)
    return _ModelEvidence(
        model_key_id=pin,
        signer=signer,
        boot_measurements=boot,
        tcb_status=status,
        advisory_ids=advisories,
        deployment=deployment,
        deployment_provenance=provenance,
    )


def _boot_identity(measurements: RuntimeMeasurements) -> tuple[bytes | None, ...]:
    return tuple(
        bytes.fromhex(trim_hex_prefix(value)) if value is not None else None
        for value in (
            measurements.os_image_hash,
            measurements.app_id,
            measurements.mr_kms,
        )
    )


def verify_ephemeral_model_report_data(
    report_data: bytes,
    nonce: str,
    public_key: str,
    model: str,
    signing_algo: ClassicalSigningAlgo = 'ed25519',
    tls_fingerprint: str | None = None,
) -> None:
    _verify_quote_report_data_length_and_nonce(report_data, nonce)
    if signing_algo not in ('ed25519', 'ecdsa'):
        raise verification_failure('binding.model_public_key_mismatch')
    tls = (
        None
        if tls_fingerprint is None
        else hex_to_bytes(tls_fingerprint, 'tls_fingerprint')
    )
    if tls is not None and len(tls) != 32:
        raise verification_failure('binding.model_public_key_mismatch')
    key = hex_to_bytes(public_key, 'attestation.signing_public_key')
    model_bytes = model.encode('utf-8')
    if len(key) != (64 if signing_algo == 'ecdsa' else 32):
        raise verification_failure('binding.model_public_key_mismatch')
    domain = (
        b'nearai-ephemeral-ecdsa-model-key-v1\0'
        if signing_algo == 'ecdsa'
        else b'nearai-ephemeral-ed25519-model-key-v1\0'
    )
    binding = sha256(
        domain
        + key
        + len(model_bytes).to_bytes(4, 'big')
        + model_bytes
        + (b'\0' if tls is None else b'\1' + tls)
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
