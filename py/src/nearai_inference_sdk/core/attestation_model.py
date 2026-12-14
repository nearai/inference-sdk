"""Model-serving TEE attestation verification."""

from __future__ import annotations

from dataclasses import replace
from hashlib import sha256
from typing import Literal

from cryptography.hazmat.primitives.asymmetric import ec
from eth_utils.crypto import keccak

from ..types.attestation_common import SigningAlgo
from ..types.attestation_model import ModelAttestation
from ..types.verification import (
    GpuEvidenceVerifier,
    ModelAttestationPolicy,
    ModelAttestationVerifiers,
    ModelClientBinding,
    VerifiedAttestationEvidence,
    VerifiedModelAttestation,
)
from ..types.verification_materials import ModelVerificationMaterials
from ..utils.common import gather_cancel_on_error, hex_to_bytes, maybe_await
from ..utils.errors import (
    VerificationError,
    verification_failure,
)
from ..utils.intel import local_quote_verifier
from ..utils.nvidia import (
    decode_nvidia_payload_nonce,
    local_gpu_verifier,
    verify_nvidia_nras,
)
from .attestation_common import (
    _verify_quote_report_data_length_and_nonce,
    verify_report_data_binding,
    verify_reported_nonce,
)
from .compose_manager_attestation import verify_compose_manager_attestation
from .deployment_verifier import run_deployment_verifier
from .dstack_attestation import (
    VerifiedDstackQuote,
    verify_dstack_deployment,
    verify_dstack_quote,
)


async def verify_model_attestation(
    attestation: ModelAttestation,
    client_binding: ModelClientBinding,
    *,
    policy: ModelAttestationPolicy | None = None,
    verifiers: ModelAttestationVerifiers | None = None,
) -> VerifiedModelAttestation:
    """Verify model evidence returned through NEAR AI Cloud."""

    return await _verify_model(
        attestation, client_binding, policy, verifiers, local=None
    )


async def verify_model_attestation_local(
    attestation: ModelAttestation,
    client_binding: ModelClientBinding,
    materials: ModelVerificationMaterials,
    *,
    policy: ModelAttestationPolicy | None = None,
) -> VerifiedModelAttestation:
    """Verify a model report with caller-supplied materials, without HTTP requests."""
    if (
        materials.compose_manager is not None
        and attestation.compose_manager_attestation is None
    ):
        raise verification_failure(
            'input.invalid',
            {
                'field': 'attestation.compose_manager_attestation',
                'reason': 'invalid_materials',
            },
        )
    verifiers = ModelAttestationVerifiers(
        tdx_quote=local_quote_verifier(materials.cpu),
        gpu_evidence=local_gpu_verifier(materials.gpu),
    )
    return await _verify_model(
        attestation, client_binding, policy, verifiers, local=materials
    )


async def _verify_model(
    attestation: ModelAttestation,
    client_binding: ModelClientBinding,
    policy: ModelAttestationPolicy | None,
    verifiers: ModelAttestationVerifiers | None,
    local: ModelVerificationMaterials | None,
) -> VerifiedModelAttestation:
    evidence, gpu_evidence = await gather_cancel_on_error(
        _verify_model_cpu(attestation, client_binding, policy, verifiers, local),
        _verify_gpu_evidence(
            payload=attestation.nvidia_payload,
            nonce=client_binding.nonce,
            policy=policy,
            verifier=None if verifiers is None else verifiers.gpu_evidence,
        ),
    )
    return VerifiedModelAttestation(
        report=attestation,
        signer=evidence.signer,
        tcb_status=evidence.tcb_status,
        advisory_ids=evidence.advisory_ids,
        deployment=evidence.deployment,
        deployment_provenance=evidence.deployment_provenance,
        gpu_evidence='nonce_only'
        if local is not None and gpu_evidence == 'verified'
        else gpu_evidence,
        signing_public_key=_verify_signing_public_key(attestation),
    )


async def _verify_model_cpu(
    attestation: ModelAttestation,
    client_binding: ModelClientBinding,
    policy: ModelAttestationPolicy | None,
    verifiers: ModelAttestationVerifiers | None,
    local: ModelVerificationMaterials | None = None,
) -> VerifiedAttestationEvidence:
    nonce = client_binding.nonce
    verified_quote = await verify_dstack_quote(
        attestation=attestation,
        advertised_report_data=attestation.reported_quote_data,
        nonce=nonce,
        policy=policy,
        tdx_quote_verifier=None if verifiers is None else verifiers.tdx_quote,
    )
    if client_binding.ephemeral_model is None:
        if attestation.key_mode is not None:
            raise verification_failure('binding.model_public_key_mismatch')
        verify_report_data_binding(
            report_data=verified_quote.quote.report_data,
            nonce=nonce,
            signer=verified_quote.signer,
        )
    else:
        if (
            attestation.key_mode != 'ephemeral'
            or attestation.reported_model_name != client_binding.ephemeral_model
            or verified_quote.signer.signing_algo
            != (client_binding.ephemeral_signing_algo or 'ed25519')
        ):
            raise verification_failure('binding.model_public_key_mismatch')
        key = _verify_signing_public_key(attestation)
        if key is None:
            raise verification_failure('binding.model_public_key_mismatch')
        verify_ephemeral_model_report_data(
            verified_quote.quote.report_data,
            nonce,
            key,
            client_binding.ephemeral_model,
            verified_quote.signer.signing_algo,
        )
    return await verify_model_deployment(
        attestation, verified_quote, nonce, policy, verifiers, local
    )


def verify_ephemeral_model_report_data(
    report_data: bytes,
    nonce: str,
    public_key: str,
    model: str,
    signing_algo: SigningAlgo = 'ed25519',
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


async def verify_model_deployment(
    attestation: ModelAttestation,
    verified_quote: VerifiedDstackQuote,
    nonce: str,
    policy: ModelAttestationPolicy | None,
    verifiers: ModelAttestationVerifiers | None,
    local: ModelVerificationMaterials | None = None,
) -> VerifiedAttestationEvidence:
    manager = None
    if attestation.compose_manager_attestation is not None and (
        local is None or local.compose_manager is not None
    ):
        manager = await verify_compose_manager_attestation(
            attestation.compose_manager_attestation,
            attestation.app_compose,
            nonce,
            policy,
            local_quote_verifier(local.compose_manager)
            if local and local.compose_manager
            else (None if verifiers is None else verifiers.tdx_quote),
        )
    deployment = await verify_dstack_deployment(verified_quote)
    if manager is not None:
        deployment = replace(deployment, compose_manager=manager)
    provenance = await run_deployment_verifier(
        deployment, None if verifiers is None else verifiers.deployment
    )
    return VerifiedAttestationEvidence(
        signer=verified_quote.signer,
        tcb_status=verified_quote.quote.tcb_status,
        advisory_ids=tuple(verified_quote.quote.advisory_ids),
        deployment=deployment,
        deployment_provenance=provenance,
    )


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
    verifier: GpuEvidenceVerifier | None,
) -> Literal['not_provided', 'verified']:
    requirement = 'if-present' if policy is None else policy.gpu_evidence
    if payload is None:
        if requirement == 'required':
            raise verification_failure('policy.gpu_evidence_required')
        return 'not_provided'

    payload_nonce = decode_nvidia_payload_nonce(payload)
    verify_reported_nonce(payload_nonce, nonce, 'nvidiaPayload')

    try:
        if verifier is None:
            await verify_nvidia_nras(payload, nonce)
        else:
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
