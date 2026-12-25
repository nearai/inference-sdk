"""Validate requested signing identities and select matching verified reports."""

from __future__ import annotations

from ..boundaries.signing_address import validate_signing_address
from ..types.attestation_common import SigningIdentity
from ..types.chat import CompletionSignatureReference
from ..types.verification import VerifiedModelAttestation
from ..utils.errors import api_failure


def find_model_attestations_for_signature(
    attestations: tuple[VerifiedModelAttestation, ...] | list[VerifiedModelAttestation],
    signature: CompletionSignatureReference,
) -> tuple[VerifiedModelAttestation, ...]:
    """Return all verified reports matching a provider signature's signing identity.

    Use ``verify_model_response`` to verify the response signature.
    """

    if signature.kind != 'provider_tee':
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'signature.kind',
                'reason': 'unsupported_value',
                'expected': 'provider_tee',
                'actual': signature.kind,
            },
        )

    signer = signature.signer
    requested_address = _signer_address(signer, 'signature.signer')
    matches: list[VerifiedModelAttestation] = []
    for index, attestation in enumerate(attestations):
        if attestation.signer.signing_algo != signer.signing_algo:
            continue
        address = _signer_address(attestation.signer, f'attestations[{index}].signer')
        if address == requested_address:
            matches.append(attestation)
    if not matches:
        raise api_failure('api.model_attestation_signer_not_found')
    return tuple(matches)


def _signer_address(signer: SigningIdentity, field: str) -> bytes:
    return validate_signing_address(
        signer.signing_address,
        signer.signing_algo,
        f'{field}.signing_address',
    )
