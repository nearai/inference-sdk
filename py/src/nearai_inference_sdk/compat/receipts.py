"""Legacy lookup for callers expecting a single matching attestation."""

from __future__ import annotations

from typing_extensions import deprecated

from ..receipts.signers import find_model_attestations_for_signature
from ..types.chat import CompletionSignatureReference
from ..types.verification import VerifiedModelAttestation


@deprecated('Use find_model_attestations_for_signature instead.')
def find_model_attestation_for_signature(
    attestations: tuple[VerifiedModelAttestation, ...] | list[VerifiedModelAttestation],
    signature: CompletionSignatureReference,
) -> VerifiedModelAttestation:
    """Return the first verified report matching a provider signature.

    Deprecated: use ``find_model_attestations_for_signature`` for shared signers.
    """
    return find_model_attestations_for_signature(attestations, signature)[0]
