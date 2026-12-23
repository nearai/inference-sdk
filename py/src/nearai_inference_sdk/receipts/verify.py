"""Bind each receipt to the exact request, response and signer selected before sending."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from ..types.chat import CompletionSignature
from ..types.inference_client import (
    DeploymentEvidence,
    VerifiedCompletionResult,
    VerifiedGatewayCompletionResult,
    VerifiedModelCompletionResult,
)
from ..types.verification import VerifiedModelAttestation
from ..utils.errors import verification_failure
from .signatures import verify_gateway_response, verify_model_response
from .signers import find_model_attestations_for_signature

if TYPE_CHECKING:
    from ..session.gateway import Session


@dataclass
class Binding:
    evidence: DeploymentEvidence
    fetch_signature: Callable[[str], Awaitable[CompletionSignature]]
    selected: VerifiedModelAttestation | None
    ephemeral: bool


def bind_receipt(session: Session, *, gateway_only: bool = False) -> Binding:
    return Binding(
        session.evidence,
        session.fetch_signature,
        None if gateway_only else session.selected,
        session.ephemeral and not gateway_only,
    )


def verify_signature(
    binding: Binding,
    id: str,
    request: bytes,
    response: bytes,
    signature: CompletionSignature,
) -> VerifiedCompletionResult:
    gateway = binding.evidence.gateway
    if signature.signer.signing_algo != gateway.signer.signing_algo:
        raise verification_failure('signature.signer_mismatch')
    if signature.kind == 'gateway':
        if binding.ephemeral:
            raise verification_failure(
                'signature.kind_mismatch',
                {'expected': 'provider_tee', 'actual': signature.kind},
            )
        verify_gateway_response(request, response, signature, gateway)
        return VerifiedGatewayCompletionResult(
            id=id, signature=signature, attestation=gateway
        )
    if binding.selected is None:
        raise verification_failure(
            'signature.kind_mismatch', {'expected': 'gateway', 'actual': signature.kind}
        )
    verify_model_response(request, response, signature, binding.selected)
    return VerifiedModelCompletionResult(
        id=id,
        signature=signature,
        attestation=binding.selected,
        attestations=find_model_attestations_for_signature(
            binding.evidence.models, signature
        ),
    )
