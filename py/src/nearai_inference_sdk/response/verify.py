"""Bind each receipt to the exact request, response and signer selected before sending."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from ..encryption.model_key import PqModelKey, RoutingKey
from ..types.chat import CompletionSignature
from ..types.inference_client import (
    VerifiedCompletionResult,
    VerifiedGatewayCompletionResult,
    VerifiedModelCompletionResult,
)
from ..types.verification import VerifiedGatewayAttestation, VerifiedModelAttestation
from ..utils.errors import verification_failure
from .signatures import verify_gateway_response, verify_model_response
from .signers import find_model_attestations_for_signature

if TYPE_CHECKING:
    from ..deployment.session import Session


@dataclass(kw_only=True)
class Binding:
    gateway: VerifiedGatewayAttestation
    models: tuple[VerifiedModelAttestation, ...]
    ephemeral: bool
    requires_gateway_signature: bool
    selected: VerifiedModelAttestation | None = None
    model_key: RoutingKey | None = None
    endpoint_path: str | None = None
    request_nonce: bytes | None = None


@dataclass(kw_only=True)
class ClientBinding(Binding):
    fetch_signature: Callable[[str], Awaitable[CompletionSignature]]


def bind_receipt(
    session: Session,
    *,
    requires_gateway_signature: bool = False,
    endpoint_path: str | None = None,
    request_nonce: bytes | None = None,
) -> ClientBinding:
    return ClientBinding(
        gateway=session.evidence.gateway,
        models=session.evidence.models,
        requires_gateway_signature=(
            requires_gateway_signature or session.selected is None
        ),
        ephemeral=session.ephemeral and not requires_gateway_signature,
        selected=session.selected,
        fetch_signature=session.fetch_signature,
        endpoint_path=endpoint_path,
        request_nonce=request_nonce,
    )


def _standalone_models(
    binding: Binding, signature: CompletionSignature
) -> tuple[VerifiedModelAttestation, ...]:
    key = binding.model_key
    if key is None:
        return find_model_attestations_for_signature(binding.models, signature)
    matches = tuple(
        model
        for model in binding.models
        if model.signer.signing_algo == key.signing_algo
        and model.signing_public_key == key.public_key
        and (
            not isinstance(key, PqModelKey)
            or (
                model.model_key_id == key.model_key_id
                and model.report.encryption_public_key == key.encryption_public_key
            )
        )
        and model.report.key_mode == ('ephemeral' if binding.ephemeral else None)
    )
    if not matches:
        raise verification_failure('signature.signer_mismatch')
    return matches


def verify_signature(
    binding: Binding,
    id: str,
    request: bytes,
    response: bytes,
    signature: CompletionSignature,
) -> VerifiedCompletionResult:
    gateway = binding.gateway
    if signature.signer.signing_algo != gateway.signer.signing_algo:
        raise verification_failure('signature.signer_mismatch')
    if signature.kind == 'gateway':
        if binding.ephemeral:
            raise verification_failure(
                'signature.kind_mismatch',
                {'expected': 'provider_tee', 'actual': signature.kind},
            )
        verify_gateway_response(request, response, signature, gateway, response_id=id)
        return VerifiedGatewayCompletionResult(
            id=id, signature=signature, attestation=gateway
        )
    if binding.requires_gateway_signature or not binding.models:
        raise verification_failure(
            'signature.kind_mismatch', {'expected': 'gateway', 'actual': signature.kind}
        )
    selected = binding.selected
    matches = None
    if selected is None:
        matches = _standalone_models(binding, signature)
        selected = matches[0]
    verify_model_response(
        request,
        response,
        signature,
        selected,
        endpoint_path=binding.endpoint_path,
        request_nonce=binding.request_nonce,
    )
    if matches is None:
        matches = find_model_attestations_for_signature(binding.models, signature)
    return VerifiedModelCompletionResult(
        id=id, signature=signature, attestation=selected, attestations=matches
    )
