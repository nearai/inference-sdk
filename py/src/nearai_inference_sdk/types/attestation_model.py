"""Raw model attestation evidence returned by NEAR AI Cloud."""

from __future__ import annotations

from dataclasses import dataclass

from .attestation_common import AttestationEvidence, SigningIdentity
from .compose_manager import ComposeManagerAttestation


@dataclass(frozen=True, kw_only=True)
class ModelAttestation(AttestationEvidence):
    """A model-serving TEE attestation."""

    dstack_attestation: str | None = None
    reported_model_name: str | None = None
    key_mode: str | None = None
    reported_quote_data: str | None = None
    nvidia_payload: str | None = None
    signing_public_key: str | None = None
    encryption_public_key: str | None = None
    compose_manager_attestation: ComposeManagerAttestation | None = None

    @classmethod
    def from_dstack(
        cls,
        *,
        nonce: str,
        signer: SigningIdentity,
        app_compose: str,
        dstack_attestation: str,
        **fields,
    ) -> ModelAttestation:
        """Construct an unverified model report from a dstack envelope."""
        return cls(
            nonce=nonce,
            signer=signer,
            app_compose=app_compose,
            dstack_attestation=dstack_attestation,
            intel_quote='',
            event_log=[],
            **fields,
        )


__all__ = ['ModelAttestation', 'SigningIdentity']
