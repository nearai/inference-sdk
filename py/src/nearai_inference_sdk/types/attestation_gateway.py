"""Raw Gateway attestation evidence returned by NEAR AI Cloud."""

from __future__ import annotations

from dataclasses import dataclass

from .attestation_common import AttestationEvidence
from .ohttp import OhttpAttestation


@dataclass(frozen=True, kw_only=True)
class GatewayAttestation(AttestationEvidence):
    """A NEAR AI Cloud Gateway TEE attestation."""

    #: Gateway-reported SPKI fingerprint, present when the evidence request
    #: requested it.
    spki_fingerprint: str | None = None
    reported_quote_data: str
    signing_public_key: str | None = None
    ohttp_attestation: OhttpAttestation | None = None
