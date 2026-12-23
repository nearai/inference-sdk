"""Fetch Gateway and model attestation reports with fresh nonces."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Literal, Unpack

from ..types.attestation_common import SigningAlgo
from ..types.cloud_api import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    CloudApiOptions,
    FetchedGatewayAttestation,
    FetchedModelAttestations,
)
from .connection import CloudApiConnection


async def fetch_gateway_attestation(
    *,
    signing_algo: SigningAlgo | None = None,
    include_spki_fingerprint: bool = True,
    base_url: str = DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    headers: Mapping[str, str] | None = None,
    max_retries: int = 0,
) -> FetchedGatewayAttestation:
    """Request Gateway evidence without sending authentication headers."""
    cloud = CloudApiConnection(
        base_url=base_url, headers=headers, max_retries=max_retries
    )
    return await cloud.fetch_gateway_attestation(
        signing_algo=signing_algo,
        include_spki_fingerprint=include_spki_fingerprint,
    )


async def fetch_model_attestations(
    model: str,
    *,
    signing_algo: SigningAlgo | None = None,
    signing_address: str | None = None,
    key_mode: Literal['ephemeral'] | None = None,
    **options: Unpack[CloudApiOptions],
) -> FetchedModelAttestations:
    """Request model evidence bound to a fresh nonce."""
    return await CloudApiConnection(**options).fetch_model_attestations(
        model,
        signing_algo=signing_algo,
        signing_address=signing_address,
        key_mode=key_mode,
    )
