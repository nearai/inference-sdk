"""Public NEAR AI Cloud request and response types."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TypedDict

import httpx

from .attestation_gateway import GatewayAttestation
from .attestation_model import ModelAttestation
from .verification import GatewayClientBinding, ModelClientBinding

DEFAULT_NEAR_AI_CLOUD_BASE_URL = 'https://cloud-api.near.ai/v1'
NO_ALIASING_HEADER = 'x-no-aliasing'


class CloudApiOptions(TypedDict, total=False):
    """Connection settings for ordinary Cloud API requests. Retries default to zero."""

    api_key: str | None
    base_url: str
    headers: Mapping[str, str] | None
    http_client: httpx.AsyncClient | None
    max_retries: int


@dataclass(frozen=True, kw_only=True)
class ModelAttestationCapabilities:
    """Provider capabilities used to decide whether to request a model report."""

    provider_type: str
    attestation_supported: bool


# Deprecated name retained for callers of AttestationClient.fetch_model_metadata.
ModelMetadata = ModelAttestationCapabilities


@dataclass(frozen=True, kw_only=True)
class FetchedGatewayAttestation:
    attestation: GatewayAttestation
    client_binding: GatewayClientBinding


@dataclass(frozen=True, kw_only=True)
class FetchedModelAttestations:
    attestations: tuple[ModelAttestation, ...]
    client_binding: ModelClientBinding


__all__ = [
    'DEFAULT_NEAR_AI_CLOUD_BASE_URL',
    'NO_ALIASING_HEADER',
    'CloudApiOptions',
    'FetchedGatewayAttestation',
    'FetchedModelAttestations',
    'ModelAttestationCapabilities',
    'ModelMetadata',
]
