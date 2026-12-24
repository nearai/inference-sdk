"""Compatibility client for the original attestation API."""

from __future__ import annotations

from typing_extensions import deprecated

from ..cloud_api.connection import CloudApiConnection
from ..cloud_api.metadata import get_model_attestation_capabilities
from ..types.cloud_api import ModelAttestationCapabilities


@deprecated(
    'Use verify_deployment for automatic capability checks or the standalone fetch functions.'
)
class AttestationClient(CloudApiConnection):
    """Compatibility client for callers using the original evidence methods."""

    async def fetch_model_metadata(self, model: str) -> ModelAttestationCapabilities:
        return await get_model_attestation_capabilities(self, model)
