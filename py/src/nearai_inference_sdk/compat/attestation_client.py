"""Compatibility client for the original attestation API."""

from __future__ import annotations

from typing_extensions import deprecated

from ..cloud_api.connection import CloudApiConnection
from ..types.cloud_api import ModelAttestationCapabilities


@deprecated('Use the standalone fetch functions and retrieve_model instead.')
class AttestationClient(CloudApiConnection):
    """Compatibility client for callers using the original evidence methods."""

    async def fetch_model_metadata(self, model: str) -> ModelAttestationCapabilities:
        return await self._model_attestation_capabilities(model)
