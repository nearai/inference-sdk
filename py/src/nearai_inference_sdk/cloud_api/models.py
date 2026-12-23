"""Gateway model listings and catalog queries."""

from __future__ import annotations

from typing import Unpack

from ..boundaries.cloud_api import decode_model
from ..types.cloud_api import (
    CloudApiOptions,
    ModelAttestationCapabilities,
    ModelCatalog,
    ModelCatalogEntry,
    ModelCatalogMetadata,
    ModelList,
)
from .connection import CloudApiConnection


class Models:
    """Catalog queries use the configured Cloud API connection without preflight."""

    def __init__(self, cloud: CloudApiConnection) -> None:
        self._cloud = cloud

    async def list(self) -> ModelList:
        """List available Gateway models."""
        response = await self._cloud._get_json('models', 'model_metadata')
        return decode_model(ModelList, response.json, 'model list')

    async def list_catalog(
        self, *, limit: int | None = None, offset: int | None = None
    ) -> ModelCatalog:
        """Read one catalog page with pricing and capabilities."""
        query = {}
        if limit is not None:
            query['limit'] = str(limit)
        if offset is not None:
            query['offset'] = str(offset)
        response = await self._cloud._get_json(
            'model/list', 'model_metadata', query=query
        )
        return decode_model(ModelCatalog, response.json, 'model catalog')

    async def retrieve(self, model: str) -> ModelCatalogEntry:
        """Look up a catalog entry by its full model ID."""
        data = await self._cloud._model_json(model)
        return decode_model(ModelCatalogEntry, data, 'model catalog entry')


async def list_models(**options: Unpack[CloudApiOptions]) -> ModelList:
    """List the models available through the Gateway."""
    return await Models(CloudApiConnection(**options)).list()


async def list_model_catalog(
    *,
    limit: int | None = None,
    offset: int | None = None,
    **options: Unpack[CloudApiOptions],
) -> ModelCatalog:
    """Read a page of model pricing and capabilities."""
    return await Models(CloudApiConnection(**options)).list_catalog(
        limit=limit, offset=offset
    )


async def retrieve_model(
    model: str, **options: Unpack[CloudApiOptions]
) -> ModelCatalogEntry:
    """Look up a single catalog entry by full model ID."""
    return await Models(CloudApiConnection(**options)).retrieve(model)


def supports_near_model_attestation(
    metadata: ModelAttestationCapabilities | ModelCatalogMetadata,
) -> bool:
    """Return whether NEAR model attestation reports are expected for a model."""

    return metadata.provider_type == 'vllm' and metadata.attestation_supported
