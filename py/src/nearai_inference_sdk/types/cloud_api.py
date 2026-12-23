"""Public NEAR AI Cloud request and response types."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal, TypedDict

import httpx
from pydantic import ConfigDict, Field
from pydantic.alias_generators import to_camel

from ..schemas import ApiSchema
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


class ModelPricing(ApiSchema):
    input: float
    output: float
    prompt: str
    completion: str
    image: str
    request: str
    input_cache_read: str | None = None


class UpcomingModelPricing(ApiSchema):
    effective_at: str
    pricing: ModelPricing
    text_pricing: dict[str, object] | None = Field(default=None, alias='textPricing')


class ModelArchitecture(ApiSchema):
    input_modalities: list[str] = Field(alias='inputModalities')
    output_modalities: list[str] = Field(alias='outputModalities')


class ModelTopProvider(ApiSchema):
    context_length: int | None = None
    max_completion_tokens: int | None = None
    is_moderated: bool


class ModelDatacenter(ApiSchema):
    country_code: str


class ModelOpenRouter(ApiSchema):
    slug: str


class Model(ApiSchema):
    """A model in the Gateway's OpenAI-compatible list."""

    id: str = Field(min_length=1)
    object: Literal['model']
    created: int
    owned_by: str
    name: str | None = None
    hugging_face_id: str | None = None
    quantization: str | None = None
    pricing: ModelPricing | None = None
    upcoming_pricing: UpcomingModelPricing | None = None
    text_pricing: dict[str, object] | None = Field(default=None, alias='textPricing')
    context_length: int | None = None
    max_output_length: int | None = None
    architecture: ModelArchitecture | None = None
    input_modalities: list[str] | None = None
    output_modalities: list[str] | None = None
    supported_sampling_parameters: list[str]
    supported_features: list[str]
    is_ready: bool | None = None
    deprecation_date: str | None = None
    successor_model_id: str | None = None
    description: str | None = None
    top_provider: ModelTopProvider | None = None
    datacenters: list[ModelDatacenter] | None = None
    openrouter: ModelOpenRouter | None = None


class ModelList(ApiSchema):
    object: Literal['list']
    data: list[Model]


class DecimalPrice(ApiSchema):
    amount: int
    scale: int
    currency: str


class ModelCatalogPricing(ApiSchema):
    model_config = ConfigDict(alias_generator=to_camel)

    input_cost_per_token: DecimalPrice
    output_cost_per_token: DecimalPrice
    cost_per_image: DecimalPrice
    cache_read_cost_per_token: DecimalPrice | None = None
    text_pricing: dict[str, object] | None = None


class UpcomingCatalogPricing(ApiSchema):
    effective_at: str = Field(alias='effectiveAt')
    pricing: ModelCatalogPricing


class ModelCatalogMetadata(ApiSchema):
    model_config = ConfigDict(alias_generator=to_camel)

    verifiable: bool
    context_length: int
    model_display_name: str
    model_description: str
    model_icon: str | None = None
    owned_by: str
    aliases: list[str] | None = None
    provider_type: str
    attestation_supported: bool
    provider_config: dict[str, object] | None = None
    architecture: ModelArchitecture | None = None
    inference_url: str | None = None
    hugging_face_id: str | None = None
    quantization: str | None = None
    max_output_length: int | None = None
    supported_sampling_parameters: list[str] | None = None
    supported_features: list[str] | None = None
    datacenters: list[ModelDatacenter] | None = None
    is_ready: bool | None = None
    deprecation_date: str | None = None
    successor_model_id: str | None = None
    openrouter_slug: str | None = None
    is_listed: bool | None = None


class ModelCatalogEntry(ModelCatalogPricing):
    model_id: str = Field(min_length=1)
    upcoming_pricing: UpcomingCatalogPricing | None = None
    metadata: ModelCatalogMetadata


class ModelCatalog(ApiSchema):
    models: list[ModelCatalogEntry]
    limit: int
    offset: int
    total: int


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
    'DecimalPrice',
    'FetchedGatewayAttestation',
    'FetchedModelAttestations',
    'Model',
    'ModelArchitecture',
    'ModelAttestationCapabilities',
    'ModelCatalog',
    'ModelCatalogEntry',
    'ModelCatalogMetadata',
    'ModelCatalogPricing',
    'ModelDatacenter',
    'ModelList',
    'ModelMetadata',
    'ModelOpenRouter',
    'ModelPricing',
    'ModelTopProvider',
    'UpcomingCatalogPricing',
    'UpcomingModelPricing',
]
