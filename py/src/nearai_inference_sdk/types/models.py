"""Gateway model list and public catalog."""

from typing import Literal

from pydantic import ConfigDict, Field
from pydantic.alias_generators import to_camel

from ..schemas import ApiSchema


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


class _CamelCaseModel(ApiSchema):
    model_config = ConfigDict(alias_generator=to_camel)


class ModelArchitecture(_CamelCaseModel):
    input_modalities: list[str]
    output_modalities: list[str]


class ModelTopProvider(ApiSchema):
    context_length: int | None = None
    max_completion_tokens: int | None = None
    is_moderated: bool


class ModelDatacenter(ApiSchema):
    country_code: str


class ModelOpenRouter(ApiSchema):
    slug: str


class Model(ApiSchema):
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


class ModelCatalogPricing(_CamelCaseModel):
    input_cost_per_token: DecimalPrice
    output_cost_per_token: DecimalPrice
    cost_per_image: DecimalPrice
    cache_read_cost_per_token: DecimalPrice | None = None
    text_pricing: dict[str, object] | None = None


class UpcomingCatalogPricing(_CamelCaseModel):
    effective_at: str
    pricing: ModelCatalogPricing


class ModelCatalogMetadata(_CamelCaseModel):
    verifiable: bool
    context_length: int
    model_display_name: str
    model_description: str
    model_icon: str | None = None
    owned_by: str
    aliases: list[str] | None = None
    provider_type: str
    provider_config: dict[str, object] | None = None
    attestation_supported: bool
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


class ModelCatalog(_CamelCaseModel):
    models: list[ModelCatalogEntry]
    limit: int
    offset: int
    total: int
