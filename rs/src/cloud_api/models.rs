use super::{
    get_cloud_api_response, invalid_base_url, CloudApiClient, CloudApiOptions, CloudApiResponse,
};
use crate::{
    boundaries::cloud_api::decode_wire_response, utils::errors::invalid_api_input, ApiError,
    ApiResource,
};
use serde::Deserialize;
use serde_json::{Map, Value};

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ModelPricing {
    pub input: f64,
    pub output: f64,
    pub prompt: String,
    pub completion: String,
    pub image: String,
    pub request: String,
    pub input_cache_read: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct UpcomingModelPricing {
    pub effective_at: String,
    pub pricing: ModelPricing,
    #[serde(rename = "textPricing")]
    pub text_pricing: Option<Map<String, Value>>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ModelArchitecture {
    #[serde(rename = "inputModalities")]
    pub input_modalities: Vec<String>,
    #[serde(rename = "outputModalities")]
    pub output_modalities: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ModelTopProvider {
    pub context_length: Option<i64>,
    pub max_completion_tokens: Option<i64>,
    pub is_moderated: bool,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ModelDatacenter {
    pub country_code: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ModelOpenRouter {
    pub slug: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Model {
    pub id: String,
    pub object: String,
    pub created: i64,
    pub owned_by: String,
    pub name: Option<String>,
    pub hugging_face_id: Option<String>,
    pub quantization: Option<String>,
    pub pricing: Option<ModelPricing>,
    pub upcoming_pricing: Option<UpcomingModelPricing>,
    #[serde(rename = "textPricing")]
    pub text_pricing: Option<Map<String, Value>>,
    pub context_length: Option<i64>,
    pub max_output_length: Option<i64>,
    pub architecture: Option<ModelArchitecture>,
    pub input_modalities: Option<Vec<String>>,
    pub output_modalities: Option<Vec<String>>,
    pub supported_sampling_parameters: Vec<String>,
    pub supported_features: Vec<String>,
    pub is_ready: Option<bool>,
    pub deprecation_date: Option<String>,
    pub successor_model_id: Option<String>,
    pub description: Option<String>,
    pub top_provider: Option<ModelTopProvider>,
    pub datacenters: Option<Vec<ModelDatacenter>>,
    pub openrouter: Option<ModelOpenRouter>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ModelList {
    pub object: String,
    pub data: Vec<Model>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct DecimalPrice {
    pub amount: i64,
    pub scale: i64,
    pub currency: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelCatalogPricing {
    pub input_cost_per_token: DecimalPrice,
    pub output_cost_per_token: DecimalPrice,
    pub cost_per_image: DecimalPrice,
    pub cache_read_cost_per_token: Option<DecimalPrice>,
    pub text_pricing: Option<Map<String, Value>>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpcomingCatalogPricing {
    pub effective_at: String,
    pub pricing: ModelCatalogPricing,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelCatalogMetadata {
    pub verifiable: bool,
    pub context_length: i64,
    pub model_display_name: String,
    pub model_description: String,
    pub model_icon: Option<String>,
    pub owned_by: String,
    pub aliases: Option<Vec<String>>,
    pub provider_type: String,
    pub provider_config: Option<Map<String, Value>>,
    pub attestation_supported: bool,
    pub architecture: Option<ModelArchitecture>,
    pub inference_url: Option<String>,
    pub hugging_face_id: Option<String>,
    pub quantization: Option<String>,
    pub max_output_length: Option<i64>,
    pub supported_sampling_parameters: Option<Vec<String>>,
    pub supported_features: Option<Vec<String>>,
    pub datacenters: Option<Vec<ModelDatacenter>>,
    pub is_ready: Option<bool>,
    pub deprecation_date: Option<String>,
    pub successor_model_id: Option<String>,
    pub openrouter_slug: Option<String>,
    pub is_listed: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelCatalogEntry {
    pub model_id: String,
    pub input_cost_per_token: DecimalPrice,
    pub output_cost_per_token: DecimalPrice,
    pub cost_per_image: DecimalPrice,
    pub cache_read_cost_per_token: Option<DecimalPrice>,
    pub text_pricing: Option<Map<String, Value>>,
    pub upcoming_pricing: Option<UpcomingCatalogPricing>,
    pub metadata: ModelCatalogMetadata,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ModelCatalog {
    pub models: Vec<ModelCatalogEntry>,
    pub limit: i64,
    pub offset: i64,
    pub total: i64,
}

/// Pagination for the public model catalog. Omitted fields use Gateway defaults.
#[derive(Debug, Clone, Copy, Default)]
pub struct ModelCatalogParams {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// Catalog capabilities are untrusted routing metadata, not attestation evidence.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelAttestationCapabilities {
    pub provider_type: String,
    pub attestation_supported: bool,
}

#[deprecated(note = "use ModelAttestationCapabilities")]
pub type ModelMetadata = ModelAttestationCapabilities;

/// Return whether NEAR model attestation reports are expected for a model.
pub fn supports_near_model_attestation(metadata: &ModelAttestationCapabilities) -> bool {
    metadata.provider_type == "vllm" && metadata.attestation_supported
}

pub async fn list_models(options: &CloudApiOptions) -> Result<ModelList, ApiError> {
    options.connect()?.fetch_model_list().await
}

pub async fn list_model_catalog(
    params: ModelCatalogParams,
    options: &CloudApiOptions,
) -> Result<ModelCatalog, ApiError> {
    options.connect()?.fetch_model_catalog(params).await
}

pub async fn retrieve_model(
    model: &str,
    options: &CloudApiOptions,
) -> Result<ModelCatalogEntry, ApiError> {
    options.connect()?.fetch_model_catalog_entry(model).await
}

impl CloudApiClient {
    pub(crate) async fn fetch_model_catalog(
        &self,
        params: crate::ModelCatalogParams,
    ) -> Result<crate::ModelCatalog, ApiError> {
        let mut url = self.endpoint("model/list")?;
        if let Some(limit) = params.limit {
            url.query_pairs_mut()
                .append_pair("limit", &limit.to_string());
        }
        if let Some(offset) = params.offset {
            url.query_pairs_mut()
                .append_pair("offset", &offset.to_string());
        }
        let resource = ApiResource::ModelMetadata;
        let response = get_cloud_api_response(self, url, resource, None, false, true).await?;
        let page: crate::ModelCatalog =
            decode_wire_response(&response.body, resource, "model catalog")?;
        for (index, entry) in page.models.iter().enumerate() {
            if entry.model_id.is_empty() {
                return Err(invalid_model_field(
                    format!("models[{index}].modelId"),
                    "a nonempty model ID",
                ));
            }
        }
        Ok(page)
    }

    pub(crate) async fn fetch_model_list(&self) -> Result<crate::ModelList, ApiError> {
        let resource = ApiResource::ModelMetadata;
        let response =
            get_cloud_api_response(self, self.endpoint("models")?, resource, None, false, true)
                .await?;
        let list: crate::ModelList = decode_wire_response(&response.body, resource, "model list")?;
        if list.object != "list" {
            return Err(invalid_model_field("object", "list"));
        }
        for (index, item) in list.data.iter().enumerate() {
            if item.object != "model" {
                return Err(invalid_model_field(
                    format!("data[{index}].object"),
                    "model",
                ));
            }
            if item.id.is_empty() {
                return Err(invalid_model_field(
                    format!("data[{index}].id"),
                    "a nonempty model ID",
                ));
            }
        }
        Ok(list)
    }

    async fn fetch_model_response(&self, model: &str) -> Result<CloudApiResponse, ApiError> {
        validate_model_id(model)?;
        let mut url = self.endpoint("model/")?;
        url.path_segments_mut()
            .map_err(|_| invalid_base_url())?
            .pop_if_empty()
            .push(model);
        get_cloud_api_response(self, url, ApiResource::ModelMetadata, None, false, true).await
    }

    pub(crate) async fn fetch_model_catalog_entry(
        &self,
        model: &str,
    ) -> Result<crate::ModelCatalogEntry, ApiError> {
        let response = self.fetch_model_response(model).await?;
        let entry: crate::ModelCatalogEntry = decode_wire_response(
            &response.body,
            ApiResource::ModelMetadata,
            "model catalog entry",
        )?;
        if entry.model_id.is_empty() {
            return Err(invalid_model_field("modelId", "a nonempty model ID"));
        }
        Ok(entry)
    }

    #[deprecated(note = "use retrieve_model for a complete catalog entry")]
    pub async fn fetch_model_metadata(
        &self,
        model: &str,
    ) -> Result<ModelAttestationCapabilities, ApiError> {
        self.fetch_model_capabilities(model).await
    }

    pub(crate) async fn fetch_model_capabilities(
        &self,
        model: &str,
    ) -> Result<crate::ModelAttestationCapabilities, ApiError> {
        let response = self.fetch_model_response(model).await?;
        // Only named capabilities can select Gateway-only routing.
        let document: serde_json::Value =
            decode_wire_response(&response.body, ApiResource::ModelMetadata, "model metadata")?;
        let metadata = document
            .get("metadata")
            .filter(|m| m.is_object())
            .ok_or_else(|| invalid_model_field("metadata", "an object"))?;
        ModelAttestationCapabilities::deserialize(metadata)
            .map_err(|_| invalid_model_field("metadata", "model attestation capabilities"))
    }
}

pub(crate) fn validate_model_id(model: &str) -> Result<(), ApiError> {
    match model {
        "" => Err(invalid_api_input("model", "missing_model", None, None)),
        "." | ".." => Err(invalid_api_input(
            "model",
            "unsupported_value",
            None,
            Some(model.into()),
        )),
        _ => Ok(()),
    }
}

fn invalid_model_field(path: impl Into<String>, expected: &str) -> ApiError {
    ApiError::InvalidResponse {
        path: path.into(),
        expected: expected.into(),
        actual: "invalid".into(),
    }
}
