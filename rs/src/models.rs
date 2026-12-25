use serde::{de::DeserializeOwned, Deserialize, Deserializer};
use serde_json::{Map, Value};

#[derive(Debug, Clone, Deserialize)]
pub struct ModelPricing {
    pub input: f64,
    pub output: f64,
    pub prompt: String,
    pub completion: String,
    pub image: String,
    pub request: String,
    pub input_cache_read: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpcomingModelPricing {
    pub effective_at: String,
    pub pricing: ModelPricing,
    #[serde(rename = "textPricing")]
    pub text_pricing: Option<Map<String, Value>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ModelArchitecture {
    #[serde(rename = "inputModalities")]
    pub input_modalities: Vec<String>,
    #[serde(rename = "outputModalities")]
    pub output_modalities: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ModelTopProvider {
    pub context_length: Option<i64>,
    pub max_completion_tokens: Option<i64>,
    pub is_moderated: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ModelDatacenter {
    pub country_code: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ModelOpenRouter {
    pub slug: String,
}

#[derive(Debug, Clone, Deserialize)]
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

#[derive(Debug, Clone, Deserialize)]
pub struct ModelList {
    pub object: String,
    pub data: Vec<Model>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DecimalPrice {
    pub amount: i64,
    pub scale: i64,
    pub currency: String,
}

// Only the optional cache price permits null. DecimalPrice rejects it.
fn deserialize_price<'de, D: Deserializer<'de>, T: DeserializeOwned>(
    deserializer: D,
) -> Result<T, D::Error> {
    let value = Value::deserialize(deserializer)?;
    if !value.is_object() && !value.is_null() {
        return Err(serde::de::Error::custom("expected a price object"));
    }
    T::deserialize(value).map_err(serde::de::Error::custom)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelCatalogPricing {
    #[serde(deserialize_with = "deserialize_price")]
    pub input_cost_per_token: DecimalPrice,
    #[serde(deserialize_with = "deserialize_price")]
    pub output_cost_per_token: DecimalPrice,
    #[serde(deserialize_with = "deserialize_price")]
    pub cost_per_image: DecimalPrice,
    #[serde(default, deserialize_with = "deserialize_price")]
    pub cache_read_cost_per_token: Option<DecimalPrice>,
    pub text_pricing: Option<Map<String, Value>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpcomingCatalogPricing {
    pub effective_at: String,
    pub pricing: ModelCatalogPricing,
}

#[derive(Debug, Clone, Deserialize)]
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

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelCatalogEntry {
    #[serde(flatten)]
    pub pricing: ModelCatalogPricing,
    pub model_id: String,
    pub upcoming_pricing: Option<UpcomingCatalogPricing>,
    pub metadata: ModelCatalogMetadata,
}

#[derive(Debug, Clone, Deserialize)]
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
