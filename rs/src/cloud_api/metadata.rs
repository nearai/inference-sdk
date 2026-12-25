use super::{get_cloud_api_response, invalid_base_url, CloudApiClient};
use crate::{
    boundaries::cloud_api::decode_wire_response, utils::errors::invalid_api_input, ApiError,
    ApiResource,
};
use serde::Deserialize;

/// Catalog capabilities are untrusted routing metadata, not attestation evidence.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelAttestationCapabilities {
    pub provider_type: String,
    pub attestation_supported: bool,
}

/// Return whether NEAR model attestation reports are expected for a model.
pub fn supports_near_model_attestation(metadata: &ModelAttestationCapabilities) -> bool {
    metadata.provider_type == "vllm" && metadata.attestation_supported
}

impl CloudApiClient {
    #[deprecated(note = "use verify_deployment for automatic attestation routing")]
    pub async fn fetch_model_metadata(
        &self,
        model: &str,
    ) -> Result<ModelAttestationCapabilities, ApiError> {
        self.fetch_model_capabilities(model).await
    }

    pub(crate) async fn fetch_model_capabilities(
        &self,
        model: &str,
    ) -> Result<ModelAttestationCapabilities, ApiError> {
        validate_model_id(model)?;
        let mut url = self.endpoint("model/")?;
        url.path_segments_mut()
            .map_err(|_| invalid_base_url())?
            .pop_if_empty()
            .push(model);
        let resource = ApiResource::ModelMetadata;
        let response = get_cloud_api_response(self, url, resource, None, false, true, None).await?;
        // Only named capabilities can select Gateway-only routing.
        let document: serde_json::Value =
            decode_wire_response(&response.body, resource, "model metadata")?;
        let metadata = document
            .get("metadata")
            .filter(|m| m.is_object())
            .ok_or_else(|| invalid_metadata("an object"))?;
        ModelAttestationCapabilities::deserialize(metadata)
            .map_err(|_| invalid_metadata("model attestation capabilities"))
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

fn invalid_metadata(expected: &str) -> ApiError {
    ApiError::InvalidResponse {
        path: "metadata".into(),
        expected: expected.into(),
        actual: "invalid".into(),
    }
}
