//! Non-streaming image and embedding batches share one receipt.
use super::*;

pub(super) fn validate_options(options: &SendOptions) -> Result<(), ApiError> {
    if options.e2ee
        && (options.e2ee_version != E2eeVersion::V4 || options.uses_ephemeral_model_key())
    {
        return Err(input(
            "e2ee",
            "embeddings and image generation require E2EE v4 with the default model key",
        ));
    }
    Ok(())
}

fn non_blank(value: &Value) -> bool {
    value.as_str().is_some_and(|s| !s.trim().is_empty())
}

fn valid_embedding(item: &Value) -> bool {
    let vector = &item["embedding"];
    non_blank(vector)
        || vector
            .as_array()
            .is_some_and(|values| !values.is_empty() && values.iter().all(Value::is_number))
}

fn valid_image(item: &Value) -> bool {
    non_blank(&item["url"]) || non_blank(&item["b64_json"])
}

pub(super) fn validate_batch(endpoint: Endpoint, value: &Value) -> Result<(), ApiError> {
    let valid = match endpoint {
        Endpoint::Embeddings => valid_embedding,
        Endpoint::Images => valid_image,
        _ => return Err(invalid_result(endpoint)),
    };
    let data = value["data"]
        .as_array()
        .ok_or_else(|| invalid_result(endpoint))?;
    if data.is_empty() || !data.iter().all(valid) {
        return Err(invalid_result(endpoint));
    }
    Ok(())
}

pub(super) fn invalid_result(endpoint: Endpoint) -> ApiError {
    ApiError::InvalidResponse {
        path: endpoint.path().into(),
        expected: "a non-empty list of valid results and a receipt ID".into(),
        actual: "missing or invalid".into(),
    }
}
