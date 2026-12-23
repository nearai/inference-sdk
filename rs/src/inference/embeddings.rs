//! Embeddings return a non-streaming list. Only replies with an ID have a receipt.
use super::*;

pub(super) fn validate_options(options: &InferenceClientOptions) -> Result<(), ApiError> {
    if options.e2ee
        && (options.e2ee_version != E2eeVersion::V4 || options.uses_ephemeral_model_key())
    {
        return Err(input(
            "e2ee",
            "embeddings require E2EE v4 with the default model key",
        ));
    }
    Ok(())
}

pub(super) fn validate_input(body: &Value) -> Result<(), ApiError> {
    if body["stream"] == true {
        return Err(input("stream", "expected non-streaming embeddings"));
    }
    Ok(())
}

pub(super) fn validate_response(response: &InferenceResponse) -> Result<(), ApiError> {
    if !response.has_media_type("application/json") {
        return Err(invalid_response());
    }
    Ok(())
}

pub(super) fn receipt_id(value: &Value) -> Result<Option<&str>, ApiError> {
    if value["data"].as_array().is_none_or(Vec::is_empty) {
        return Err(invalid_response());
    }
    match value.get("id") {
        None => Ok(None),
        Some(Value::String(id)) if !id.is_empty() => Ok(Some(id)),
        _ => Err(invalid_response()),
    }
}

pub(super) fn invalid_response() -> ApiError {
    ApiError::InvalidResponse {
        path: "embeddings".into(),
        expected: "a non-empty JSON embedding list with an optional non-empty ID".into(),
        actual: "missing or invalid".into(),
    }
}
