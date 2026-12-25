//! JSON request and response handling shared by native inference endpoints.
use crate::{utils::errors::input, ApiError};
use serde_json::Value;

pub(crate) fn invalid_response() -> ApiError {
    ApiError::InvalidResponse {
        path: "completion response ID or SSE lifecycle".into(),
        expected: "a non-empty ID and a complete valid stream".into(),
        actual: "missing or invalid".into(),
    }
}

pub(crate) fn json_bytes(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes)
}

pub(crate) fn request_bytes(request: &reqwest::Request) -> Result<&[u8], ApiError> {
    request
        .body()
        .and_then(reqwest::Body::as_bytes)
        .ok_or_else(|| input("request body", "expected a buffered JSON request"))
}

pub(crate) fn request_json(request: &reqwest::Request) -> Result<&[u8], ApiError> {
    request_bytes(request).map(json_bytes)
}

pub(crate) fn decode_request(request: &reqwest::Request) -> Result<Value, ApiError> {
    if request.method() != reqwest::Method::POST {
        return Err(input("request", "expected a JSON POST"));
    }
    let value: Value = serde_json::from_slice(request_json(request)?)
        .map_err(|_| input("request body", "invalid_json"))?;
    if !value
        .get("model")
        .and_then(Value::as_str)
        .is_some_and(|m| !m.is_empty() && m != "." && m != "..")
    {
        return Err(input("request body", "unsupported_value"));
    }
    Ok(value)
}

pub(crate) fn remove_body_headers(headers: &mut reqwest::header::HeaderMap) {
    for name in [
        "content-length",
        "transfer-encoding",
        "trailer",
        "content-md5",
        "digest",
        "content-digest",
        "repr-digest",
        "content-encoding",
        "etag",
        "last-modified",
    ] {
        headers.remove(name);
    }
}
