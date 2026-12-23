//! External System One clients own the question schema. Only multipart requests
//! need conversion. Plain JSON must reach the signer byte for byte.
use crate::{inference::protocol::json_bytes, ApiError};
use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::{header, Request};
use serde_json::{json, Value};
use std::collections::HashMap;

pub(super) async fn parse(request: &Request) -> Result<(String, Vec<u8>), ApiError> {
    let unsupported = || invalid("an uncompressed System One request");
    let headers = request.headers();
    for value in headers.get_all(header::CONTENT_ENCODING) {
        let encoding = value.to_str().map_err(|_| unsupported())?.trim();
        if !encoding.is_empty() && !encoding.eq_ignore_ascii_case("identity") {
            return Err(unsupported());
        }
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(unsupported)?;
    let media = content_type.split(';').next().unwrap_or_default().trim();
    let body = request
        .body()
        .and_then(reqwest::Body::as_bytes)
        .ok_or_else(unsupported)?;
    let (value, wire) = if media.eq_ignore_ascii_case("application/json") {
        let value = serde_json::from_slice(json_bytes(body))
            .map_err(|_| invalid("a JSON System One request with a non-empty model"))?;
        (value, body.to_vec())
    } else if media.eq_ignore_ascii_case("multipart/form-data") {
        let value = inline_assets(content_type, body.to_vec()).await?;
        let wire = serde_json::to_vec(&value).map_err(|_| invalid_form())?;
        (value, wire)
    } else {
        return Err(unsupported());
    };
    let model = value
        .get("model")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::InvalidInput {
            field: "model".into(),
            reason: "missing_model".into(),
            expected: Some("a non-empty model ID".into()),
            actual: None,
        })?;
    if value.get("stream").is_some() {
        return Err(invalid("System One does not support streaming"));
    }
    Ok((model.to_owned(), wire))
}

fn invalid(expected: &str) -> ApiError {
    ApiError::InvalidInput {
        field: "systemone".into(),
        reason: "unsupported_value".into(),
        expected: Some(expected.into()),
        actual: None,
    }
}

fn invalid_form() -> ApiError {
    invalid("a TypeSafe System One request with PNG or JPEG images")
}

async fn inline_assets(content_type: &str, body: Vec<u8>) -> Result<Value, ApiError> {
    let boundary = multer::parse_boundary(content_type).map_err(|_| invalid_form())?;
    let chunks =
        futures_util::stream::once(std::future::ready(Ok::<_, std::convert::Infallible>(body)));
    let mut form = multer::Multipart::new(chunks, boundary);
    let mut request: Option<Value> = None;
    let mut files = HashMap::new();
    while let Some(field) = form.next_field().await.map_err(|_| invalid_form())? {
        let Some(name) = field.name().map(str::to_owned) else {
            continue;
        };
        if name == "request" {
            if request.is_some() || field.file_name().is_some() {
                return Err(invalid_form());
            }
            let bytes = field.bytes().await.map_err(|_| invalid_form())?;
            request = Some(serde_json::from_slice(json_bytes(&bytes)).map_err(|_| invalid_form())?);
            continue;
        }
        // Only referenced parts must be unique image files. Keep a marker for
        // ambiguous or non-image parts even when they precede the JSON request.
        let format = match field.content_type().map(|t| t.essence_str()) {
            Some("image/png") => Some("png"),
            Some("image/jpeg") => Some("jpeg"),
            _ => None,
        };
        let image = match format {
            Some(format) if field.file_name().is_some() && !files.contains_key(&name) => {
                Some((format, field.bytes().await.map_err(|_| invalid_form())?))
            }
            _ => None,
        };
        files.insert(name, image);
    }
    let mut request = request.ok_or_else(invalid_form)?;
    let assets = request
        .get_mut("assets")
        .and_then(Value::as_object_mut)
        .ok_or_else(invalid_form)?;
    for image in assets.values_mut() {
        let part = image
            .get("part")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(invalid_form)?;
        let (format, bytes) = files
            .get(part)
            .and_then(Option::as_ref)
            .ok_or_else(invalid_form)?;
        *image = json!({"type": "image", "format": format, "data_base64": STANDARD.encode(bytes)});
    }
    Ok(request)
}
