//! Bind the requested endpoint and a reply key to a prepared E2EE request.
use super::chat::encrypt_request;
use super::*;

/// Prepare a Chat request with an explicit model-key mode. Ephemeral keys require v4.
pub fn prepare_e2ee_chat_request_with_key_mode(
    request: reqwest::Request,
    model: &E2eeModelKey,
    version: E2eeVersion,
    key_mode: Option<crate::ModelKeyMode>,
) -> Result<PreparedE2eeChatRequest, InferenceError> {
    let decoded = decode_request(&request)?;
    prepare_decoded_request(
        request,
        &decoded,
        model,
        version,
        "/v1/chat/completions",
        key_mode,
    )
}

/// Prepare one full-body v4 request for a supported model endpoint.
pub fn prepare_e2ee_v4_request(
    request: reqwest::Request,
    model: &E2eeModelKey,
    endpoint_path: Option<&str>,
) -> Result<PreparedE2eeChatRequest, InferenceError> {
    prepare_e2ee_v4_request_with_key_mode(request, model, endpoint_path, None)
}

/// Prepare a v4 JSON request. Ephemeral mode is limited to Gateway Chat Completions.
pub fn prepare_e2ee_v4_request_with_key_mode(
    request: reqwest::Request,
    model: &E2eeModelKey,
    endpoint_path: Option<&str>,
    key_mode: Option<crate::ModelKeyMode>,
) -> Result<PreparedE2eeChatRequest, InferenceError> {
    let resolved = v4::resolve_endpoint_path(endpoint_path.unwrap_or(request.url().path()))?;
    let decoded = decode_request(&request)?;
    prepare_decoded_request(
        request,
        &decoded,
        model,
        E2eeVersion::V4,
        resolved,
        key_mode,
    )
}

// Retries share only the original input. Every attempt gets fresh encryption
// material and uses the key selected for that attempt.
pub(crate) fn prepare_decoded_request(
    request: reqwest::Request,
    decoded: &Value,
    model: &E2eeModelKey,
    version: E2eeVersion,
    resolved: &'static str,
    key_mode: Option<crate::ModelKeyMode>,
) -> Result<PreparedE2eeChatRequest, InferenceError> {
    if version == E2eeVersion::V3 {
        if key_mode.is_some() || resolved != "/v1/chat/completions" {
            return Err(crate::utils::errors::input(
                "key_mode",
                "v3 requires Chat with the default model key",
            )
            .into());
        }
        return prepare_e2ee_v3_chat_request(request, decoded.clone(), model);
    }

    let mut canonical_model = model.clone();
    if key_mode.is_some() {
        if resolved != "/v1/chat/completions" {
            return Err(ApiError::InvalidInput {
                field: "endpoint_path".into(),
                reason: "ephemeral mode requires Chat Completions through the Gateway".into(),
                expected: Some("/v1/chat/completions".into()),
                actual: Some(resolved.into()),
            }
            .into());
        }

        let (_, public) = canonical_reply_key(model.signing_algo, &model.public_key)?;
        canonical_model.public_key = hex::encode(if model.signing_algo == SigningAlgo::Ecdsa {
            &public[1..]
        } else {
            &public
        });
    }

    let mut prepared = v4::prepare_decoded_v4(request, decoded, &canonical_model, resolved)?;
    if key_mode.is_some() {
        prepared.request.headers_mut().insert(
            "x-key-mode",
            reqwest::header::HeaderValue::from_static("ephemeral"),
        );
    }

    Ok(prepared)
}

/// Encrypted request and a private response key. Caller must authenticate the model key first.
pub struct PreparedE2eeChatRequest {
    pub request: reqwest::Request,
    pub(crate) ctx: ResponseContext,
}

impl PreparedE2eeChatRequest {
    pub fn decrypt_json(&self, bytes: &[u8]) -> Result<Value, InferenceError> {
        let (value, _) = self.ctx.decrypt_json(bytes)?;
        Ok(value)
    }
}

impl ResponseContext {
    pub(crate) fn decrypt_json(
        &self,
        bytes: &[u8],
    ) -> Result<(Value, Option<bytes::Bytes>), InferenceError> {
        let mut value: Value =
            serde_json::from_slice(json_bytes(bytes)).map_err(|_| invalid_response())?;
        if !value.is_object() {
            return Err(invalid_response().into());
        }
        if let Some(ctx) = &self.v4 {
            let (inner, raw) = v4::decrypt_response_json(&value, ctx)?;
            return Ok((inner, Some(raw)));
        }
        decrypt_response(&mut value, &self.key, false)?;
        Ok((value, None))
    }
}

pub(crate) fn remove_e2ee_headers(headers: &mut reqwest::header::HeaderMap) {
    headers.remove("x-key-mode");
    for name in [
        "x-signing-algo",
        "x-client-pub-key",
        "x-model-pub-key",
        "x-encryption-version",
        "x-encrypt-all-fields",
    ] {
        headers.remove(name);
    }
}

pub fn prepare_e2ee_chat_request_with_version(
    request: reqwest::Request,
    model: &E2eeModelKey,
    version: E2eeVersion,
) -> Result<PreparedE2eeChatRequest, InferenceError> {
    prepare_e2ee_chat_request_with_key_mode(request, model, version, None)
}

/// Prepare a Chat request using the default E2EE version.
pub fn prepare_e2ee_chat_request(
    request: reqwest::Request,
    model: &E2eeModelKey,
) -> Result<PreparedE2eeChatRequest, InferenceError> {
    prepare_e2ee_chat_request_with_version(request, model, E2eeVersion::default())
}

fn prepare_e2ee_v3_chat_request(
    mut request: reqwest::Request,
    mut value: Value,
    model: &E2eeModelKey,
) -> Result<PreparedE2eeChatRequest, InferenceError> {
    let (key, public) = ResponseKey::generate(model.signing_algo);
    let aad = request_aad(model.signing_algo, &public)?;
    encrypt_request(&mut value, model, &aad)?;
    let headers = request.headers_mut();
    remove_body_headers(headers);
    remove_e2ee_headers(headers);
    for (name, value) in [
        ("content-type", "application/json".into()),
        ("x-signing-algo", model.signing_algo.to_string()),
        ("x-client-pub-key", public),
        ("x-model-pub-key", model.public_key.clone()),
        ("x-no-aliasing", "true".into()),
        ("x-encrypt-all-fields", "true".into()),
    ] {
        headers.insert(
            reqwest::header::HeaderName::from_static(name),
            value.parse().map_err(|_| invalid())?,
        );
    }
    headers.insert(
        "x-encryption-version",
        reqwest::header::HeaderValue::from_static("3"),
    );
    *request.body_mut() = Some(value.to_string().into());
    Ok(PreparedE2eeChatRequest {
        request,
        ctx: ResponseContext { key, v4: None },
    })
}

impl PreparedE2eeChatRequest {
    /// Decrypt SSE under consumer backpressure. This helper performs no attestation
    /// or receipt verification; retain the original wire bytes separately.
    pub fn decrypt_sse(self, mut source: crate::ByteStream) -> crate::ByteStream {
        use futures_util::StreamExt;
        Box::pin(async_stream::try_stream! {
            use crate::transport::sse::{OpenAiMode, OpenAiSseStream, SseDecoder};
            let mut decoder = SseDecoder::default();
            let mut events = OpenAiSseStream::new(OpenAiMode::DecryptOnly);
            while let Some(chunk) = source.next().await {
                let chunk = chunk?;
                for record in decoder.push(&chunk, false) {
                    if let Some(out) = events.transform(record, Some(&self.ctx))? {
                        yield out;
                    }
                }
                if !events.is_terminal() {
                    decoder.validate_pending()?;
                }
            }
            for record in decoder.push(&[], true) {
                if let Some(out) = events.transform(record, Some(&self.ctx))? {
                    yield out;
                }
            }
            let is_v4 = self.ctx.v4.is_some();
            events.finish_decrypt(is_v4)?;
            if is_v4 && events.is_terminal() {
                yield bytes::Bytes::from_static(b"data: [DONE]\n\n");
            }
        })
    }
}
