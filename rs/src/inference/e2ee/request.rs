//! Bind the requested endpoint and a reply key to a prepared E2EE request.
use super::chat::encrypt_request;
use super::*;

/// Prepare a Chat request with an explicit model-key mode. Ephemeral keys require v4.
pub fn prepare_e2ee_chat_request_with_key_mode(
    request: reqwest::Request,
    model: &ModelKey,
    version: E2eeVersion,
    key_mode: Option<crate::ModelKeyMode>,
) -> Result<PreparedE2eeRequest, InferenceError> {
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
    model: &ModelKey,
    endpoint_path: Option<&str>,
) -> Result<PreparedE2eeRequest, InferenceError> {
    prepare_e2ee_v4_request_with_key_mode(request, model, endpoint_path, None)
}

/// Prepare a v4 JSON request. Classical ephemeral mode requires Gateway Chat Completions.
pub fn prepare_e2ee_v4_request_with_key_mode(
    request: reqwest::Request,
    model: &ModelKey,
    endpoint_path: Option<&str>,
    key_mode: Option<crate::ModelKeyMode>,
) -> Result<PreparedE2eeRequest, InferenceError> {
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
    model: &ModelKey,
    version: E2eeVersion,
    resolved: &'static str,
    key_mode: Option<crate::ModelKeyMode>,
) -> Result<PreparedE2eeRequest, InferenceError> {
    let ephemeral = model.resolve_mode(key_mode)? == Some(crate::ModelKeyMode::Ephemeral);
    if model.signing_algo.pq_profile().is_some() {
        if version != E2eeVersion::V4
            || resolved == "/v1/completions"
            || request.url().query().is_some()
        {
            return Err(
                crate::utils::errors::input("endpoint_path", "unsupported ML-DSA request").into(),
            );
        }
        let (request, cipher) = model.pq_keys()?.prepare_at(request, resolved, decoded)?;
        return Ok(PreparedE2eeRequest {
            request,
            ctx: ResponseContext::V4(Box::new(cipher)),
        });
    }
    if version == E2eeVersion::V3 {
        if ephemeral || resolved != "/v1/chat/completions" {
            return Err(crate::utils::errors::input(
                "key_mode",
                "v3 requires Chat with the default model key",
            )
            .into());
        }
        return prepare_e2ee_v3_chat_request(request, decoded.clone(), model);
    }

    let mut canonical_model = model.clone();
    if ephemeral {
        if resolved != "/v1/chat/completions" {
            return Err(ApiError::InvalidInput {
                field: "endpoint_path".into(),
                reason: "ephemeral mode requires Chat Completions through the Gateway".into(),
                expected: Some("/v1/chat/completions".into()),
                actual: Some(resolved.into()),
            }
            .into());
        }

        canonical_model = canonical_model.canonical()?;
    }

    let mut prepared = v4::prepare_decoded_v4(request, decoded, &canonical_model, resolved)?;
    if ephemeral {
        prepared.request.headers_mut().insert(
            "x-key-mode",
            reqwest::header::HeaderValue::from_static("ephemeral"),
        );
    }

    Ok(prepared)
}

/// Encrypted request and a private response key. Caller must authenticate the model key first.
pub struct PreparedE2eeRequest {
    pub request: reqwest::Request,
    pub(crate) ctx: ResponseContext,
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
        match self {
            Self::V4(cipher) => {
                let (inner, raw) = v4::decrypt_response_json(&value, cipher.as_ref())?;
                if cipher.is_pq() {
                    crate::pq::e2ee_v4::validate_response_id(&inner["id"])?;
                }
                Ok((inner, Some(raw)))
            }
            Self::V3(key) => {
                decrypt_response(&mut value, key, false)?;
                Ok((value, None))
            }
        }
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
    model: &ModelKey,
    version: E2eeVersion,
) -> Result<PreparedE2eeRequest, InferenceError> {
    prepare_e2ee_chat_request_with_key_mode(request, model, version, None)
}

/// Prepare a Chat request using the default E2EE version.
pub fn prepare_e2ee_chat_request(
    request: reqwest::Request,
    model: &ModelKey,
) -> Result<PreparedE2eeRequest, InferenceError> {
    prepare_e2ee_chat_request_with_version(request, model, E2eeVersion::default())
}

fn prepare_e2ee_v3_chat_request(
    mut request: reqwest::Request,
    mut value: Value,
    model: &ModelKey,
) -> Result<PreparedE2eeRequest, InferenceError> {
    let (key, public) = ResponseKey::generate(model.signing_algo)?;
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
    Ok(PreparedE2eeRequest {
        request,
        ctx: ResponseContext::V3(key),
    })
}

impl PreparedE2eeRequest {
    /// Retain the canonical endpoint and request nonce for offline ML-DSA receipt verification.
    pub fn response_context(&self) -> Option<(&'static str, [u8; 16])> {
        self.ctx.v4().map(|ctx| ctx.response_context())
    }

    pub fn decrypt_json(&self, bytes: &[u8]) -> Result<Value, InferenceError> {
        if self.ctx.v4().is_some_and(|cipher| cipher.is_pq()) {
            crate::pq::e2ee_v4::check_response_size(bytes.len())?;
        }
        let (value, _) = self.ctx.decrypt_json(bytes)?;
        Ok(value)
    }

    /// Decrypt SSE under consumer backpressure. Retain the original wire bytes
    /// separately for receipt verification.
    pub fn decrypt_sse(self, mut source: crate::ByteStream) -> crate::ByteStream {
        use futures_util::StreamExt;
        if self.ctx.v4().is_some_and(|cipher| cipher.is_pq()) {
            source = crate::pq::e2ee_v4::bounded_response(source);
        }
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
            let is_v4 = self.ctx.v4().is_some();
            events.finish_decrypt(is_v4)?;
            if is_v4 && events.is_terminal() {
                yield bytes::Bytes::from_static(b"data: [DONE]\n\n");
            }
        })
    }
}
