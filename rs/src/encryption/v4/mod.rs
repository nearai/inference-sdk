//! E2EE v4 whole-body authenticated envelope, Padme framing, and SSE verification.

mod frames;
pub(crate) mod pq;
pub(crate) use frames::encode_request_frame;
use frames::*;
use std::time::{SystemTime, UNIX_EPOCH};

use rand::{rngs::OsRng, RngCore};
use serde_json::{Map, Value};

use crate::{
    encryption::{
        canonical_reply_key, decrypt_symmetric, derive_hkdf_sha256,
        encrypt_bytes_with_aad_and_shared_secret, invalid, remove_body_headers,
        remove_e2ee_headers, PreparedE2eeRequest, ResponseContext, ResponseKey,
    },
    utils::decode_hex,
    ApiError, InferenceError, ModelKey, SigningAlgo, VerificationError,
};

pub const E2EE_V4_REQUEST_DOMAIN: &[u8] = b"nearai-e2ee-request-v4";
pub const E2EE_V4_RESPONSE_KEY_DOMAIN: &[u8] = b"nearai-e2ee-response-key-v4";
pub const E2EE_V4_RESPONSE_DOMAIN: &[u8] = b"nearai-e2ee-response-v4";
const RESPONSE_SALT_LEN: usize = 16;
const AUTH_TAG_LEN: usize = 16;

pub(crate) const FRAME_KIND_RESPONSE: u8 = 1;
pub(crate) const FRAME_KIND_STREAM_EVENT: u8 = 2;
pub(crate) const FRAME_KIND_STREAM_END: u8 = 3;
pub(crate) const FRAME_KIND_STREAM_ABORT: u8 = 4;

const ALLOWED_OUTER_METADATA_KEYS: &[&str] =
    &["id", "object", "created", "model", "service_tier", "usage"];

fn validate_v4_outer_envelope(
    obj: &Map<String, Value>,
    allowed_ciphertext_keys: &[&str],
) -> Result<(), VerificationError> {
    for (key, val) in obj {
        if allowed_ciphertext_keys.contains(&key.as_str()) {
            continue;
        }
        if !ALLOWED_OUTER_METADATA_KEYS.contains(&key.as_str()) {
            return Err(decryption_failed("forbidden or unknown outer field"));
        }
        if val.is_null() {
            continue;
        }
        match key.as_str() {
            "id" => {
                if val.as_str().is_none_or(str::is_empty) {
                    return Err(decryption_failed("invalid outer id"));
                }
            }
            "object" | "model" | "service_tier" => {
                if !val.is_string() {
                    return Err(decryption_failed("invalid outer metadata string"));
                }
            }
            "created" => {
                if !(val.is_i64() || val.is_u64()) {
                    return Err(decryption_failed("invalid outer created timestamp"));
                }
            }
            "usage" => {
                if !val.is_object() {
                    return Err(decryption_failed("invalid outer usage object"));
                }
            }
            _ => return Err(decryption_failed("unknown outer field")),
        }
    }
    Ok(())
}

pub const E2EE_V4_SUPPORTED_ENDPOINTS: &[&str] = &[
    "/v1/chat/completions",
    "/v1/completions",
    "/v1/embeddings",
    "/v1/images/generations",
];

pub(crate) fn supports_pq(path: &str) -> bool {
    E2EE_V4_SUPPORTED_ENDPOINTS.contains(&path) && path != "/v1/completions"
}

pub(crate) fn supports_stream(endpoint_path: &str) -> bool {
    matches!(endpoint_path, "/v1/chat/completions" | "/v1/completions")
}
fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub(crate) struct V4DecryptContext {
    pub(crate) algo: SigningAlgo,
    pub(crate) reply_public: String,
    pub(crate) request_nonce: [u8; 16],
    pub(crate) request_shared_secret: [u8; 32],
    pub(crate) endpoint_path: &'static str,
    pub(crate) outer_stream: bool,
}
pub(crate) fn build_request_aad(
    algo: SigningAlgo,
    reply_public: &str,
    endpoint_path: &str,
    outer_model: &str,
    outer_stream: bool,
) -> Result<Vec<u8>, VerificationError> {
    let (suite, canonical) = canonical_reply_key(algo, reply_public)?;
    Ok(request_aad(
        suite,
        &canonical,
        endpoint_path,
        outer_model,
        outer_stream,
    ))
}

pub(crate) fn request_aad(
    suite: u8,
    canonical: &[u8],
    endpoint_path: &str,
    outer_model: &str,
    outer_stream: bool,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        E2EE_V4_REQUEST_DOMAIN.len()
            + 1
            + canonical.len()
            + 1
            + endpoint_path.len()
            + 1
            + outer_model.len()
            + 2,
    );
    aad.extend_from_slice(E2EE_V4_REQUEST_DOMAIN);
    aad.push(suite);
    aad.extend_from_slice(canonical);
    aad.push(0);
    aad.extend_from_slice(endpoint_path.as_bytes());
    aad.push(0);
    aad.extend_from_slice(outer_model.as_bytes());
    aad.push(0);
    aad.push(u8::from(outer_stream));
    aad
}

pub(crate) fn derive_response_key(
    shared_secret: &[u8; 32],
    response_salt: &[u8; 16],
    algo: SigningAlgo,
    reply_public: &str,
    request_nonce: &[u8; 16],
) -> Result<[u8; 32], VerificationError> {
    let (suite, canonical) = canonical_reply_key(algo, reply_public)?;
    let mut info =
        Vec::with_capacity(E2EE_V4_RESPONSE_KEY_DOMAIN.len() + 1 + canonical.len() + 1 + 16);
    info.extend_from_slice(E2EE_V4_RESPONSE_KEY_DOMAIN);
    info.push(suite);
    info.extend_from_slice(&canonical);
    info.push(0);
    info.extend_from_slice(request_nonce);
    derive_hkdf_sha256(shared_secret, Some(response_salt), &info)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_response_aad(
    algo: SigningAlgo,
    reply_public: &str,
    request_nonce: &[u8; 16],
    response_salt: &[u8; 16],
    endpoint_path: &str,
    outer_stream: bool,
    frame_kind: u8,
    chunk_seq: u64,
    is_final: bool,
) -> Result<Vec<u8>, VerificationError> {
    let (suite, canonical) = canonical_reply_key(algo, reply_public)?;
    Ok(response_aad(
        suite,
        &canonical,
        request_nonce,
        response_salt,
        endpoint_path,
        outer_stream,
        frame_kind,
        chunk_seq,
        is_final,
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn response_aad(
    suite: u8,
    canonical: &[u8],
    request_nonce: &[u8; 16],
    response_salt: &[u8; 16],
    endpoint_path: &str,
    outer_stream: bool,
    frame_kind: u8,
    chunk_seq: u64,
    is_final: bool,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        E2EE_V4_RESPONSE_DOMAIN.len()
            + 1
            + canonical.len()
            + 1
            + 16
            + 1
            + 16
            + 1
            + endpoint_path.len()
            + 5
            + 8
            + 1,
    );
    aad.extend_from_slice(E2EE_V4_RESPONSE_DOMAIN);
    aad.push(suite);
    aad.extend_from_slice(canonical);
    aad.push(0);
    aad.extend_from_slice(request_nonce);
    aad.push(0);
    aad.extend_from_slice(response_salt);
    aad.push(0);
    aad.extend_from_slice(endpoint_path.as_bytes());
    aad.extend_from_slice(&[0, u8::from(outer_stream), 0, frame_kind, 0]);
    aad.extend_from_slice(&chunk_seq.to_be_bytes());
    aad.push(u8::from(is_final));
    aad
}

pub(crate) fn resolve_endpoint_path(path: &str) -> Result<&'static str, ApiError> {
    for &supported in E2EE_V4_SUPPORTED_ENDPOINTS {
        if path == supported || path.ends_with(supported) {
            return Ok(supported);
        }
    }
    Err(ApiError::InvalidInput {
        field: "endpoint_path".into(),
        reason: "unsupported E2EE v4 endpoint path".into(),
        expected: Some(E2EE_V4_SUPPORTED_ENDPOINTS.join(", ")),
        actual: Some(path.into()),
    })
}

pub(super) fn prepare_decoded_v4(
    mut request: reqwest::Request,
    value: &Value,
    model: &ModelKey,
    resolved_path: &'static str,
) -> Result<PreparedE2eeRequest, InferenceError> {
    let raw_bytes = crate::inference::protocol::request_json(&request)?;
    let outer_model = value
        .get("model")
        .and_then(Value::as_str)
        .filter(|m| !m.trim().is_empty() && *m != "." && *m != "..")
        .ok_or_else(|| ApiError::InvalidInput {
            field: "model".into(),
            reason: "non-empty string model required".into(),
            expected: None,
            actual: None,
        })?
        .to_owned();
    let allow_stream = supports_stream(resolved_path);
    let outer_stream = if allow_stream {
        match value.get("stream") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(ApiError::InvalidInput {
                    field: "stream".into(),
                    reason: "stream must be a boolean".into(),
                    expected: None,
                    actual: None,
                }
                .into());
            }
        }
    } else {
        false
    };

    let (_, public) = ResponseKey::generate(model.signing_algo)?;
    let mut request_nonce = [0u8; 16];
    OsRng.fill_bytes(&mut request_nonce);
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid())?
        .as_secs();
    let frame = encode_request_frame(now_secs, &request_nonce, raw_bytes)?;
    let aad = build_request_aad(
        model.signing_algo,
        &public,
        resolved_path,
        &outer_model,
        outer_stream,
    )?;
    let (encrypted_request, request_shared_secret) =
        encrypt_bytes_with_aad_and_shared_secret(&frame, model, &aad)?;

    let mut outer = Map::new();
    outer.insert("model".into(), Value::String(outer_model));
    if allow_stream {
        outer.insert("stream".into(), Value::Bool(outer_stream));
    }
    outer.insert("encrypted_request".into(), Value::String(encrypted_request));

    let headers = request.headers_mut();
    remove_body_headers(headers);
    remove_e2ee_headers(headers);
    for (name, val) in [
        ("content-type", "application/json".to_owned()),
        ("x-signing-algo", model.signing_algo.to_string()),
        ("x-client-pub-key", public.clone()),
        ("x-model-pub-key", model.public_key.clone()),
        ("x-no-aliasing", "true".to_owned()),
        ("x-encryption-version", "4".to_owned()),
    ] {
        headers.insert(
            reqwest::header::HeaderName::from_static(name),
            val.parse().map_err(|_| invalid())?,
        );
    }
    *request.body_mut() = Some(Value::Object(outer).to_string().into());
    Ok(PreparedE2eeRequest {
        request,
        ctx: ResponseContext::V4(Box::new(V4DecryptContext {
            algo: model.signing_algo,
            reply_public: public,
            request_nonce,
            request_shared_secret,
            endpoint_path: resolved_path,
            outer_stream,
        })),
    })
}

// The authenticated representation belongs to byte consumers. Keep the parsed
// fields for validation and typed calls without serializing them back to JSON.
struct Payload {
    fields: Map<String, Value>,
    raw: bytes::Bytes,
    salt: [u8; 16],
}

pub(crate) trait ResponseCipher {
    fn is_pq(&self) -> bool {
        false
    }
    fn response_context(&self) -> (&'static str, [u8; 16]);
    fn streaming(&self) -> bool;
    fn open_frame(
        &self,
        blob: &[u8],
        response_salt: [u8; 16],
        frame_kind: u8,
        chunk_seq: u64,
        is_final: bool,
    ) -> Result<Vec<u8>, VerificationError>;
}

impl ResponseCipher for V4DecryptContext {
    fn response_context(&self) -> (&'static str, [u8; 16]) {
        (self.endpoint_path, self.request_nonce)
    }

    fn streaming(&self) -> bool {
        self.outer_stream
    }

    fn open_frame(
        &self,
        blob: &[u8],
        response_salt: [u8; 16],
        frame_kind: u8,
        chunk_seq: u64,
        is_final: bool,
    ) -> Result<Vec<u8>, VerificationError> {
        let nonce_len = super::nonce_len(self.algo)?;
        let header_len = RESPONSE_SALT_LEN + nonce_len;
        if blob.len() < header_len + AUTH_TAG_LEN {
            return Err(decryption_failed("ciphertext too short"));
        }
        let response_key = derive_response_key(
            &self.request_shared_secret,
            &response_salt,
            self.algo,
            &self.reply_public,
            &self.request_nonce,
        )?;
        let aad = build_response_aad(
            self.algo,
            &self.reply_public,
            &self.request_nonce,
            &response_salt,
            self.endpoint_path,
            self.outer_stream,
            frame_kind,
            chunk_seq,
            is_final,
        )?;
        decrypt_symmetric(
            self.algo,
            &response_key,
            &blob[RESPONSE_SALT_LEN..header_len],
            &blob[header_len..],
            &aad,
        )
    }
}

fn decrypt_payload(
    ciphertext: &str,
    v4: &dyn ResponseCipher,
    frame_kind: u8,
    chunk_seq: u64,
    is_final: bool,
    expected_salt: Option<&[u8; 16]>,
) -> Result<Payload, VerificationError> {
    if ciphertext.is_empty() {
        return Err(decryption_failed("empty ciphertext"));
    }
    let blob = decode_hex(ciphertext).map_err(|_| decryption_failed("invalid ciphertext hex"))?;
    if blob.len() < RESPONSE_SALT_LEN + AUTH_TAG_LEN {
        return Err(decryption_failed("ciphertext too short"));
    }
    let response_salt: [u8; 16] = blob[..RESPONSE_SALT_LEN].try_into().unwrap();
    if let Some(expected) = expected_salt {
        if !ct_eq_16(&response_salt, expected) {
            return Err(decryption_failed("response_salt mismatch"));
        }
    }
    let frame = v4.open_frame(&blob, response_salt, frame_kind, chunk_seq, is_final)?;
    let frame = bytes::Bytes::from(frame);
    let raw = frame.slice_ref(crate::inference::protocol::json_bytes(
        decode_response_frame(&frame)?,
    ));
    let Value::Object(fields) =
        serde_json::from_slice(&raw).map_err(|_| decryption_failed("invalid decrypted JSON"))?
    else {
        return Err(decryption_failed("expected JSON object payload"));
    };
    Ok(Payload {
        fields,
        raw,
        salt: response_salt,
    })
}

pub(crate) fn decrypt_response_json(
    value: &Value,
    v4: &dyn ResponseCipher,
) -> Result<(Value, bytes::Bytes), VerificationError> {
    if v4.streaming() {
        return Err(decryption_failed("streaming request cannot decode JSON"));
    }
    let Some(obj) = value.as_object() else {
        return Err(decryption_failed("expected response json object"));
    };
    validate_v4_outer_envelope(obj, &["encrypted_response"])?;
    let Some(ct) = obj
        .get("encrypted_response")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Err(decryption_failed("missing encrypted_response"));
    };
    let Payload {
        fields: inner, raw, ..
    } = decrypt_payload(ct, v4, FRAME_KIND_RESPONSE, 0, true, None)?;
    if let Some(outer_id) = obj.get("id").and_then(Value::as_str) {
        if inner.get("id").and_then(Value::as_str) != Some(outer_id) {
            return Err(decryption_failed("outer id does not match inner id"));
        }
    }
    Ok((Value::Object(inner), raw))
}

#[derive(Default)]
pub(crate) struct V4SseState {
    chunk_seq: u64,
    pinned_salt: Option<[u8; 16]>,
    stream_id: Option<String>,
    end_seen: bool,
    done_seen: bool,
}

impl V4SseState {
    pub(crate) fn on_done(&mut self) -> Result<(), InferenceError> {
        if !self.end_seen {
            return Err(decryption_failed("stream ended without encrypted_end").into());
        }
        self.done_seen = true;
        Ok(())
    }

    pub(crate) fn finish(&self) -> Result<(), InferenceError> {
        if !self.end_seen || !self.done_seen {
            return Err(decryption_failed("stream ended without encrypted_end and [DONE]").into());
        }
        Ok(())
    }

    /// Return the authenticated event. The end frame is verified and hidden.
    pub(crate) fn transform_event(
        &mut self,
        mut body: Value,
        v4: &dyn ResponseCipher,
    ) -> Result<Option<(Value, bytes::Bytes)>, InferenceError> {
        if !v4.streaming() {
            return Err(decryption_failed("non-streaming request cannot decode SSE").into());
        }
        let Some(obj) = body.as_object_mut() else {
            return Err(decryption_failed("expected sse json object").into());
        };
        if v4.is_pq() {
            pq::remove_placeholder_id(obj);
        }
        validate_v4_outer_envelope(
            obj,
            &["encrypted_event", "encrypted_end", "encrypted_abort"],
        )?;
        let (kind, ciphertext, field) = match (
            obj.get("encrypted_event"),
            obj.get("encrypted_end"),
            obj.get("encrypted_abort"),
        ) {
            (Some(value), None, None) => (FRAME_KIND_STREAM_EVENT, value, "encrypted_event"),
            (None, Some(value), None) => (FRAME_KIND_STREAM_END, value, "encrypted_end"),
            (None, None, Some(value)) => (FRAME_KIND_STREAM_ABORT, value, "encrypted_abort"),
            _ => {
                return Err(
                    decryption_failed("expected exactly one v4 sse ciphertext field").into(),
                )
            }
        };
        if self.end_seen {
            return Err(decryption_failed("unexpected chunk after encrypted_end").into());
        }
        let ct = ciphertext
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| decryption_failed(&format!("{field} must be non-empty string")))?;
        let Payload {
            fields: mut payload,
            mut raw,
            salt,
        } = decrypt_payload(
            ct,
            v4,
            kind,
            self.chunk_seq,
            kind != FRAME_KIND_STREAM_EVENT,
            self.pinned_salt.as_ref(),
        )?;
        self.pinned_salt.get_or_insert(salt);
        let outer_id = obj.get("id").and_then(Value::as_str);

        if kind == FRAME_KIND_STREAM_EVENT {
            if v4.is_pq() {
                if pq::remove_placeholder_id(&mut payload) {
                    // The typed and byte streams must expose the same event.
                    raw = serde_json::to_vec(&payload).expect("JSON object").into();
                } else if let Some(id) = payload.get("id") {
                    pq::validate_response_id(id)?;
                }
            }
            self.check_event_id(payload.get("id"), outer_id)?;
            self.chunk_seq += 1;
            return Ok(Some((Value::Object(payload), raw)));
        }

        self.check_terminal_frame(kind, &payload, outer_id)?;
        if kind == FRAME_KIND_STREAM_END {
            self.end_seen = true;
            return Ok(None);
        }

        let Some(error) = payload.get("error").and_then(Value::as_object) else {
            return Err(decryption_failed("invalid encrypted_abort error payload").into());
        };
        Err(parse_stream_abort(error)?.into())
    }

    fn check_event_id(
        &mut self,
        inner: Option<&Value>,
        outer: Option<&str>,
    ) -> Result<(), VerificationError> {
        let id = match inner {
            None | Some(Value::Null) => None,
            Some(Value::String(id)) if !id.is_empty() => Some(id.as_str()),
            _ => return Err(decryption_failed("invalid inner stream id")),
        };
        if let (Some(known), Some(id)) = (self.stream_id.as_deref(), id) {
            if known != id {
                return Err(decryption_failed("inconsistent inner stream id"));
            }
        }
        if outer.is_some() && outer != id {
            return Err(decryption_failed("outer id does not match inner id"));
        }
        if self.stream_id.is_none() {
            self.stream_id = id.map(str::to_owned);
        }
        Ok(())
    }

    fn check_terminal_frame(
        &self,
        kind: u8,
        payload: &Map<String, Value>,
        outer_id: Option<&str>,
    ) -> Result<(), VerificationError> {
        // A terminal frame contains the chunk count and, on abort, a provider error.
        let (name, field_count) = if kind == FRAME_KIND_STREAM_END {
            ("end", 1)
        } else {
            ("abort", 2)
        };
        if payload.len() != field_count
            || payload.get("chunk_count").and_then(Value::as_u64) != Some(self.chunk_seq)
        {
            return Err(decryption_failed(&format!(
                "invalid encrypted_{name} chunk_count"
            )));
        }
        if let (Some(outer), Some(known)) = (outer_id, self.stream_id.as_deref()) {
            if outer != known {
                return Err(decryption_failed(&format!(
                    "outer {name} id does not match stream id"
                )));
            }
        }
        Ok(())
    }
}

fn parse_stream_abort(err_obj: &Map<String, Value>) -> Result<ApiError, VerificationError> {
    let provider_message = err_obj
        .get("message")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| decryption_failed("encrypted_abort missing error.message"))?
        .to_owned();
    let provider_error_type = err_obj
        .get("type")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| decryption_failed("encrypted_abort missing error.type"))?
        .to_owned();
    let provider_error_code = match err_obj.get("code") {
        Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) if n.as_i64().is_some() || n.as_u64().is_some() => n.to_string(),
        _ => {
            return Err(decryption_failed(
                "encrypted_abort missing or invalid error.code",
            ))
        }
    };
    Ok(ApiError::StreamAborted {
        provider_error_type,
        provider_error_code,
        provider_message,
    })
}

#[cfg(test)]
mod tests;
