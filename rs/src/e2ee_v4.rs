//! E2EE v4 whole-body authenticated envelope, Padme framing, and SSE verification.

use std::time::{SystemTime, UNIX_EPOCH};

use rand::{rngs::OsRng, RngCore};
use serde_json::{Map, Value};

use crate::{
    e2ee::{
        canonical_reply_key, decrypt_symmetric, derive_hkdf_sha256,
        encrypt_bytes_with_aad_and_shared_secret, invalid, remove_body_headers,
        remove_e2ee_headers, E2eeModelKeys, PreparedE2eeChatRequest, ResponseContext, ResponseKey,
    },
    errors::protocol,
    util::decode_hex,
    ApiError, InferenceError, SigningAlgo, VerificationError,
};

pub const E2EE_V4_REQUEST_DOMAIN: &[u8] = b"nearai-e2ee-request-v4";
pub const E2EE_V4_RESPONSE_KEY_DOMAIN: &[u8] = b"nearai-e2ee-response-key-v4";
pub const E2EE_V4_RESPONSE_DOMAIN: &[u8] = b"nearai-e2ee-response-v4";
pub const E2EE_V4_REQUEST_MIN_PAD_BLOCK: usize = 256;
pub const E2EE_V4_RESPONSE_MIN_PAD_BLOCK: usize = 64;
const REQUEST_FRAME_VERSION: u8 = 4;
const REQUEST_FRAME_HEADER_LEN: usize = 1 + 8 + 16 + 4;
const RESPONSE_FRAME_HEADER_LEN: usize = 4;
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
    "/v1/rerank",
    "/v1/score",
    "/v1/images/generations",
];

pub(crate) fn supports_stream(endpoint_path: &str) -> bool {
    matches!(endpoint_path, "/v1/chat/completions" | "/v1/completions")
}

fn decryption_failed(msg: &str) -> VerificationError {
    protocol("e2ee.decryption_failed", msg)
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

pub(crate) fn padme_len(len: usize) -> usize {
    if len <= 1 {
        return len;
    }
    let e = (usize::BITS - 1 - len.leading_zeros()) as usize;
    let s = (usize::BITS - e.leading_zeros()) as usize;
    let z = e.saturating_sub(s);
    if z == 0 {
        return len;
    }
    let mask = (1usize << z) - 1;
    len.saturating_add(mask) & !mask
}

pub(crate) fn padded_frame_len(unpadded_len: usize, min_block: usize) -> usize {
    let padded = padme_len(unpadded_len).max(min_block);
    padded.next_multiple_of(min_block)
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

pub(crate) fn encode_request_frame(
    client_unix_secs: u64,
    request_nonce: &[u8; 16],
    inner_json: &[u8],
) -> Result<Vec<u8>, VerificationError> {
    let inner_len = u32::try_from(inner_json.len())
        .map_err(|_| decryption_failed("request payload too large"))?;
    let unpadded = REQUEST_FRAME_HEADER_LEN
        .checked_add(inner_json.len())
        .ok_or_else(|| decryption_failed("request payload too large"))?;
    let target = padded_frame_len(unpadded, E2EE_V4_REQUEST_MIN_PAD_BLOCK);
    let mut out = vec![0u8; target];
    out[0] = REQUEST_FRAME_VERSION;
    out[1..9].copy_from_slice(&client_unix_secs.to_be_bytes());
    out[9..25].copy_from_slice(request_nonce);
    out[25..29].copy_from_slice(&inner_len.to_be_bytes());
    out[REQUEST_FRAME_HEADER_LEN..REQUEST_FRAME_HEADER_LEN + inner_json.len()]
        .copy_from_slice(inner_json);
    Ok(out)
}

#[cfg(test)]
pub(crate) fn decode_request_frame(
    frame: &[u8],
) -> Result<(u64, [u8; 16], &[u8]), VerificationError> {
    if frame.len() < REQUEST_FRAME_HEADER_LEN || frame[0] != REQUEST_FRAME_VERSION {
        return Err(decryption_failed("invalid request frame header"));
    }
    let ts = u64::from_be_bytes(frame[1..9].try_into().unwrap());
    let nonce: [u8; 16] = frame[9..25].try_into().unwrap();
    let inner_len = u32::from_be_bytes(frame[25..29].try_into().unwrap()) as usize;
    let end = REQUEST_FRAME_HEADER_LEN
        .checked_add(inner_len)
        .ok_or_else(|| decryption_failed("invalid request frame length"))?;
    if inner_len == 0
        || end > frame.len()
        || frame.len() != padded_frame_len(end, E2EE_V4_REQUEST_MIN_PAD_BLOCK)
    {
        return Err(decryption_failed("invalid request frame bounds"));
    }
    let pad_nonzero = frame[end..].iter().fold(0u8, |acc, &b| acc | b);
    if pad_nonzero != 0 {
        return Err(decryption_failed("non-zero request padding"));
    }
    Ok((ts, nonce, &frame[REQUEST_FRAME_HEADER_LEN..end]))
}

#[cfg(test)]
pub(crate) fn encode_response_frame(inner_json: &[u8]) -> Result<Vec<u8>, VerificationError> {
    let inner_len = u32::try_from(inner_json.len())
        .map_err(|_| decryption_failed("response payload too large"))?;
    let unpadded = RESPONSE_FRAME_HEADER_LEN
        .checked_add(inner_json.len())
        .ok_or_else(|| decryption_failed("response payload too large"))?;
    let target = padded_frame_len(unpadded, E2EE_V4_RESPONSE_MIN_PAD_BLOCK);
    let mut out = vec![0u8; target];
    out[0..4].copy_from_slice(&inner_len.to_be_bytes());
    out[RESPONSE_FRAME_HEADER_LEN..RESPONSE_FRAME_HEADER_LEN + inner_json.len()]
        .copy_from_slice(inner_json);
    Ok(out)
}

pub(crate) fn decode_response_frame(frame: &[u8]) -> Result<&[u8], VerificationError> {
    if frame.len() < RESPONSE_FRAME_HEADER_LEN {
        return Err(decryption_failed("invalid response frame header"));
    }
    let inner_len = u32::from_be_bytes(frame[0..4].try_into().unwrap()) as usize;
    let end = RESPONSE_FRAME_HEADER_LEN
        .checked_add(inner_len)
        .ok_or_else(|| decryption_failed("invalid response frame length"))?;
    if inner_len == 0
        || end > frame.len()
        || frame.len() != padded_frame_len(end, E2EE_V4_RESPONSE_MIN_PAD_BLOCK)
    {
        return Err(decryption_failed("invalid response frame bounds"));
    }
    let pad_nonzero = frame[end..].iter().fold(0u8, |acc, &b| acc | b);
    if pad_nonzero != 0 {
        return Err(decryption_failed("non-zero response padding"));
    }
    Ok(&frame[RESPONSE_FRAME_HEADER_LEN..end])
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

/// Supply both verified public keys for ML-DSA. See [E2eeModelKeys].
pub fn prepare_e2ee_v4_request<'a>(
    mut request: reqwest::Request,
    model: impl Into<E2eeModelKeys<'a>>,
    endpoint_path: Option<&str>,
) -> Result<PreparedE2eeChatRequest, InferenceError> {
    if request.method() != reqwest::Method::POST {
        return Err(ApiError::InvalidInput {
            field: "request".into(),
            reason: "expected a POST JSON request".into(),
            expected: None,
            actual: None,
        }
        .into());
    }
    let resolved_path = match endpoint_path {
        Some(p) => resolve_endpoint_path(p)?,
        None => resolve_endpoint_path(request.url().path())?,
    };
    let raw_bytes = request
        .body()
        .and_then(reqwest::Body::as_bytes)
        .ok_or_else(|| ApiError::InvalidInput {
            field: "request".into(),
            reason: "buffered JSON request body required".into(),
            expected: None,
            actual: None,
        })?
        .to_vec();
    let value: Value = serde_json::from_slice(&raw_bytes).map_err(|_| ApiError::InvalidInput {
        field: "request".into(),
        reason: "invalid JSON request body".into(),
        expected: None,
        actual: None,
    })?;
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
    let keys = model.into();
    if let Some(profile) = keys.signing.signing_algo.pq_profile() {
        let encryption = decode_hex(keys.encryption.ok_or_else(invalid)?).map_err(|_| invalid())?;
        let signing = decode_hex(&keys.signing.public_key).map_err(|_| invalid())?;
        let (recipient, _) = profile.model_keys(&outer_model, &encryption, &signing)?;

        let (request, pending) = recipient.prepare_at(request, resolved_path, &value)?;
        return Ok(PreparedE2eeChatRequest {
            request,
            ctx: ResponseContext::V4(Box::new(pending)),
        });
    }

    let model = keys.classical()?;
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
    let frame = encode_request_frame(now_secs, &request_nonce, &raw_bytes)?;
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
    Ok(PreparedE2eeChatRequest {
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

pub(crate) trait ResponseCipher {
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
        let nonce_len = match self.algo {
            SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => {
                return Err(decryption_failed("invalid classical cipher"))
            }
            SigningAlgo::Ecdsa => 12,
            SigningAlgo::Ed25519 => 24,
        };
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

fn decrypt_frame(
    ciphertext: &str,
    v4: &dyn ResponseCipher,
    frame_kind: u8,
    chunk_seq: u64,
    is_final: bool,
    expected_salt: Option<&[u8; 16]>,
) -> Result<(Vec<u8>, [u8; 16]), VerificationError> {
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
    Ok((frame, response_salt))
}

fn decrypt_payload(
    ciphertext: &str,
    v4: &dyn ResponseCipher,
    frame_kind: u8,
    chunk_seq: u64,
    is_final: bool,
    expected_salt: Option<&[u8; 16]>,
) -> Result<(Map<String, Value>, [u8; 16]), VerificationError> {
    let (frame, salt) = decrypt_frame(
        ciphertext,
        v4,
        frame_kind,
        chunk_seq,
        is_final,
        expected_salt,
    )?;
    Ok((parse_payload(decode_response_frame(&frame)?)?, salt))
}

fn parse_payload(inner: &[u8]) -> Result<Map<String, Value>, VerificationError> {
    let text = std::str::from_utf8(inner).map_err(|_| decryption_failed("invalid utf-8"))?;
    let parsed: Value =
        serde_json::from_str(text).map_err(|_| decryption_failed("invalid decrypted json"))?;
    match parsed {
        Value::Object(map) => Ok(map),
        _ => Err(decryption_failed("expected json object payload")),
    }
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
    let (frame, _) = decrypt_frame(ct, v4, FRAME_KIND_RESPONSE, 0, true, None)?;
    let frame = bytes::Bytes::from(frame);
    let raw = frame.slice_ref(decode_response_frame(&frame)?);
    let inner = parse_payload(&raw)?;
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

    /// Decrypt one v4 SSE JSON event, replacing `body` with the
    /// authenticated inner payload. Returns `Ok(false)` when `encrypted_end`
    /// was verified and should be stripped from the caller-facing SSE stream.
    pub(crate) fn transform_event(
        &mut self,
        body: &mut Value,
        v4: &dyn ResponseCipher,
    ) -> Result<bool, InferenceError> {
        if !v4.streaming() {
            return Err(decryption_failed("non-streaming request cannot decode SSE").into());
        }
        let Some(obj) = body.as_object_mut() else {
            return Err(decryption_failed("expected sse json object").into());
        };
        if obj
            .get("id")
            .and_then(Value::as_str)
            .is_some_and(|id| id.trim().is_empty())
        {
            obj.remove("id");
        }
        validate_v4_outer_envelope(
            obj,
            &["encrypted_event", "encrypted_end", "encrypted_abort"],
        )?;
        let has_event = obj.contains_key("encrypted_event");
        let has_end = obj.contains_key("encrypted_end");
        let has_abort = obj.contains_key("encrypted_abort");
        if usize::from(has_event) + usize::from(has_end) + usize::from(has_abort) != 1 {
            return Err(decryption_failed("expected exactly one v4 sse ciphertext field").into());
        }
        if self.end_seen {
            return Err(decryption_failed("unexpected chunk after encrypted_end").into());
        }
        let outer_id = obj.get("id").and_then(Value::as_str).map(str::to_owned);

        if has_event {
            let ct = obj
                .get("encrypted_event")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| decryption_failed("encrypted_event must be non-empty string"))?;
            let (mut payload, salt) = decrypt_payload(
                ct,
                v4,
                FRAME_KIND_STREAM_EVENT,
                self.chunk_seq,
                false,
                self.pinned_salt.as_ref(),
            )?;
            if self.pinned_salt.is_none() {
                self.pinned_salt = Some(salt);
            }
            if payload
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|id| id.trim().is_empty())
            {
                payload.remove("id");
            }
            let inner_id = match payload.get("id") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) if !s.is_empty() => {
                    if let Some(prev) = self.stream_id.as_deref() {
                        if prev != s {
                            return Err(decryption_failed("inconsistent inner stream id").into());
                        }
                    } else {
                        self.stream_id = Some(s.clone());
                    }
                    Some(s.as_str())
                }
                Some(_) => {
                    return Err(decryption_failed("invalid inner stream id").into());
                }
            };
            if let Some(oid) = outer_id.as_deref() {
                if inner_id != Some(oid) {
                    return Err(decryption_failed("outer id does not match inner id").into());
                }
            }
            self.chunk_seq += 1;
            *body = Value::Object(payload);
            return Ok(true);
        }

        if has_end {
            let ct = obj
                .get("encrypted_end")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| decryption_failed("encrypted_end must be non-empty string"))?;
            let (payload, salt) = decrypt_payload(
                ct,
                v4,
                FRAME_KIND_STREAM_END,
                self.chunk_seq,
                true,
                self.pinned_salt.as_ref(),
            )?;
            if self.pinned_salt.is_none() {
                self.pinned_salt = Some(salt);
            }
            if payload.len() != 1
                || payload.get("chunk_count").and_then(Value::as_u64) != Some(self.chunk_seq)
            {
                return Err(decryption_failed("invalid encrypted_end chunk_count").into());
            }
            if let (Some(oid), Some(sid)) = (outer_id.as_deref(), self.stream_id.as_deref()) {
                if oid != sid {
                    return Err(decryption_failed("outer end id does not match stream id").into());
                }
            }
            self.end_seen = true;
            return Ok(false);
        }

        let ct = obj
            .get("encrypted_abort")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| decryption_failed("encrypted_abort must be non-empty string"))?;
        let (payload, salt) = decrypt_payload(
            ct,
            v4,
            FRAME_KIND_STREAM_ABORT,
            self.chunk_seq,
            true,
            self.pinned_salt.as_ref(),
        )?;
        if self.pinned_salt.is_none() {
            self.pinned_salt = Some(salt);
        }
        let Some(err_obj) = payload.get("error").and_then(Value::as_object) else {
            return Err(decryption_failed("invalid encrypted_abort error payload").into());
        };
        if payload.len() != 2
            || payload.get("chunk_count").and_then(Value::as_u64) != Some(self.chunk_seq)
        {
            return Err(decryption_failed("invalid encrypted_abort chunk_count").into());
        }
        if let (Some(oid), Some(sid)) = (outer_id.as_deref(), self.stream_id.as_deref()) {
            if oid != sid {
                return Err(decryption_failed("outer abort id does not match stream id").into());
            }
        }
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
                return Err(
                    decryption_failed("encrypted_abort missing or invalid error.code").into(),
                )
            }
        };
        Err(ApiError::StreamAborted {
            provider_error_type,
            provider_error_code,
            provider_message,
        }
        .into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::e2ee::{
        encrypt_symmetric, prepare_e2ee_chat_request, prepare_e2ee_chat_request_with_version,
        E2eeModelKey, E2eeVersion,
    };
    use futures_util::StreamExt;
    use serde_json::json;
    use sha2::{Digest, Sha512};

    fn response_key_from_secret(algo: SigningAlgo, secret_hex: &str) -> ResponseKey {
        let seed: [u8; 32] = hex::decode(secret_hex).unwrap().try_into().unwrap();
        match algo {
            SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => unreachable!("classical fixture"),
            SigningAlgo::Ecdsa => ResponseKey::Ecdsa(k256::SecretKey::from_slice(&seed).unwrap()),
            SigningAlgo::Ed25519 => {
                let hash = Sha512::digest(seed);
                let scalar: [u8; 32] = hash[..32].try_into().unwrap();
                ResponseKey::Ed25519(x25519_dalek::StaticSecret::from(scalar))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn encrypt_v4_blob(
        payload: &Value,
        algo: SigningAlgo,
        reply_public: &str,
        shared_secret: &[u8; 32],
        request_nonce: &[u8; 16],
        response_salt: &[u8; 16],
        endpoint_path: &str,
        outer_stream: bool,
        frame_kind: u8,
        chunk_seq: u64,
        is_final: bool,
    ) -> String {
        let resp_key = derive_response_key(
            shared_secret,
            response_salt,
            algo,
            reply_public,
            request_nonce,
        )
        .unwrap();
        let aad = build_response_aad(
            algo,
            reply_public,
            request_nonce,
            response_salt,
            endpoint_path,
            outer_stream,
            frame_kind,
            chunk_seq,
            is_final,
        )
        .unwrap();
        let frame = encode_response_frame(payload.to_string().as_bytes()).unwrap();
        let (nonce, ct) = encrypt_symmetric(algo, &resp_key, None, &frame, &aad).unwrap();
        let mut blob = Vec::with_capacity(16 + nonce.len() + ct.len());
        blob.extend_from_slice(response_salt);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ct);
        hex::encode(blob)
    }

    #[test]
    fn shared_padme_and_v4_vectors_match() {
        let fixture: Value =
            serde_json::from_str(include_str!("../../test-fixtures/e2ee-v4.json")).unwrap();
        for pv in fixture["padme_cases"].as_array().unwrap() {
            let n = pv["input"].as_u64().unwrap() as usize;
            assert_eq!(padme_len(n), pv["padme"].as_u64().unwrap() as usize);
            assert_eq!(
                padded_frame_len(n, E2EE_V4_REQUEST_MIN_PAD_BLOCK),
                pv["req_padded"].as_u64().unwrap() as usize
            );
            assert_eq!(
                padded_frame_len(n, E2EE_V4_RESPONSE_MIN_PAD_BLOCK),
                pv["resp_padded"].as_u64().unwrap() as usize
            );
        }

        // Non-zero pad byte & non-canonical Padme length rejection
        let mut req_frame =
            encode_request_frame(1_700_000_000, &[0xaa; 16], br#"{"model":"m"}"#).unwrap();
        let mut bad_len = req_frame.clone();
        bad_len.push(0);
        assert!(decode_request_frame(&bad_len).is_err());
        *req_frame.last_mut().unwrap() = 1;
        assert!(decode_request_frame(&req_frame).is_err());

        let mut resp_frame = encode_response_frame(b"{}").unwrap();
        let mut bad_resp_len = resp_frame.clone();
        bad_resp_len.push(0);
        assert!(decode_response_frame(&bad_resp_len).is_err());
        *resp_frame.last_mut().unwrap() = 1;
        assert!(decode_response_frame(&resp_frame).is_err());

        // Non-contributory all-zero X25519 ephemeral key rejected
        let ed = &fixture["suites"]["ed25519"];
        let ed_model_key = response_key_from_secret(
            SigningAlgo::Ed25519,
            ed["model_private_key_hex"].as_str().unwrap(),
        );
        let bad_x25519_ct = format!(
            "{}{}{}",
            fixture["non_contributory_x25519_pub_hex"].as_str().unwrap(),
            "01".repeat(24),
            "02".repeat(16)
        );
        assert!(ed_model_key
            .decrypt_bytes_with_aad_and_shared_secret(&bad_x25519_ct, &[])
            .is_err());

        for name in ["ecdsa", "ed25519"] {
            let suite = &fixture["suites"][name];
            let algo = if name == "ecdsa" {
                SigningAlgo::Ecdsa
            } else {
                SigningAlgo::Ed25519
            };
            let model_key =
                response_key_from_secret(algo, suite["model_private_key_hex"].as_str().unwrap());
            let reply_pub = suite["client_public_key_header_hex"].as_str().unwrap();
            let endpoint_path: &'static str = "/v1/chat/completions";
            assert_eq!(suite["endpoint_path"].as_str().unwrap(), endpoint_path);
            let model_name = suite["model"].as_str().unwrap();
            let nonce: [u8; 16] = hex::decode(suite["request_nonce_hex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let resp_salt: [u8; 16] = hex::decode(suite["response_salt_hex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();

            // Non-streaming request + json_response
            let req = &suite["request"];
            let aad = build_request_aad(
                algo,
                reply_pub,
                endpoint_path,
                model_name,
                req["stream"].as_bool().unwrap(),
            )
            .unwrap();
            assert_eq!(hex::encode(&aad), req["aad_hex"].as_str().unwrap());
            let (dec_frame, req_secret) = model_key
                .decrypt_bytes_with_aad_and_shared_secret(
                    req["ciphertext_hex"].as_str().unwrap(),
                    &aad,
                )
                .unwrap();
            assert_eq!(
                hex::encode(req_secret),
                req["shared_secret_hex"].as_str().unwrap()
            );
            let (ts, dec_nonce, inner) = decode_request_frame(&dec_frame).unwrap();
            assert_eq!(ts, suite["unix_secs"].as_u64().unwrap());
            assert_eq!(dec_nonce, nonce);
            let inner_val: Value = serde_json::from_slice(inner).unwrap();
            assert_eq!(inner_val, req["inner_json"]);

            let jr = &suite["json_response"];
            let rk = derive_response_key(&req_secret, &resp_salt, algo, reply_pub, &nonce).unwrap();
            assert_eq!(hex::encode(rk), jr["response_key_hex"].as_str().unwrap());
            let jr_aad = build_response_aad(
                algo,
                reply_pub,
                &nonce,
                &resp_salt,
                endpoint_path,
                false,
                jr["frame_kind"].as_u64().unwrap() as u8,
                jr["chunk_seq"].as_u64().unwrap(),
                jr["is_final"].as_bool().unwrap(),
            )
            .unwrap();
            assert_eq!(hex::encode(&jr_aad), jr["aad_hex"].as_str().unwrap());
            let json_ctx = V4DecryptContext {
                algo,
                reply_public: reply_pub.to_owned(),
                request_nonce: nonce,
                request_shared_secret: req_secret,
                endpoint_path,
                outer_stream: false,
            };
            let (jr_payload, got_salt) = decrypt_payload(
                jr["ciphertext_hex"].as_str().unwrap(),
                &json_ctx,
                FRAME_KIND_RESPONSE,
                0,
                true,
                None,
            )
            .unwrap();
            assert_eq!(got_salt, resp_salt);
            assert_eq!(Value::Object(jr_payload), jr["plaintext"]);

            // Streaming request + SSE events / end / abort
            let sreq = &suite["stream_request"];
            let saad = build_request_aad(algo, reply_pub, endpoint_path, model_name, true).unwrap();
            assert_eq!(hex::encode(&saad), sreq["aad_hex"].as_str().unwrap());
            let (_, s_secret) = model_key
                .decrypt_bytes_with_aad_and_shared_secret(
                    sreq["ciphertext_hex"].as_str().unwrap(),
                    &saad,
                )
                .unwrap();
            assert_eq!(
                hex::encode(s_secret),
                sreq["shared_secret_hex"].as_str().unwrap()
            );
            let sk = derive_response_key(&s_secret, &resp_salt, algo, reply_pub, &nonce).unwrap();
            assert_eq!(
                hex::encode(sk),
                suite["sse"]["response_key_hex"].as_str().unwrap()
            );
            let sse_ctx = V4DecryptContext {
                algo,
                reply_public: reply_pub.to_owned(),
                request_nonce: nonce,
                request_shared_secret: s_secret,
                endpoint_path,
                outer_stream: true,
            };
            let mut frames: Vec<&Value> =
                suite["sse"]["events"].as_array().unwrap().iter().collect();
            frames.push(&suite["sse"]["end"]);
            frames.push(&suite["sse"]["abort"]);
            for fv in frames {
                let fk = fv["frame_kind"].as_u64().unwrap() as u8;
                let seq = fv["chunk_seq"].as_u64().unwrap();
                let is_final = fv["is_final"].as_bool().unwrap();
                let faad = build_response_aad(
                    algo,
                    reply_pub,
                    &nonce,
                    &resp_salt,
                    endpoint_path,
                    true,
                    fk,
                    seq,
                    is_final,
                )
                .unwrap();
                assert_eq!(hex::encode(&faad), fv["aad_hex"].as_str().unwrap());
                let (got, _) = decrypt_payload(
                    fv["ciphertext_hex"].as_str().unwrap(),
                    &sse_ctx,
                    fk,
                    seq,
                    is_final,
                    Some(&resp_salt),
                )
                .unwrap();
                assert_eq!(Value::Object(got), fv["plaintext"]);
            }
        }
    }

    #[test]
    fn sse_waits_for_the_first_usable_id_and_rejects_changes() {
        let fixture: Value =
            serde_json::from_str(include_str!("../../test-fixtures/e2ee-v4.json")).unwrap();
        let suite = &fixture["suites"]["ed25519"];
        let ctx = V4DecryptContext {
            algo: SigningAlgo::Ed25519,
            reply_public: suite["client_public_key_header_hex"]
                .as_str()
                .unwrap()
                .into(),
            request_nonce: [1; 16],
            request_shared_secret: [2; 32],
            endpoint_path: "/v1/chat/completions",
            outer_stream: true,
        };
        let event = |payload: Value, seq| {
            let ciphertext = encrypt_v4_blob(
                &payload,
                ctx.algo,
                &ctx.reply_public,
                &ctx.request_shared_secret,
                &ctx.request_nonce,
                &[3; 16],
                ctx.endpoint_path,
                true,
                FRAME_KIND_STREAM_EVENT,
                seq,
                false,
            );
            let mut outer = payload;
            outer["encrypted_event"] = Value::String(ciphertext);
            outer
        };

        for first in [json!({}), json!({"id": ""}), json!({"id": "  "})] {
            let mut state = V4SseState::default();
            let mut leading = event(first, 0);
            let mut identified = event(json!({"id": "a"}), 1);
            let mut conflicting = event(json!({"id": "b"}), 2);

            assert!(state.transform_event(&mut leading, &ctx).unwrap());
            assert!(leading.get("id").is_none());
            assert!(state.transform_event(&mut identified, &ctx).unwrap());
            assert_eq!(identified["id"], "a");
            assert!(state.transform_event(&mut conflicting, &ctx).is_err());
        }
    }

    #[tokio::test]
    async fn prepare_v4_round_trip_and_malicious_responses() {
        let fixture: Value =
            serde_json::from_str(include_str!("../../test-fixtures/e2ee-v4.json")).unwrap();
        let client = reqwest::Client::new();
        for name in ["ecdsa", "ed25519"] {
            let suite = &fixture["suites"][name];
            let algo = if name == "ecdsa" {
                SigningAlgo::Ecdsa
            } else {
                SigningAlgo::Ed25519
            };
            let model_priv =
                response_key_from_secret(algo, suite["model_private_key_hex"].as_str().unwrap());
            let model = E2eeModelKey {
                signing_algo: algo,
                public_key: suite["model_public_key_hex"].as_str().unwrap().to_owned(),
            };

            // 1. Non-streaming chat completion
            let req = client
                .post("https://example.test/v1/chat/completions")
                .body(
                    json!({
                        "model": "test-model",
                        "stream": null,
                        "messages": [{"role": "user", "content": "secret"}],
                        "tools": [{"type": "web_context_search"}]
                    })
                    .to_string(),
                )
                .build()
                .unwrap();
            let prepared = prepare_e2ee_chat_request(req, &model).unwrap();
            assert_eq!(prepared.request.headers()["x-encryption-version"], "4");
            assert!(prepared
                .request
                .headers()
                .get("x-encrypt-all-fields")
                .is_none());
            let wire: Value =
                serde_json::from_slice(prepared.request.body().unwrap().as_bytes().unwrap())
                    .unwrap();
            assert_eq!(wire["stream"], Value::Bool(false));
            let client_pub = prepared.request.headers()["x-client-pub-key"]
                .to_str()
                .unwrap()
                .to_owned();
            let req_aad = build_request_aad(
                algo,
                &client_pub,
                "/v1/chat/completions",
                "test-model",
                false,
            )
            .unwrap();
            let (req_frame, req_secret) = model_priv
                .decrypt_bytes_with_aad_and_shared_secret(
                    wire["encrypted_request"].as_str().unwrap(),
                    &req_aad,
                )
                .unwrap();
            let (_, req_nonce, _) = decode_request_frame(&req_frame).unwrap();

            let auth_inner = json!({
                "id": "chatcmpl-real",
                "object": "chat.completion",
                "created": 1,
                "model": "test-model",
                "choices": [{
                    "index": 0,
                    "finish_reason": "stop",
                    "message": {"role": "assistant", "content": "secret reply"},
                    "logprobs": {"content": [{"token": "secret", "logprob": -0.1}]}
                }],
                "usage": {"prompt_tokens": 2, "completion_tokens": 3, "total_tokens": 5}
            });
            let mut salt = [0u8; 16];
            OsRng.fill_bytes(&mut salt);
            let enc_resp = encrypt_v4_blob(
                &auth_inner,
                algo,
                &client_pub,
                &req_secret,
                &req_nonce,
                &salt,
                "/v1/chat/completions",
                false,
                FRAME_KIND_RESPONSE,
                0,
                true,
            );
            // Allowed outer metadata must NOT leak into decrypted response; matching id succeeds.
            let dec_json = prepared
                .decrypt_json(
                    json!({
                        "id": "chatcmpl-real",
                        "model": "outer-model-override",
                        "created": 999,
                        "usage": {"total_tokens": 999},
                        "service_tier": null,
                        "encrypted_response": enc_resp
                    })
                    .to_string()
                    .as_bytes(),
                )
                .unwrap();
            assert_eq!(dec_json, auth_inner);

            // Omitted outer id also succeeds.
            let dec_omitted = prepared
                .decrypt_json(
                    json!({
                        "encrypted_response": enc_resp
                    })
                    .to_string()
                    .as_bytes(),
                )
                .unwrap();
            assert_eq!(dec_omitted, auth_inner);

            // Malicious JSON responses fail closed.
            for bad in [
                json!({"encrypted_response": enc_resp, "choices": []}),
                json!({"choices": [{"index": 0, "message": {"content": "forged"}}]}),
                json!({"encrypted_response": enc_resp, "error": {"message": "forged"}}),
                json!({"id": "chatcmpl-real"}),
                json!({"id": "tampered-outer", "encrypted_response": enc_resp}),
                json!({"id": "", "encrypted_response": enc_resp}),
                json!({"created": "yesterday", "encrypted_response": enc_resp}),
                json!({"usage": [], "encrypted_response": enc_resp}),
                json!({"untrusted_extra": "evil", "encrypted_response": enc_resp}),
            ] {
                let err = prepared
                    .decrypt_json(bad.to_string().as_bytes())
                    .unwrap_err();
                assert_eq!(err.code(), "e2ee.decryption_failed");
            }

            // 2. Streaming SSE round-trip + malicious SSE + authenticated encrypted_abort
            let make_sse_prepared = || {
                let r = client
                    .post("https://example.test/v1/chat/completions")
                    .body(
                        json!({
                            "model": "test-model",
                            "stream": true,
                            "messages": [{"role": "user", "content": "hi"}]
                        })
                        .to_string(),
                    )
                    .build()
                    .unwrap();
                let p = prepare_e2ee_chat_request_with_version(r, &model, E2eeVersion::V4).unwrap();
                let w: Value =
                    serde_json::from_slice(p.request.body().unwrap().as_bytes().unwrap()).unwrap();
                let pub_k = p.request.headers()["x-client-pub-key"]
                    .to_str()
                    .unwrap()
                    .to_owned();
                let aad =
                    build_request_aad(algo, &pub_k, "/v1/chat/completions", "test-model", true)
                        .unwrap();
                let (frame, secret) = model_priv
                    .decrypt_bytes_with_aad_and_shared_secret(
                        w["encrypted_request"].as_str().unwrap(),
                        &aad,
                    )
                    .unwrap();
                let (_, nonce, _) = decode_request_frame(&frame).unwrap();
                (p, pub_k, secret, nonce)
            };

            let (p_ok, pub_k, s_secret, s_nonce) = make_sse_prepared();
            // Streaming request rejects decrypt_json.
            assert!(p_ok
                .decrypt_json(
                    json!({"encrypted_response": enc_resp})
                        .to_string()
                        .as_bytes()
                )
                .is_err());
            let mut s_salt = [0u8; 16];
            OsRng.fill_bytes(&mut s_salt);
            let ev0 = encrypt_v4_blob(
                &json!({"id": "c1", "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": "Hi"}}]}),
                algo,
                &pub_k,
                &s_secret,
                &s_nonce,
                &s_salt,
                "/v1/chat/completions",
                true,
                FRAME_KIND_STREAM_EVENT,
                0,
                false,
            );
            let end1 = encrypt_v4_blob(
                &json!({"chunk_count": 1}),
                algo,
                &pub_k,
                &s_secret,
                &s_nonce,
                &s_salt,
                "/v1/chat/completions",
                true,
                FRAME_KIND_STREAM_END,
                1,
                true,
            );
            let full_sse = format!(
                ": keep-alive\n\ndata: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
                json!({"id": "c1", "model": "outer-model", "encrypted_event": ev0}),
                json!({"id": "c1", "encrypted_end": end1})
            );
            let mut events = crate::sse::OpenAiSseStream::new(crate::sse::OpenAiMode::Chat);
            let chunks: Vec<Value> = crate::sse::SseDecoder::default()
                .push(full_sse.as_bytes(), true)
                .into_iter()
                .filter_map(|record| events.transform(record, Some(&p_ok.ctx)).unwrap())
                .collect();
            assert_eq!(events.finish(true).unwrap(), "c1");
            assert_eq!(chunks.len(), 1);
            assert_eq!(chunks[0]["choices"][0]["delta"]["content"], "Hi");
            let combined: String = p_ok
                .decrypt_sse(Box::pin(futures_util::stream::once(async move {
                    Ok(bytes::Bytes::from(full_sse))
                })))
                .collect::<Vec<_>>()
                .await
                .into_iter()
                .map(|r| String::from_utf8(r.unwrap().to_vec()).unwrap())
                .collect();
            assert!(combined.contains("\"content\":\"Hi\""));
            assert!(!combined.contains("outer-model"));
            assert!(!combined.contains("encrypted_end"));
            assert!(combined.contains("data: [DONE]"));

            // Malicious SSE cases must fail with e2ee.decryption_failed.
            for case in 0..13 {
                let (p_bad, pk, sec, n) = make_sse_prepared();
                let mut slt = [0u8; 16];
                OsRng.fill_bytes(&mut slt);
                let mut other_slt = [0u8; 16];
                OsRng.fill_bytes(&mut other_slt);
                let e0 = encrypt_v4_blob(
                    &json!({"id": "c1", "choices": [{"index": 0, "delta": {"content": "Hi"}}]}),
                    algo,
                    &pk,
                    &sec,
                    &n,
                    &slt,
                    "/v1/chat/completions",
                    true,
                    FRAME_KIND_STREAM_EVENT,
                    0,
                    false,
                );
                let ok_end = encrypt_v4_blob(
                    &json!({"chunk_count": 1}),
                    algo,
                    &pk,
                    &sec,
                    &n,
                    &slt,
                    "/v1/chat/completions",
                    true,
                    FRAME_KIND_STREAM_END,
                    1,
                    true,
                );
                let bad_sse = match case {
                    0 => format!("data: {}\n\ndata: [DONE]\n\n", json!({"encrypted_event": e0})),
                    1 => format!("data: {}\n\n", json!({"encrypted_event": e0})),
                    2 => format!(
                        "data: {}\n\nevent: error\ndata: {{\"error\":{{\"message\":\"forged\"}}}}\n\n",
                        json!({"encrypted_event": e0})
                    ),
                    3 => format!(
                        "data: {}\n\ndata: {{\"error\":{{\"message\":\"forged\"}}}}\n\n",
                        json!({"encrypted_event": e0})
                    ),
                    4 => format!(
                        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
                        json!({"encrypted_event": e0, "choices": []}),
                        json!({"encrypted_end": ok_end})
                    ),
                    5 => {
                        let wrong_cnt = encrypt_v4_blob(
                            &json!({"chunk_count": 99}),
                            algo,
                            &pk,
                            &sec,
                            &n,
                            &slt,
                            "/v1/chat/completions",
                            true,
                            FRAME_KIND_STREAM_END,
                            1,
                            true,
                        );
                        format!(
                            "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
                            json!({"encrypted_event": e0}),
                            json!({"encrypted_end": wrong_cnt})
                        )
                    }
                    6 => {
                        let spliced = encrypt_v4_blob(
                            &json!({"chunk_count": 1}),
                            algo,
                            &pk,
                            &sec,
                            &n,
                            &other_slt,
                            "/v1/chat/completions",
                            true,
                            FRAME_KIND_STREAM_END,
                            1,
                            true,
                        );
                        format!(
                            "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
                            json!({"encrypted_event": e0}),
                            json!({"encrypted_end": spliced})
                        )
                    }
                    7 => format!(
                        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\ntrailing garbage",
                        json!({"encrypted_event": e0}),
                        json!({"encrypted_end": ok_end})
                    ),
                    8 => format!(
                        "data: {}\n\ndata: {}\n\n",
                        json!({"encrypted_event": e0}),
                        json!({"encrypted_end": ok_end})
                    ),
                    9 => format!(
                        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
                        json!({"id": "outer-tamper", "encrypted_event": e0}),
                        json!({"encrypted_end": ok_end})
                    ),
                    10 => format!(
                        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
                        json!({"encrypted_event": e0, "untrusted_extra": 1}),
                        json!({"encrypted_end": ok_end})
                    ),
                    11 => format!(
                        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
                        json!({"encrypted_event": e0, "encrypted_end": ok_end}),
                        json!({"encrypted_end": ok_end})
                    ),
                    _ => {
                        let bad_abort = encrypt_v4_blob(
                            &json!({
                                "chunk_count": 1,
                                "error": {
                                    "message": "boom",
                                    "type": "upstream_error"
                                }
                            }),
                            algo,
                            &pk,
                            &sec,
                            &n,
                            &slt,
                            "/v1/chat/completions",
                            true,
                            FRAME_KIND_STREAM_ABORT,
                            1,
                            true,
                        );
                        format!(
                            "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
                            json!({"encrypted_event": e0}),
                            json!({"encrypted_abort": bad_abort})
                        )
                    }
                };
                let results: Vec<_> = p_bad
                    .decrypt_sse(Box::pin(futures_util::stream::once(async move {
                        Ok(bytes::Bytes::from(bad_sse))
                    })))
                    .collect()
                    .await;
                let err = results
                    .into_iter()
                    .find_map(Result::err)
                    .expect("expected malicious SSE to fail");
                assert_eq!(err.code(), "e2ee.decryption_failed", "case {case}");
            }

            // Authenticated encrypted_abort returns ApiError::StreamAborted ("api.stream_aborted").
            let (p_ab, pk, sec, n) = make_sse_prepared();
            let mut ab_slt = [0u8; 16];
            OsRng.fill_bytes(&mut ab_slt);
            let ab_ev0 = encrypt_v4_blob(
                &json!({"id": "c1", "choices": [{"index": 0, "delta": {"content": "Hi"}}]}),
                algo,
                &pk,
                &sec,
                &n,
                &ab_slt,
                "/v1/chat/completions",
                true,
                FRAME_KIND_STREAM_EVENT,
                0,
                false,
            );
            let ab_frame = encrypt_v4_blob(
                &json!({
                    "chunk_count": 1,
                    "error": {
                        "message": "Upstream request failed",
                        "type": "upstream_error",
                        "code": 502
                    }
                }),
                algo,
                &pk,
                &sec,
                &n,
                &ab_slt,
                "/v1/chat/completions",
                true,
                FRAME_KIND_STREAM_ABORT,
                1,
                true,
            );
            let ab_sse = format!(
                "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
                json!({"encrypted_event": ab_ev0}),
                json!({"encrypted_abort": ab_frame})
            );
            let ab_results: Vec<_> = p_ab
                .decrypt_sse(Box::pin(futures_util::stream::once(async move {
                    Ok(bytes::Bytes::from(ab_sse))
                })))
                .collect()
                .await;
            let ab_err = ab_results
                .into_iter()
                .find_map(Result::err)
                .expect("expected stream abort error");
            assert_eq!(ab_err.code(), "api.stream_aborted");
        }
    }
}
