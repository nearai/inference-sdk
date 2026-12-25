//! E2EE v3/v4 request binding, with wire-compatible response encryption.
#[path = "e2ee_v4.rs"]
pub(crate) mod v4;

use crate::{
    errors::protocol, util::decode_hex, ApiError, InferenceError, SigningAlgo, VerificationError,
};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm,
};
use chacha20poly1305::XChaCha20Poly1305;
use k256::elliptic_curve::{sec1::ToSec1Point, Generate};
use rand::{rngs::OsRng, RngCore};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};

pub use v4::prepare_e2ee_v4_request;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum E2eeVersion {
    V3,
    #[default]
    V4,
}

#[derive(Clone, Debug)]
pub struct E2eeModelKey {
    pub signing_algo: SigningAlgo,
    pub public_key: String,
}

/// A single model key or a signing key paired with its verified encryption key.
/// Pass `&key` for Ed25519 or ECDSA and `(&key, encryption_public_key)` for ML-DSA.
#[derive(Clone, Copy)]
pub struct E2eeModelKeys<'a> {
    signing: &'a E2eeModelKey,
    encryption: Option<&'a str>,
}

impl<'a> From<&'a E2eeModelKey> for E2eeModelKeys<'a> {
    fn from(signing: &'a E2eeModelKey) -> Self {
        Self {
            signing,
            encryption: None,
        }
    }
}

impl<'a> From<(&'a E2eeModelKey, &'a str)> for E2eeModelKeys<'a> {
    fn from((signing, encryption): (&'a E2eeModelKey, &'a str)) -> Self {
        Self {
            signing,
            encryption: Some(encryption),
        }
    }
}

impl<'a> E2eeModelKeys<'a> {
    fn classical(self) -> Result<&'a E2eeModelKey, VerificationError> {
        if self.signing.signing_algo.pq_profile().is_some() || self.encryption.is_some() {
            return Err(invalid());
        }
        Ok(self.signing)
    }
}

// No Debug/Serialize implementation: response secrets must never enter logs.
pub(crate) enum ResponseKey {
    Ed25519(x25519_dalek::StaticSecret),
    Ecdsa(k256::SecretKey),
}

pub(crate) enum ResponseContext {
    V3(ResponseKey),
    V4(Box<dyn v4::ResponseCipher + Send + Sync>),
}

impl ResponseContext {
    pub(crate) fn v4(&self) -> Option<&dyn v4::ResponseCipher> {
        match self {
            Self::V3(_) => None,
            Self::V4(cipher) => Some(cipher.as_ref()),
        }
    }
}

pub(crate) fn invalid() -> VerificationError {
    protocol("e2ee.model_public_key_invalid", "invalid model public key")
}
pub(crate) fn derive_hkdf_sha256(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
) -> Result<[u8; 32], VerificationError> {
    let mut key = [0u8; 32];
    hkdf::Hkdf::<Sha256>::new(salt, ikm)
        .expand(info, &mut key)
        .map_err(|_| invalid())?;
    Ok(key)
}

/// Prepare a Chat request with an explicit model-key mode. Ephemeral keys require v4.
pub fn prepare_e2ee_chat_request_with_key_mode<'a>(
    request: reqwest::Request,
    model: impl Into<E2eeModelKeys<'a>>,
    version: E2eeVersion,
    key_mode: Option<crate::ModelKeyMode>,
) -> Result<PreparedE2eeChatRequest, InferenceError> {
    if key_mode.is_some() && version != E2eeVersion::V4 {
        return Err(crate::ApiError::InvalidInput {
            field: "key_mode".into(),
            reason: "ephemeral model keys require E2EE v4".into(),
            expected: None,
            actual: None,
        }
        .into());
    }

    if key_mode.is_some() {
        return prepare_e2ee_v4_request_with_key_mode(
            request,
            model,
            Some("/v1/chat/completions"),
            key_mode,
        );
    }
    prepare_e2ee_chat_request_with_version(request, model, version)
}

/// Prepare a v4 JSON request. ML-DSA always uses ephemeral keys.
pub fn prepare_e2ee_v4_request_with_key_mode<'a>(
    request: reqwest::Request,
    model: impl Into<E2eeModelKeys<'a>>,
    endpoint_path: Option<&str>,
    key_mode: Option<crate::ModelKeyMode>,
) -> Result<PreparedE2eeChatRequest, InferenceError> {
    let resolved = v4::resolve_endpoint_path(endpoint_path.unwrap_or(request.url().path()))?;
    let keys = model.into();
    if keys.signing.signing_algo.pq_profile().is_some() {
        return prepare_e2ee_v4_request(request, keys, Some(resolved));
    }

    let model = keys.classical()?;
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

    let mut prepared = prepare_e2ee_v4_request(request, &canonical_model, Some(resolved))?;
    if key_mode.is_some() {
        prepared.request.headers_mut().insert(
            "x-key-mode",
            reqwest::header::HeaderValue::from_static("ephemeral"),
        );
    }

    Ok(prepared)
}

#[cfg(test)]
pub(crate) fn encrypt_symmetric(
    algo: SigningAlgo,
    key: &[u8; 32],
    nonce: Option<&[u8]>,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), VerificationError> {
    let nonce_len = match algo {
        SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => return Err(invalid()),
        SigningAlgo::Ecdsa => 12,
        SigningAlgo::Ed25519 => 24,
    };
    let nonce_vec = match nonce {
        Some(n) => {
            if n.len() != nonce_len {
                return Err(invalid());
            }
            n.to_vec()
        }
        None => {
            let mut n = vec![0u8; nonce_len];
            OsRng.fill_bytes(&mut n);
            n
        }
    };
    let ct = match algo {
        SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => return Err(invalid()),
        SigningAlgo::Ed25519 => XChaCha20Poly1305::new(key.into())
            .encrypt(
                nonce_vec.as_slice().into(),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| invalid())?,
        SigningAlgo::Ecdsa => Aes256Gcm::new(key.into())
            .encrypt(
                nonce_vec.as_slice().into(),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| invalid())?,
    };
    Ok((nonce_vec, ct))
}

pub(crate) fn decrypt_symmetric(
    algo: SigningAlgo,
    key: &[u8; 32],
    nonce: &[u8],
    ciphertext_with_tag: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, VerificationError> {
    let failed = || protocol("e2ee.decryption_failed", "symmetric authentication failed");
    let expected_nonce_len = match algo {
        SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => return Err(invalid()),
        SigningAlgo::Ecdsa => 12,
        SigningAlgo::Ed25519 => 24,
    };
    if nonce.len() != expected_nonce_len || ciphertext_with_tag.len() < 16 {
        return Err(failed());
    }
    match algo {
        SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => Err(invalid()),
        SigningAlgo::Ed25519 => XChaCha20Poly1305::new(key.into())
            .decrypt(
                nonce.into(),
                Payload {
                    msg: ciphertext_with_tag,
                    aad,
                },
            )
            .map_err(|_| failed()),
        SigningAlgo::Ecdsa => Aes256Gcm::new(key.into())
            .decrypt(
                nonce.into(),
                Payload {
                    msg: ciphertext_with_tag,
                    aad,
                },
            )
            .map_err(|_| failed()),
    }
}

fn derive(shared: &[u8], algo: SigningAlgo) -> Result<[u8; 32], VerificationError> {
    if shared.iter().all(|b| *b == 0) {
        return Err(invalid());
    }
    let label: &[u8] = match algo {
        SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => return Err(invalid()),
        SigningAlgo::Ed25519 => b"ed25519_encryption",
        SigningAlgo::Ecdsa => b"ecdsa_encryption",
    };
    derive_hkdf_sha256(shared, None, label)
}
impl ResponseKey {
    pub(crate) fn generate(algo: SigningAlgo) -> Result<(Self, String), VerificationError> {
        Ok(match algo {
            SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => return Err(invalid()),
            SigningAlgo::Ed25519 => {
                let mut seed = [0; 32];
                OsRng.fill_bytes(&mut seed);
                let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
                let hash = Sha512::digest(seed);
                let mut scalar = [0; 32];
                scalar.copy_from_slice(&hash[..32]);
                (
                    Self::Ed25519(x25519_dalek::StaticSecret::from(scalar)),
                    hex::encode(signing.verifying_key().as_bytes()),
                )
            }
            SigningAlgo::Ecdsa => {
                let secret = k256::SecretKey::generate();
                let public = hex::encode(&secret.public_key().to_sec1_point(false).as_bytes()[1..]);
                (Self::Ecdsa(secret), public)
            }
        })
    }
    fn decrypt(&self, value: &str) -> Result<String, VerificationError> {
        self.decrypt_with_aad(value, &[])
    }
    fn decrypt_with_aad(&self, value: &str, aad: &[u8]) -> Result<String, VerificationError> {
        if value.is_empty() {
            return Ok(String::new());
        }
        let failed = || protocol("e2ee.decryption_failed", "field authentication failed");
        let plaintext = self.decrypt_bytes_with_aad(value, aad)?;
        String::from_utf8(plaintext).map_err(|_| failed())
    }
    pub(crate) fn decrypt_bytes_with_aad(
        &self,
        value: &str,
        aad: &[u8],
    ) -> Result<Vec<u8>, VerificationError> {
        self.decrypt_bytes_with_aad_and_shared_secret(value, aad)
            .map(|(pt, _)| pt)
    }
    pub(crate) fn decrypt_bytes_with_aad_and_shared_secret(
        &self,
        value: &str,
        aad: &[u8],
    ) -> Result<(Vec<u8>, [u8; 32]), VerificationError> {
        let failed = || protocol("e2ee.decryption_failed", "field authentication failed");
        if value.is_empty() {
            return Err(failed());
        }
        let data = decode_hex(value).map_err(|_| failed())?;
        match self {
            Self::Ed25519(secret) => {
                if data.len() < 72 {
                    return Err(failed());
                }
                let public: [u8; 32] = data[..32].try_into().map_err(|_| failed())?;
                let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(public));
                let shared_bytes = *shared.as_bytes();
                let key = derive(&shared_bytes, SigningAlgo::Ed25519).map_err(|_| failed())?;
                let pt = XChaCha20Poly1305::new((&key).into())
                    .decrypt(
                        data[32..56].into(),
                        Payload {
                            msg: &data[56..],
                            aad,
                        },
                    )
                    .map_err(|_| failed())?;
                Ok((pt, shared_bytes))
            }
            Self::Ecdsa(secret) => {
                if data.len() < 93 || data[0] != 4 {
                    return Err(failed());
                }
                let public = k256::PublicKey::from_sec1_bytes(&data[..65]).map_err(|_| failed())?;
                let shared =
                    k256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
                let shared_bytes: [u8; 32] = (*shared.raw_secret_bytes()).into();
                let key = derive(&shared_bytes, SigningAlgo::Ecdsa).map_err(|_| failed())?;
                let pt = Aes256Gcm::new((&key).into())
                    .decrypt(
                        data[65..77].into(),
                        Payload {
                            msg: &data[77..],
                            aad,
                        },
                    )
                    .map_err(|_| failed())?;
                Ok((pt, shared_bytes))
            }
        }
    }
}
#[cfg(test)]
fn encrypt(value: &str, model: &E2eeModelKey) -> Result<String, VerificationError> {
    encrypt_with_aad(value, model, &[])
}
pub(crate) fn canonical_reply_key(
    algo: SigningAlgo,
    reply_public: &str,
) -> Result<(u8, Vec<u8>), VerificationError> {
    let mut public = decode_hex(reply_public).map_err(|_| invalid())?;
    let suite = match algo {
        SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => return Err(invalid()),
        SigningAlgo::Ecdsa => {
            if public.len() == 64 {
                public.insert(0, 4);
            }
            if public.len() != 65 || public[0] != 4 {
                return Err(invalid());
            }
            k256::PublicKey::from_sec1_bytes(&public).map_err(|_| invalid())?;
            1
        }
        SigningAlgo::Ed25519 => {
            let bytes: [u8; 32] = public.as_slice().try_into().map_err(|_| invalid())?;
            ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| invalid())?;
            2
        }
    };
    Ok((suite, public))
}
fn request_aad(algo: SigningAlgo, reply_public: &str) -> Result<Vec<u8>, VerificationError> {
    let (suite, public) = canonical_reply_key(algo, reply_public)?;
    let mut aad = b"nearai-e2ee-request-v3".to_vec();
    aad.push(suite);
    aad.extend(public);
    Ok(aad)
}
fn field_aad(aad: &[u8], field: &str) -> Vec<u8> {
    if aad.is_empty() {
        return Vec::new();
    }
    [aad, &[0], field.as_bytes()].concat()
}
fn encrypt_with_aad(
    value: &str,
    model: &E2eeModelKey,
    aad: &[u8],
) -> Result<String, VerificationError> {
    encrypt_bytes_with_aad(value.as_bytes(), model, aad)
}
pub(crate) fn encrypt_bytes_with_aad(
    value: &[u8],
    model: &E2eeModelKey,
    aad: &[u8],
) -> Result<String, VerificationError> {
    encrypt_bytes_with_aad_and_shared_secret(value, model, aad).map(|(ct, _)| ct)
}
pub(crate) fn encrypt_bytes_with_aad_and_shared_secret(
    value: &[u8],
    model: &E2eeModelKey,
    aad: &[u8],
) -> Result<(String, [u8; 32]), VerificationError> {
    let public = decode_hex(&model.public_key).map_err(|_| invalid())?;
    let (mut data, key, shared_bytes, size) = match model.signing_algo {
        SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => return Err(invalid()),
        SigningAlgo::Ed25519 => {
            let encoded: [u8; 32] = public.try_into().map_err(|_| invalid())?;
            let point = curve25519_dalek::edwards::CompressedEdwardsY(encoded)
                .decompress()
                .ok_or_else(invalid)?;
            if point.is_small_order() || !point.is_torsion_free() {
                return Err(invalid());
            }
            let secret = x25519_dalek::StaticSecret::random();
            let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(
                point.to_montgomery().to_bytes(),
            ));
            let shared_bytes = *shared.as_bytes();
            (
                x25519_dalek::PublicKey::from(&secret).as_bytes().to_vec(),
                derive(&shared_bytes, model.signing_algo)?,
                shared_bytes,
                24,
            )
        }
        SigningAlgo::Ecdsa => {
            let mut encoded = public;
            if encoded.len() == 64 {
                encoded.insert(0, 4);
            }
            if encoded.len() != 65 || encoded[0] != 4 {
                return Err(invalid());
            }
            let recipient = k256::PublicKey::from_sec1_bytes(&encoded).map_err(|_| invalid())?;
            let secret = k256::SecretKey::generate();
            let shared =
                k256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), recipient.as_affine());
            let shared_bytes: [u8; 32] = (*shared.raw_secret_bytes()).into();
            (
                secret.public_key().to_sec1_point(false).as_bytes().to_vec(),
                derive(&shared_bytes, model.signing_algo)?,
                shared_bytes,
                12,
            )
        }
    };
    let mut nonce = vec![0; size];
    OsRng.fill_bytes(&mut nonce);
    let encrypted = if size == 24 {
        XChaCha20Poly1305::new((&key).into())
            .encrypt(nonce.as_slice().into(), Payload { msg: value, aad })
    } else {
        Aes256Gcm::new((&key).into()).encrypt(nonce.as_slice().into(), Payload { msg: value, aad })
    }
    .map_err(|_| invalid())?;
    data.extend(nonce);
    data.extend(encrypted);
    Ok((hex::encode(data), shared_bytes))
}
fn fields(
    target: &mut Value,
    names: &[&str],
    transform: &impl Fn(&str) -> Result<String, VerificationError>,
) -> Result<(), VerificationError> {
    for name in names {
        if let Some(value) = target.get_mut(*name) {
            if let Some(text) = value.as_str() {
                *value = Value::String(transform(text)?);
            } else if !value.is_null() {
                return Err(protocol(
                    "e2ee.decryption_failed",
                    "expected an encrypted string",
                ));
            }
        }
    }
    Ok(())
}
fn response_object(value: &Value) -> Result<(), VerificationError> {
    if value.is_null() || value.is_object() {
        Ok(())
    } else {
        Err(protocol(
            "e2ee.decryption_failed",
            "expected a response object",
        ))
    }
}
fn response_objects(value: Option<&mut Value>) -> Result<&mut [Value], VerificationError> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(&mut []);
    };
    let entries = value
        .as_array_mut()
        .ok_or_else(|| protocol("e2ee.decryption_failed", "expected a response array"))?;
    if entries.iter().any(|v| !v.is_object()) {
        return Err(protocol(
            "e2ee.decryption_failed",
            "expected a response object",
        ));
    }
    Ok(entries)
}
fn objects(value: Option<&mut Value>) -> impl Iterator<Item = &mut Value> {
    value
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
        .filter(|v| v.is_object())
}
fn encrypt_fields(
    target: &mut Value,
    names: &[&str],
    model: &E2eeModelKey,
    aad: &[u8],
    path: &str,
) -> Result<(), VerificationError> {
    for name in names {
        let aad = field_aad(aad, &format!("{path}.{name}"));
        fields(target, &[*name], &|s| encrypt_with_aad(s, model, &aad))?;
    }
    Ok(())
}
fn encrypt_request(
    body: &mut Value,
    model: &E2eeModelKey,
    aad: &[u8],
) -> Result<(), VerificationError> {
    let transform = |s: &str, field: &str| encrypt_with_aad(s, model, &field_aad(aad, field));
    for message in objects(body.get_mut("messages")) {
        if let Some(content) = message.get_mut("content") {
            if content.is_array() {
                *content = Value::String(transform(&content.to_string(), "messages[].content")?);
            } else if let Some(text) = content.as_str() {
                *content = Value::String(transform(text, "messages[].content")?);
            }
        }
        encrypt_fields(
            message,
            &["reasoning_content", "reasoning", "name", "refusal"],
            model,
            aad,
            "messages[]",
        )?;
        if let Some(audio) = message.get_mut("audio") {
            encrypt_fields(audio, &["data"], model, aad, "messages[].audio")?;
        }
        for call in objects(message.get_mut("tool_calls")) {
            if let Some(f) = call.get_mut("function") {
                encrypt_fields(
                    f,
                    &["name", "arguments"],
                    model,
                    aad,
                    "messages[].tool_calls[].function",
                )?;
            }
        }
        if let Some(f) = message.get_mut("function_call") {
            encrypt_fields(
                f,
                &["name", "arguments"],
                model,
                aad,
                "messages[].function_call",
            )?;
        }
    }
    for tool in objects(body.get_mut("tools")) {
        if let Some(f) = tool.get_mut("function") {
            encrypt_fields(f, &["name", "description"], model, aad, "tools[].function")?;
            if let Some(parameters) = f.get_mut("parameters") {
                *parameters = Value::String(transform(
                    &parameters.to_string(),
                    "tools[].function.parameters",
                )?);
            }
        }
    }
    if let Some(f) = body
        .get_mut("tool_choice")
        .and_then(|v| v.get_mut("function"))
    {
        encrypt_fields(f, &["name"], model, aad, "tool_choice.function")?;
    }
    if let Some(f) = body.get_mut("function_call") {
        encrypt_fields(f, &["name"], model, aad, "function_call")?;
    }
    Ok(())
}
pub(crate) fn decrypt_response(
    body: &mut Value,
    key: &ResponseKey,
    streaming: bool,
) -> Result<(), VerificationError> {
    let transform = |s: &str| key.decrypt(s);
    for choice in response_objects(body.get_mut("choices"))? {
        if let Some(message) = choice.get_mut(if streaming { "delta" } else { "message" }) {
            response_object(message)?;
            fields(
                message,
                &["reasoning_content", "reasoning", "refusal"],
                &transform,
            )?;
            if let Some(parts) = message.get_mut("content").and_then(Value::as_array_mut) {
                for part in parts {
                    if !part.is_object() {
                        return Err(protocol(
                            "e2ee.decryption_failed",
                            "expected a content part object",
                        ));
                    }
                    fields(part, &["text"], &transform)?;
                }
            } else {
                fields(message, &["content"], &transform)?;
            }
            if let Some(audio) = message.get_mut("audio") {
                response_object(audio)?;
                fields(audio, &["data"], &transform)?;
            }
            for call in response_objects(message.get_mut("tool_calls"))? {
                if let Some(f) = call.get_mut("function") {
                    response_object(f)?;
                    fields(f, &["name", "arguments"], &transform)?;
                }
            }
            if let Some(f) = message.get_mut("function_call") {
                response_object(f)?;
                fields(f, &["name", "arguments"], &transform)?;
            }
            if streaming {
                if let Some(f) = message.get_mut("nearai_tool_result") {
                    response_object(f)?;
                    fields(f, &["output"], &transform)?;
                }
            }
        }
        if let Some(logprobs) = choice.get_mut("logprobs") {
            response_object(logprobs)?;
            for name in ["content", "refusal"] {
                decrypt_logprobs(logprobs.get_mut(name), key)?;
            }
        }
    }
    Ok(())
}
fn decrypt_logprobs(value: Option<&mut Value>, key: &ResponseKey) -> Result<(), VerificationError> {
    for entry in response_objects(value)? {
        fields(entry, &["token"], &|s| key.decrypt(s))?;
        if let Some(raw) = entry.get_mut("bytes") {
            if let Some(text) = raw.as_str() {
                *raw = serde_json::from_str(&key.decrypt(text)?)
                    .map_err(|_| protocol("e2ee.decryption_failed", "invalid logprob bytes"))?;
            } else if !raw.is_null() {
                return Err(protocol(
                    "e2ee.decryption_failed",
                    "expected encrypted logprob bytes",
                ));
            }
        }
        decrypt_logprobs(entry.get_mut("top_logprobs"), key)?;
    }
    Ok(())
}
/// Encrypted request and a private response key. Caller must authenticate the model key first.
pub struct PreparedE2eeChatRequest {
    pub request: reqwest::Request,
    pub(crate) ctx: ResponseContext,
}
impl PreparedE2eeChatRequest {
    /// Save the v4 endpoint and nonce for verify_model_response before consuming the request.
    pub fn response_context(&self) -> Option<(&'static str, [u8; 16])> {
        self.ctx.v4().map(v4::ResponseCipher::response_context)
    }

    pub fn decrypt_json(&self, bytes: &[u8]) -> Result<Value, InferenceError> {
        let mut value: Value = serde_json::from_slice(bytes).map_err(|_| invalid_response())?;
        if !value.is_object() {
            return Err(invalid_response().into());
        }
        decrypt_response_ctx(&mut value, &self.ctx, false)?;
        Ok(value)
    }
}
pub(crate) fn decrypt_response_ctx(
    value: &mut Value,
    ctx: &ResponseContext,
    stream: bool,
) -> Result<Option<bytes::Bytes>, VerificationError> {
    match ctx {
        ResponseContext::V3(key) => {
            decrypt_response(value, key, stream)?;
            Ok(None)
        }
        ResponseContext::V4(cipher) => {
            let (inner, raw) = v4::decrypt_response_json(value, cipher.as_ref())?;
            *value = inner;
            Ok(Some(raw))
        }
    }
}
pub(crate) fn invalid_response() -> ApiError {
    ApiError::InvalidResponse {
        path: "Chat Completions response".into(),
        expected: "a JSON object with a nonempty id".into(),
        actual: "invalid".into(),
    }
}
pub(crate) fn decode_request(request: &reqwest::Request) -> Result<Value, ApiError> {
    let value = request
        .body()
        .and_then(reqwest::Body::as_bytes)
        .and_then(|b| serde_json::from_slice::<Value>(b).ok());
    match value {
        Some(value)
            if request.method() == reqwest::Method::POST
                && value
                    .get("model")
                    .and_then(Value::as_str)
                    .is_some_and(|m| !m.is_empty() && m != "." && m != "..") =>
        {
            Ok(value)
        }
        _ => Err(ApiError::InvalidInput {
            field: "request".into(),
            reason: "expected a buffered JSON POST with a nonempty model".into(),
            expected: None,
            actual: None,
        }),
    }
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
pub fn prepare_e2ee_chat_request_with_version<'a>(
    request: reqwest::Request,
    model: impl Into<E2eeModelKeys<'a>>,
    version: E2eeVersion,
) -> Result<PreparedE2eeChatRequest, InferenceError> {
    match version {
        E2eeVersion::V3 => prepare_e2ee_v3_chat_request(request, model.into().classical()?),
        E2eeVersion::V4 => prepare_e2ee_v4_request(request, model, Some("/v1/chat/completions")),
    }
}

/// Prepare a Chat request using the default E2EE version.
pub fn prepare_e2ee_chat_request<'a>(
    request: reqwest::Request,
    model: impl Into<E2eeModelKeys<'a>>,
) -> Result<PreparedE2eeChatRequest, InferenceError> {
    prepare_e2ee_chat_request_with_version(request, model, E2eeVersion::default())
}

fn prepare_e2ee_v3_chat_request(
    mut request: reqwest::Request,
    model: &E2eeModelKey,
) -> Result<PreparedE2eeChatRequest, InferenceError> {
    let mut value = decode_request(&request)?;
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
    Ok(PreparedE2eeChatRequest {
        request,
        ctx: ResponseContext::V3(key),
    })
}
impl PreparedE2eeChatRequest {
    /// Decrypt SSE under consumer backpressure. This helper performs no attestation
    /// or receipt verification; retain the original wire bytes separately.
    pub fn decrypt_sse(self, mut source: crate::ByteStream) -> crate::ByteStream {
        use futures_util::StreamExt;
        Box::pin(async_stream::try_stream! {
            let mut decoder = crate::sse::SseDecoder::default();
            let mut events = crate::sse::OpenAiSseStream::new(crate::sse::OpenAiMode::DecryptOnly);
            while let Some(chunk) = source.next().await {
                let chunk = chunk?;
                for record in decoder.push(&chunk, false) {
                    if let Some(out) = events.transform(record, Some(&self.ctx))? {
                        yield out;
                    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn fixed_key(algo: SigningAlgo) -> (ResponseKey, E2eeModelKey) {
        let seed = [7; 32];
        match algo {
            SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => unreachable!("classical fixture"),
            SigningAlgo::Ed25519 => {
                let hash = Sha512::digest(seed);
                let scalar: [u8; 32] = hash[..32].try_into().unwrap();
                (
                    ResponseKey::Ed25519(x25519_dalek::StaticSecret::from(scalar)),
                    E2eeModelKey {
                        signing_algo: algo,
                        public_key: hex::encode(
                            ed25519_dalek::SigningKey::from_bytes(&seed)
                                .verifying_key()
                                .as_bytes(),
                        ),
                    },
                )
            }
            SigningAlgo::Ecdsa => {
                let secret = k256::SecretKey::from_slice(&seed).unwrap();
                let public_key =
                    hex::encode(&secret.public_key().to_sec1_point(false).as_bytes()[1..]);
                (
                    ResponseKey::Ecdsa(secret),
                    E2eeModelKey {
                        signing_algo: algo,
                        public_key,
                    },
                )
            }
        }
    }
    #[test]
    fn decrypts_python_wire_vectors_and_rejects_tampering() {
        let fixtures: Value =
            serde_json::from_str(include_str!("../test-fixtures/e2ee-python.json")).unwrap();
        for case in fixtures["cases"].as_array().unwrap() {
            let algo = if case["algorithm"] == "ed25519" {
                SigningAlgo::Ed25519
            } else {
                SigningAlgo::Ecdsa
            };
            let (key, model) = fixed_key(algo);
            assert_eq!(model.public_key, case["public_key"]);
            let ciphertext = case["ciphertext"].as_str().unwrap();
            assert_eq!(key.decrypt(ciphertext).unwrap(), case["plaintext"]);
            let mut bytes = hex::decode(ciphertext).unwrap();
            *bytes.last_mut().unwrap() ^= 1;
            assert_eq!(
                key.decrypt(&hex::encode(bytes)).unwrap_err().code(),
                "e2ee.decryption_failed"
            );
            assert_eq!(
                key.decrypt(&encrypt("Rust → Python-compatible wire", &model).unwrap())
                    .unwrap(),
                "Rust → Python-compatible wire"
            );
        }
    }
    #[test]
    fn encrypts_supported_fields_without_changing_routing_or_unknown_fields() {
        for algo in [SigningAlgo::Ed25519, SigningAlgo::Ecdsa] {
            let (key, model_key) = fixed_key(algo);
            let original = json!({
                "model": "vendor/model",
                "messages": [{
                    "role": "user", "name": "Alice", "content": [{"type": "text", "text": "secret"}],
                    "reasoning_content": "analysis", "reasoning": "thought", "refusal": "no",
                    "audio": {"data": "audio", "format": "wav"},
                    "tool_calls": [{"id": "call-1", "type": "function", "function": {"name": "run", "arguments": "{}"}}],
                    "function_call": {"name": "legacy", "arguments": "[]"}, "unknown": "preserved"
                }, {"role": "assistant", "content": "answer"}],
                "tools": [{"type": "function", "function": {"name": "run", "description": "desc", "parameters": {"type": "object"}}}],
                "tool_choice": {"type": "function", "function": {"name": "run"}},
                "function_call": {"name": "legacy"}, "temperature": 0.5, "metadata": {"tag": "public"}
            });
            let mut request = reqwest::Request::new(
                reqwest::Method::POST,
                "https://example.com/v1/chat/completions".parse().unwrap(),
            );
            *request.body_mut() = Some(original.to_string().into());
            let prepared =
                prepare_e2ee_chat_request_with_version(request, &model_key, E2eeVersion::V3)
                    .unwrap();
            let aad = request_aad(
                algo,
                prepared.request.headers()["x-client-pub-key"]
                    .to_str()
                    .unwrap(),
            )
            .unwrap();
            let mut encrypted: Value =
                serde_json::from_slice(prepared.request.body().unwrap().as_bytes().unwrap())
                    .unwrap();
            // Every protected field must independently decrypt to its original
            // value. Comparing the complete object also protects routing and
            // extension fields from accidental transformation.
            for (path, field) in [
                ("/messages/0/name", "messages[].name"),
                (
                    "/messages/0/reasoning_content",
                    "messages[].reasoning_content",
                ),
                ("/messages/0/reasoning", "messages[].reasoning"),
                ("/messages/0/refusal", "messages[].refusal"),
                ("/messages/0/audio/data", "messages[].audio.data"),
                (
                    "/messages/0/tool_calls/0/function/name",
                    "messages[].tool_calls[].function.name",
                ),
                (
                    "/messages/0/tool_calls/0/function/arguments",
                    "messages[].tool_calls[].function.arguments",
                ),
                (
                    "/messages/0/function_call/name",
                    "messages[].function_call.name",
                ),
                (
                    "/messages/0/function_call/arguments",
                    "messages[].function_call.arguments",
                ),
                ("/messages/1/content", "messages[].content"),
                ("/tools/0/function/name", "tools[].function.name"),
                (
                    "/tools/0/function/description",
                    "tools[].function.description",
                ),
                ("/tool_choice/function/name", "tool_choice.function.name"),
                ("/function_call/name", "function_call.name"),
            ] {
                let value = encrypted.pointer_mut(path).unwrap();
                assert_ne!(value, original.pointer(path).unwrap(), "{algo}: {path}");
                *value = Value::String(
                    key.decrypt_with_aad(value.as_str().unwrap(), &field_aad(&aad, field))
                        .unwrap(),
                );
            }
            for (path, field) in [
                ("/messages/0/content", "messages[].content"),
                (
                    "/tools/0/function/parameters",
                    "tools[].function.parameters",
                ),
            ] {
                let value = encrypted.pointer_mut(path).unwrap();
                *value = serde_json::from_str(
                    &key.decrypt_with_aad(value.as_str().unwrap(), &field_aad(&aad, field))
                        .unwrap(),
                )
                .unwrap();
            }
            assert_eq!(encrypted, original, "{algo}");
        }
    }
    #[test]
    fn decrypts_tools_reasoning_audio_and_logprobs() {
        for algo in [SigningAlgo::Ed25519, SigningAlgo::Ecdsa] {
            for streaming in [false, true] {
                let (key, model_key) = fixed_key(algo);
                let message_field = if streaming { "delta" } else { "message" };
                let mut message = json!({
                    "role": "assistant", "content": "answer", "reasoning_content": "analysis",
                    "reasoning": "thought", "refusal": "no", "audio": {"data": "audio", "id": "audio-1"},
                    "tool_calls": [{"id": "call-1", "type": "function", "function": {"name": "run", "arguments": "{}"}}],
                    "function_call": {"name": "legacy", "arguments": "[]"}, "unknown": "preserved"
                });
                if streaming {
                    message["nearai_tool_result"] = json!({"output": "output", "id": "result-1"});
                }
                let original = json!({"id": "chat-1", "choices": [{
                    "index": 0, message_field: message, "finish_reason": "stop",
                    "logprobs": {
                        "content": [{"token": "word", "bytes": [1, 2, 3], "logprob": -0.1,
                            "top_logprobs": [{"token": "other", "bytes": [4], "logprob": -0.2}]}],
                        "refusal": [{"token": "no", "bytes": [5], "logprob": -0.3}]
                    }
                }, {"index": 1, message_field: {"content": [{"type": "text", "text": "part"}]}}]});
                let mut encrypted = original.clone();
                for suffix in [
                    "content",
                    "reasoning_content",
                    "reasoning",
                    "refusal",
                    "audio/data",
                    "tool_calls/0/function/name",
                    "tool_calls/0/function/arguments",
                    "function_call/name",
                    "function_call/arguments",
                ] {
                    let path = format!("/choices/0/{message_field}/{suffix}");
                    let value = encrypted.pointer_mut(&path).unwrap();
                    *value = Value::String(encrypt(value.as_str().unwrap(), &model_key).unwrap());
                }
                let path = format!("/choices/1/{message_field}/content/0/text");
                encrypted
                    .pointer_mut(&path)
                    .unwrap()
                    .clone_from(&json!(encrypt("part", &model_key).unwrap()));
                if streaming {
                    encrypted["choices"][0][message_field]["nearai_tool_result"]["output"] =
                        json!(encrypt("output", &model_key).unwrap());
                }
                for path in [
                    "/choices/0/logprobs/content/0",
                    "/choices/0/logprobs/content/0/top_logprobs/0",
                    "/choices/0/logprobs/refusal/0",
                ] {
                    let entry = encrypted.pointer_mut(path).unwrap();
                    entry["token"] =
                        json!(encrypt(entry["token"].as_str().unwrap(), &model_key).unwrap());
                    entry["bytes"] =
                        json!(encrypt(&entry["bytes"].to_string(), &model_key).unwrap());
                }
                decrypt_response(&mut encrypted, &key, streaming).unwrap();
                assert_eq!(encrypted, original, "{algo}, streaming={streaming}");
            }
        }
    }
    #[test]
    fn each_prepared_request_has_fresh_key_and_replaces_encryption_headers() {
        for algo in [SigningAlgo::Ed25519, SigningAlgo::Ecdsa] {
            let (_, model) = fixed_key(algo);
            let request = || {
                let mut r = reqwest::Request::new(
                    reqwest::Method::POST,
                    "https://example.com/v1/chat/completions".parse().unwrap(),
                );
                *r.body_mut() = Some(
                    json!({"model":"vendor/model","messages":[{"content":"private"}]})
                        .to_string()
                        .into(),
                );
                for (n, v) in [
                    ("content-length", "1"),
                    ("x-client-pub-key", "attacker"),
                    ("x-encryption-version", "99"),
                    ("digest", "stale"),
                ] {
                    r.headers_mut().insert(n, v.parse().unwrap());
                }
                r
            };
            let a =
                prepare_e2ee_chat_request_with_version(request(), &model, E2eeVersion::V3).unwrap();
            let b =
                prepare_e2ee_chat_request_with_version(request(), &model, E2eeVersion::V3).unwrap();
            assert_ne!(
                a.request.headers()["x-client-pub-key"],
                b.request.headers()["x-client-pub-key"]
            );
            assert!(!a.request.headers().contains_key("digest"));
            assert!(!a.request.headers().contains_key("content-length"));
            assert_eq!(a.request.headers()["x-encryption-version"], "3");
            let response_key = E2eeModelKey {
                signing_algo: algo,
                public_key: a.request.headers()["x-client-pub-key"]
                    .to_str()
                    .unwrap()
                    .to_owned(),
            };
            let response = json!({"id": "chat-1", "choices": [{"message": {
                "content": encrypt("only request A can read this", &response_key).unwrap()
            }}]})
            .to_string();
            assert_eq!(
                a.decrypt_json(response.as_bytes()).unwrap()["choices"][0]["message"]["content"],
                "only request A can read this"
            );
            assert_eq!(
                b.decrypt_json(response.as_bytes()).unwrap_err().code(),
                "e2ee.decryption_failed"
            );
        }
    }
    #[tokio::test]
    async fn decrypted_sse_propagates_source_and_decoding_errors() {
        use futures_util::StreamExt;

        for (chunk, expected) in [
            (Err(protocol("test.source", "source failed").into()), "test.source"),
            (Ok(bytes::Bytes::from_static(b"data: \xff\n\n")), "api.invalid_response"),
            (Ok(bytes::Bytes::from_static(b"data: {\n\n")), "api.invalid_response"),
            (Ok(bytes::Bytes::from_static(
                b"data: {\"id\":\"chat-1\",\"choices\":[{\"delta\":{\"content\":\"bad\"}}]}\n\n",
            )), "e2ee.decryption_failed"),
        ] {
            let (key, _) = fixed_key(SigningAlgo::Ed25519);
            let prepared = PreparedE2eeChatRequest {
                request: reqwest::Request::new(
                    reqwest::Method::POST,
                    "https://example.com".parse().unwrap(),
                ),
                ctx: ResponseContext::V3(key),
            };
            let source = Box::pin(futures_util::stream::iter([chunk]));
            let mut output = prepared.decrypt_sse(source);
            assert_eq!(output.next().await.unwrap().unwrap_err().code(), expected);
            assert!(output.next().await.is_none());
        }
    }
    #[tokio::test]
    async fn decrypts_fragmented_sse_and_preserves_controls_and_newlines() {
        use futures_util::StreamExt;
        let (_, model) = fixed_key(SigningAlgo::Ed25519);
        let ciphertext = encrypt("🌍", &model).unwrap();
        let source=format!("\u{feff}: heartbeat\r\nid: event-1\r\nevent: error\r\nevent: message\r\ndata: {{\"id\":\"chat-1\",\r\ndata: \"choices\":[{{\"delta\":{{\"content\":\"{ciphertext}\"}}}}]}}\r\n\r\ndata: [DONE]\n\ndata: ignored after [DONE]\n\n");
        let raw = [source.as_bytes(), &[0xff, 0xfe]].concat();
        for chunk_size in [1, raw.len()] {
            let prepared = PreparedE2eeChatRequest {
                request: reqwest::Request::new(
                    reqwest::Method::POST,
                    "https://example.com".parse().unwrap(),
                ),
                ctx: ResponseContext::V3(fixed_key(SigningAlgo::Ed25519).0),
            };
            let chunks: Vec<_> = raw
                .chunks(chunk_size)
                .map(|chunk| Ok(bytes::Bytes::copy_from_slice(chunk)))
                .collect();
            let input = Box::pin(futures_util::stream::iter(chunks));
            let mut output = prepared.decrypt_sse(input);
            let mut bytes = Vec::new();
            while let Some(chunk) = output.next().await {
                bytes.extend_from_slice(&chunk.unwrap());
            }
            assert!(bytes.ends_with(&[0xff, 0xfe]));
            let output = std::str::from_utf8(&bytes[..bytes.len() - 2]).unwrap();
            assert!(output.starts_with(
                ": heartbeat\r\nid: event-1\r\nevent: error\r\nevent: message\r\ndata: "
            ));
            assert!(output.contains("🌍"));
            assert!(output.ends_with("\r\n\r\ndata: [DONE]\n\ndata: ignored after [DONE]\n\n"));
        }
    }
    #[test]
    fn v3_vectors_and_strict_responses() {
        let fixture: Value =
            serde_json::from_str(include_str!("../../test-fixtures/e2ee-v3.json")).unwrap();
        for vector in fixture["vectors"].as_array().unwrap() {
            let algo = if vector["signing_algo"] == "ecdsa" {
                SigningAlgo::Ecdsa
            } else {
                SigningAlgo::Ed25519
            };
            let seed = hex::decode(vector["model_secret"].as_str().unwrap()).unwrap();
            let key = match algo {
                SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => unreachable!("classical fixture"),
                SigningAlgo::Ecdsa => {
                    ResponseKey::Ecdsa(k256::SecretKey::from_slice(&seed).unwrap())
                }
                SigningAlgo::Ed25519 => {
                    let hash = Sha512::digest(&seed);
                    ResponseKey::Ed25519(x25519_dalek::StaticSecret::from(
                        <[u8; 32]>::try_from(&hash[..32]).unwrap(),
                    ))
                }
            };
            let public = vector["reply_public"].as_str().unwrap();
            let aad = field_aad(
                &request_aad(algo, public).unwrap(),
                vector["field"].as_str().unwrap(),
            );
            assert_eq!(hex::encode(&aad), vector["aad"]);
            let cipher = vector["ciphertext"].as_str().unwrap();
            assert_eq!(
                key.decrypt_with_aad(cipher, &aad).unwrap(),
                vector["plaintext"]
            );
            if algo == SigningAlgo::Ecdsa {
                assert_eq!(
                    field_aad(
                        &request_aad(algo, &public[2..]).unwrap(),
                        vector["field"].as_str().unwrap()
                    ),
                    aad
                );
            }
            let model = E2eeModelKey {
                signing_algo: algo,
                public_key: vector["model_public"].as_str().unwrap().into(),
            };
            let encrypted =
                encrypt_with_aad(vector["plaintext"].as_str().unwrap(), &model, &aad).unwrap();
            assert_eq!(
                key.decrypt_with_aad(&encrypted, &aad).unwrap(),
                vector["plaintext"]
            );
            let mut suite = aad.clone();
            suite[22] = 255;
            for wrong in [
                vec![],
                suite,
                field_aad(
                    &request_aad(algo, &model.public_key).unwrap(),
                    "messages[].content",
                ),
                field_aad(
                    &request_aad(algo, public).unwrap(),
                    "tool_choice.function.name",
                ),
            ] {
                assert!(key.decrypt_with_aad(cipher, &wrong).is_err());
            }
            for mut body in [
                json!({"choices":[{"message":{},"logprobs":{"content":[{"bytes":[115]}]}}]}),
                json!({"choices":[{"message":{"tool_calls":[{"function":{"arguments":"{}"}}]}}]}),
                json!({"choices":[{"message":{"tool_calls":[{"function":{"arguments":{"secret":true}}}]}}]}),
            ] {
                assert!(decrypt_response(&mut body, &key, false).is_err());
            }
        }
    }

    #[test]
    fn v3_validates_rich_content_parts() {
        for algo in [SigningAlgo::Ecdsa, SigningAlgo::Ed25519] {
            let (key, model) = fixed_key(algo);
            let part = json!({"type": "text", "text": encrypt("answer", &model).unwrap()});
            for streaming in [false, true] {
                let field = if streaming { "delta" } else { "message" };
                let mut body = json!({"choices": [{field: {"content": [part]}}]});
                decrypt_response(&mut body, &key, streaming).unwrap();
                assert_eq!(
                    body["choices"][0][field]["content"],
                    json!([{"type":"text","text":"answer"}])
                );
                let mut empty = json!({"choices": [{field: {"content": []}}]});
                decrypt_response(&mut empty, &key, streaming).unwrap();
                assert_eq!(empty["choices"][0][field]["content"], json!([]));
                for invalid in [
                    json!("plaintext"),
                    json!(0),
                    json!(true),
                    Value::Null,
                    json!(["nested"]),
                ] {
                    let mut body = json!({"choices": [{field: {"content": [part, invalid]}}]});
                    assert_eq!(
                        decrypt_response(&mut body, &key, streaming)
                            .unwrap_err()
                            .code(),
                        "e2ee.decryption_failed"
                    );
                }
            }
        }
    }
    #[tokio::test]
    async fn v3_rejects_malformed_response_containers_in_json_and_sse() {
        use futures_util::StreamExt;
        for algo in [SigningAlgo::Ecdsa, SigningAlgo::Ed25519] {
            for mut choice in [
                json!({"message":{"tool_calls":{"function":{"arguments":"plaintext"}}}}),
                json!({"message":{"tool_calls":[null]}}),
                json!({"message":{"tool_calls":[{"function":["plaintext"]}]}}),
                json!({"message":{"audio":[{"data":"plaintext"}]}}),
                json!({"message":{"function_call":["plaintext"]}}),
                json!({"logprobs":[]}),
                json!({"logprobs":{"content":{"token":"plaintext"}}}),
                json!({"logprobs":{"content":[null]}}),
                json!({"logprobs":{"content":[{"top_logprobs":{"token":"plaintext"}}]}}),
            ] {
                let (key, _) = fixed_key(algo);
                let prepared = PreparedE2eeChatRequest {
                    request: reqwest::Request::new(
                        reqwest::Method::POST,
                        "https://example.test".parse().unwrap(),
                    ),
                    ctx: ResponseContext::V3(key),
                };
                let body = json!({"id":"chat-containers","choices":[choice.clone()]});
                assert!(
                    prepared.decrypt_json(body.to_string().as_bytes()).is_err(),
                    "accepted malformed container: {body}"
                );
                if let Some(message) = choice.as_object_mut().unwrap().remove("message") {
                    choice["delta"] = message;
                }
                let chunk = json!({"id":"chat-containers","choices":[choice]});
                let input = Box::pin(futures_util::stream::iter([Ok(bytes::Bytes::from(
                    format!("data: {chunk}\n\n"),
                ))]));
                let mut output = prepared.decrypt_sse(input);
                assert!(output.next().await.unwrap().is_err());
            }
            let (key, _) = fixed_key(algo);
            let mut valid = json!({"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call-1"}],"audio":null},"logprobs":null}]});
            decrypt_response(&mut valid, &key, true).unwrap();
        }
    }
}
