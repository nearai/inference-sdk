//! X-Wing request encryption and authenticated v4 response frames.
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{algorithms::PqProfile, encryption::pq_model_key::PqModelKeys};
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit,
};
use hpke::{
    aead::{AeadCtxS, AesGcm256},
    kdf::HkdfSha256,
    kem::XWing,
    Deserializable, Kem, OpModeS, Serializable,
};
use rand::{rngs::OsRng, RngCore};
use serde_json::{json, Value};

use crate::{
    encryption::remove_e2ee_headers,
    encryption::v4::{self, ResponseCipher},
    inference::protocol::remove_body_headers,
    utils::errors::protocol,
    ApiError, ApiResource, ByteStream, InferenceError, VerificationError,
};

const MAX_RESPONSE_BYTES: usize = 64 << 20;

pub(crate) fn check_response_size(bytes: usize) -> Result<(), ApiError> {
    if bytes > MAX_RESPONSE_BYTES {
        return Err(ApiError::BodyTooLarge {
            resource: ApiResource::Completion,
        });
    }
    Ok(())
}

// Bound the entire encrypted body before any buffering, even with receipts disabled.
pub(crate) fn bounded_response(source: ByteStream) -> ByteStream {
    use futures_util::StreamExt;
    let mut size = 0;
    Box::pin(source.map(move |chunk| {
        let chunk = chunk?;
        size += chunk.len();
        check_response_size(size)?;
        Ok(chunk)
    }))
}

pub(crate) fn validate_response_id(value: &Value) -> Result<(), ApiError> {
    let id = value.as_str().unwrap_or_default();
    if matches!(id, "" | "." | "..")
        || id.len() > 255
        || !id
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_' | b'.' | b':'))
    {
        return Err(crate::inference::protocol::invalid_response());
    }
    Ok(())
}

// Some providers emit a placeholder before assigning a completion ID.
pub(crate) fn remove_placeholder_id(fields: &mut serde_json::Map<String, Value>) -> bool {
    if fields
        .get("id")
        .is_some_and(|v| v.is_null() || v.as_str().is_some_and(|s| s.trim().is_empty()))
    {
        fields.remove("id");
        return true;
    }
    false
}

fn invalid() -> VerificationError {
    protocol(
        "e2ee.decryption_failed",
        "invalid PQ v4 binding or ciphertext",
    )
}

pub(crate) fn prepare_request(
    keys: &PqModelKeys,
    mut request: reqwest::Request,
    path: &'static str,
    value: &Value,
) -> Result<(reqwest::Request, Pending), InferenceError> {
    let raw = request
        .body()
        .and_then(reqwest::Body::as_bytes)
        .ok_or_else(invalid)?;
    if request.method() != reqwest::Method::POST || value["model"].as_str() != Some(&keys.model) {
        return Err(invalid().into());
    }
    let stream = match value.get("stream") {
        None => false,
        Some(Value::Bool(flag)) if v4::supports_stream(path) => *flag,
        _ => return Err(invalid().into()),
    };

    let mut id = [0; 16];
    OsRng.fill_bytes(&mut id);
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid())?
        .as_secs();
    let frame = v4::encode_request_frame(time, &id, raw)?;
    let aad = v4::request_aad(
        keys.profile.suite(),
        &keys.digest,
        path,
        &keys.model,
        stream,
    );
    let public = <XWing as Kem>::PublicKey::from_bytes(&keys.encryption).map_err(|_| invalid())?;
    let (enc, mut sender) =
        hpke::setup_sender::<AesGcm256, HkdfSha256, XWing>(&OpModeS::Base, &public, &aad)
            .map_err(|_| invalid())?;
    let ciphertext = sender.seal(&frame, &aad).map_err(|_| invalid())?;
    let blob = hex::encode([enc.to_bytes().as_slice(), &ciphertext].concat());

    let mut outer = json!({
        "model": keys.model,
        "encrypted_request": blob,
    });
    if v4::supports_stream(path) {
        outer["stream"] = Value::Bool(stream);
    }
    let body = outer.to_string();
    let headers = request.headers_mut();
    remove_body_headers(headers);
    remove_e2ee_headers(headers);
    for (name, value) in [
        ("content-type", "application/json"),
        ("x-encryption-version", "4"),
        ("x-signing-algo", keys.profile.name()),
        ("x-key-mode", "ephemeral"),
        ("x-no-aliasing", "true"),
        ("x-model-pub-key", keys.pin().as_str()),
    ] {
        headers.insert(name, value.parse().map_err(|_| invalid())?);
    }
    *request.body_mut() = Some(body.into());
    let pending = Pending {
        sender,
        profile: keys.profile,
        digest: keys.digest,
        id,
        path,
        stream,
    };
    Ok((request, pending))
}

pub(crate) struct Pending {
    sender: AeadCtxS<AesGcm256, HkdfSha256, XWing>,
    profile: PqProfile,
    digest: [u8; 64],
    id: [u8; 16],
    path: &'static str,
    stream: bool,
}

impl ResponseCipher for Pending {
    fn is_pq(&self) -> bool {
        true
    }

    fn response_context(&self) -> (&'static str, [u8; 16]) {
        (self.path, self.id)
    }

    fn streaming(&self) -> bool {
        self.stream
    }

    fn open_frame(
        &self,
        blob: &[u8],
        salt: [u8; 16],
        kind: u8,
        seq: u64,
        last: bool,
    ) -> Result<Vec<u8>, VerificationError> {
        if seq >= u64::from(u32::MAX) {
            return Err(invalid());
        }
        let suite = self.profile.suite();
        let info = |label: &[u8]| [label, &[suite], &self.id, &salt].concat();
        let mut key = [0; 32];
        let mut nonce = [0; 12];
        self.sender
            .export(&info(b"nearai-e2ee-response-key-v4\0"), &mut key)
            .map_err(|_| invalid())?;
        self.sender
            .export(&info(b"nearai-e2ee-response-nonce-v4\0"), &mut nonce)
            .map_err(|_| invalid())?;
        for (dst, byte) in nonce[4..].iter_mut().zip(seq.to_be_bytes()) {
            *dst ^= byte;
        }
        let aad = v4::response_aad(
            suite,
            &self.digest,
            &self.id,
            &salt,
            self.path,
            self.stream,
            kind,
            seq,
            last,
        );
        Aes256Gcm::new((&key).into())
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: &blob[16..],
                    aad: &aad,
                },
            )
            .map_err(|_| invalid())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_receipt_requires_a_valid_path_segment() {
        for id in [json!("a-1._:"), json!("x".repeat(255))] {
            validate_response_id(&id).unwrap();
        }
        for id in [
            json!(""),
            json!("."),
            json!(".."),
            json!("a/b"),
            json!("é"),
            json!("x".repeat(256)),
        ] {
            assert!(validate_response_id(&id).is_err());
        }
    }

    #[tokio::test]
    async fn ciphertext_budget_spans_all_chunks() {
        use futures_util::{stream, TryStreamExt};
        let block = bytes::Bytes::from(vec![0; 1 << 20]);
        let chunks = stream::iter((0..65).map(move |_| Ok(block.clone())));
        let mut body = bounded_response(Box::pin(chunks));
        for _ in 0..64 {
            assert!(body.try_next().await.unwrap().is_some());
        }
        assert_eq!(
            body.try_next().await.unwrap_err().code(),
            "api.body_too_large"
        );
    }

    #[test]
    fn shared_request_aad() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../../../test-fixtures/pq-interop.json"))
                .unwrap();
        for case in cases {
            let pin = hex::decode(case["pin"].as_str().unwrap()).unwrap();
            let aad = v4::request_aad(
                pin[0],
                &pin[1..],
                case["path"].as_str().unwrap(),
                case["model"].as_str().unwrap(),
                case["stream"].as_bool().unwrap(),
            );

            assert_eq!(hex::encode(aad), case["request_info"]);
        }
    }

    #[test]
    fn response_key_is_bound_to_the_request_context() {
        for profile in [PqProfile::MlDsa65, PqProfile::MlDsa87] {
            let (secret, public) = XWing::gen_keypair();
            let suite = profile.suite();
            let aad = v4::request_aad(suite, &[0x55; 64], "/v1/chat/completions", "model", false);
            let setup = || {
                hpke::setup_sender::<AesGcm256, HkdfSha256, XWing>(&OpModeS::Base, &public, &aad)
                    .unwrap()
            };
            let (enc, mut sender) = setup();
            let (other_enc, other_sender) = setup();
            let sealed = sender.seal(b"request", &aad).unwrap();

            let receive = |enc| {
                hpke::setup_receiver::<AesGcm256, HkdfSha256, XWing>(
                    &hpke::OpModeR::Base,
                    &secret,
                    enc,
                    &aad,
                )
                .unwrap()
            };
            assert!(receive(&other_enc).open(&sealed, &aad).is_err());
            let mut receiver = receive(&enc);
            assert_eq!(receiver.open(&sealed, &aad).unwrap(), b"request");

            // Hold the request nonce and response salt constant across both contexts.
            let info = [
                b"nearai-e2ee-response-key-v4\0".as_slice(),
                &[suite],
                &[1; 16],
                &[2; 16],
            ]
            .concat();
            let mut response_key = [0; 32];
            let mut client_key = [0; 32];
            let mut other_key = [0; 32];
            receiver.export(&info, &mut response_key).unwrap();
            sender.export(&info, &mut client_key).unwrap();
            other_sender.export(&info, &mut other_key).unwrap();

            assert_eq!(client_key, response_key);
            assert_ne!(other_key, response_key);
        }
    }
}
