//! Post-quantum v4 requests. InferenceClient uses the configured model policy.
use std::time::{SystemTime, UNIX_EPOCH};

use super::Profile;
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
use sha2::{Digest, Sha512};

use crate::{
    inference::e2ee::v4::{self, ResponseCipher},
    inference::{e2ee::remove_e2ee_headers, protocol::remove_body_headers},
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

impl Profile {
    fn suite(self) -> u8 {
        match self {
            Self::MlDsa65 => 3,
            Self::MlDsa87 => 4,
        }
    }

    pub(crate) fn verify_model_keys(
        self,
        report: &crate::ModelAttestation,
        model: &str,
        nonce: &str,
        tls: Option<&str>,
        data: &[u8],
    ) -> Result<ModelKeys, VerificationError> {
        let mismatch = || VerificationError::ReportDataMismatch {
            binding: "ephemeral_model",
        };
        let key = |value: Option<&str>| {
            crate::utils::decode_hex(value.ok_or_else(mismatch)?).map_err(|_| mismatch())
        };
        let fixed = |value: &str| -> Result<[u8; 32], VerificationError> {
            key(Some(value))?.try_into().map_err(|_| mismatch())
        };

        self.verify_binding(
            model,
            &key(report.encryption_public_key.as_deref())?,
            &key(report.signing_public_key.as_deref())?,
            &fixed(nonce)?,
            tls.map(fixed).transpose()?.as_ref(),
            data,
        )
        .map_err(|_| mismatch())
    }

    /// Check a client-selected profile and challenge against the 64 bytes
    /// in the verified quote. Public keys and TLS SPKI digest are raw bytes.
    fn verify_binding(
        self,
        model: &str,
        encryption: &[u8],
        signing: &[u8],
        nonce: &[u8; 32],
        tls: Option<&[u8; 32]>,
        report_data: &[u8],
    ) -> Result<ModelKeys, VerificationError> {
        let (keys, data) = self.model_keys(model, encryption, signing)?;
        let mut hash = Sha512::new_with_prefix(&data);
        hash.update([u8::from(tls.is_some())]);
        if let Some(fp) = tls {
            hash.update(fp);
        }
        hash.update(nonce);
        if &hash.finalize()[..] != report_data {
            return Err(invalid());
        }

        Ok(keys)
    }

    pub(crate) fn model_keys(
        self,
        model: &str,
        encryption: &[u8],
        signing: &[u8],
    ) -> Result<(ModelKeys, Vec<u8>), VerificationError> {
        if model.is_empty() || encryption.len() != 1216 || signing.len() != self.signing_key_len() {
            return Err(invalid());
        }
        let length = u32::try_from(model.len()).map_err(|_| invalid())?;
        let domain = format!("nearai-ephemeral-xwing-{}-model-key-v1\0", self.name());
        let data = [
            domain.as_bytes(),
            encryption,
            signing,
            &length.to_be_bytes(),
            model.as_bytes(),
        ]
        .concat();
        let digest = Sha512::new_with_prefix(b"nearai-e2ee-bundle-v1\0")
            .chain_update(&data)
            .finalize()
            .into();
        let keys = ModelKeys {
            profile: self,
            model: model.into(),
            digest,
            encryption: encryption.to_owned(),
        };

        Ok((keys, data))
    }
}

#[derive(Clone)]
pub(crate) struct ModelKeys {
    profile: Profile,
    model: String,
    digest: [u8; 64],
    encryption: Vec<u8>,
}

impl ModelKeys {
    pub(crate) fn pin(&self) -> String {
        format!("{:02x}{}", self.profile.suite(), hex::encode(self.digest))
    }

    pub(crate) fn prepare_at(
        &self,
        mut request: reqwest::Request,
        path: &'static str,
        value: &Value,
    ) -> Result<(reqwest::Request, Pending), InferenceError> {
        let raw = request
            .body()
            .and_then(reqwest::Body::as_bytes)
            .ok_or_else(invalid)?;
        if request.method() != reqwest::Method::POST || value["model"].as_str() != Some(&self.model)
        {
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
            self.profile.suite(),
            &self.digest,
            path,
            &self.model,
            stream,
        );
        let public =
            <XWing as Kem>::PublicKey::from_bytes(&self.encryption).map_err(|_| invalid())?;
        let (enc, mut sender) =
            hpke::setup_sender::<AesGcm256, HkdfSha256, XWing>(&OpModeS::Base, &public, &aad)
                .map_err(|_| invalid())?;
        let ciphertext = sender.seal(&frame, &aad).map_err(|_| invalid())?;
        let blob = hex::encode([enc.to_bytes().as_slice(), &ciphertext].concat());

        let mut outer = json!({
            "model": self.model,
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
            ("x-signing-algo", self.profile.name()),
            ("x-key-mode", "ephemeral"),
            ("x-no-aliasing", "true"),
            ("x-model-pub-key", self.pin().as_str()),
        ] {
            headers.insert(name, value.parse().map_err(|_| invalid())?);
        }
        *request.body_mut() = Some(body.into());
        let pending = Pending {
            sender,
            receipt: ReceiptContext {
                profile: self.profile,
                digest: self.digest,
                id,
                path,
                stream,
            },
        };
        Ok((request, pending))
    }
}

struct ReceiptContext {
    profile: Profile,
    digest: [u8; 64],
    id: [u8; 16],
    path: &'static str,
    stream: bool,
}

pub(crate) struct Pending {
    sender: AeadCtxS<AesGcm256, HkdfSha256, XWing>,
    receipt: ReceiptContext,
}

impl ResponseCipher for Pending {
    fn is_pq(&self) -> bool {
        true
    }

    fn response_context(&self) -> (&'static str, [u8; 16]) {
        (self.receipt.path, self.receipt.id)
    }

    fn streaming(&self) -> bool {
        self.receipt.stream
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
        let ctx = &self.receipt;
        let suite = ctx.profile.suite();
        let info = |label: &[u8]| [label, &[suite], &ctx.id, &salt].concat();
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
            &ctx.digest,
            &ctx.id,
            &salt,
            ctx.path,
            ctx.stream,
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

pub(crate) fn verify_model_receipt(
    profile: Profile,
    attestation: &crate::VerifiedModelAttestation,
    signature: &crate::CompletionSignature,
    path: &str,
    nonce: &[u8; 16],
    request: &[u8],
    response: &[u8],
) -> Result<(), VerificationError> {
    let mismatch = || VerificationError::SignaturePayloadMismatch {
        reason: "text_mismatch",
    };
    let envelope: Value = serde_json::from_slice(request).map_err(|_| mismatch())?;
    let model = envelope["model"].as_str().ok_or_else(mismatch)?;
    let stream = match envelope.get("stream") {
        Some(Value::Bool(flag)) => *flag,
        None => false,
        _ => return Err(mismatch()),
    };
    let pin = hex::decode(attestation.model_key_id.as_deref().ok_or_else(mismatch)?)
        .map_err(|_| mismatch())?;
    if pin.len() != 65
        || pin[0] != profile.suite()
        || attestation.report.model_name.as_deref() != Some(model)
        || !envelope["encrypted_request"].is_string()
        || v4::resolve_endpoint_path(path).ok() != Some(path)
    {
        return Err(mismatch());
    }

    let signing = hex::decode(
        attestation
            .signing_public_key
            .as_deref()
            .ok_or_else(mismatch)?,
    )
    .map_err(|_| mismatch())?;
    let address = hex::encode(Sha512::digest(&signing));
    let text = json!([
        "nearai-e2ee-receipt-v1",
        profile.name(),
        address,
        hex::encode(&pin[1..]),
        hex::encode(nonce),
        path,
        model,
        stream,
        "success",
        hex::encode(Sha512::digest(request)),
        hex::encode(Sha512::digest(response))
    ])
    .to_string();
    let invalid_signature = || VerificationError::SignatureInvalid {
        signing_algo: signature.signer.signing_algo,
    };
    if signature.signed_text != text || signature.signer.signing_address != address {
        return Err(invalid_signature());
    }
    let bytes = crate::utils::decode_hex(&signature.signature).map_err(|_| invalid_signature())?;
    profile
        .verify(&signing, &text, &bytes)
        .map_err(|_| invalid_signature())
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
            serde_json::from_str(include_str!("../../../test-fixtures/pq-interop.json")).unwrap();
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
    fn shared_report_and_pin_vectors() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../../test-fixtures/pq-v4.json")).unwrap();

        for case in cases {
            let profile = match case["algorithm"].as_str().unwrap() {
                "ml-dsa-65" => Profile::MlDsa65,
                "ml-dsa-87" => Profile::MlDsa87,
                _ => panic!("unknown suite"),
            };
            let model = case["model"].as_str().unwrap();
            let encryption = [0x11; 1216];
            let signing = vec![0x22; case["signing_size"].as_u64().unwrap() as usize];
            let report = hex::decode(case["report_data"].as_str().unwrap()).unwrap();
            let tls = case["tls"].as_bool().unwrap().then_some([0x44; 32]);
            let verify = |model, signing: &[u8], nonce| {
                profile.verify_binding(model, &encryption, signing, nonce, tls.as_ref(), &report)
            };

            let keys = verify(model, &signing, &[0x33; 32]).unwrap();

            assert_eq!(keys.pin(), case["pin"]);
            assert!(verify(model, &signing, &[0; 32]).is_err());
            assert!(verify("other", &signing, &[0x33; 32]).is_err());
            assert!(verify(model, &signing[1..], &[0x33; 32]).is_err());
        }
    }

    #[test]
    fn response_key_is_bound_to_the_request_context() {
        for profile in [Profile::MlDsa65, Profile::MlDsa87] {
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
