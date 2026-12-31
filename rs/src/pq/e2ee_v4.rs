//! Post-quantum v4 requests. InferenceClient uses the configured model policy.
use std::time::{SystemTime, UNIX_EPOCH};

use super::{verify_signature, MlDsa65, MlDsa87, Profile};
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
    e2ee::v4::{self as v4, ResponseCipher, V4SseState},
    e2ee::{remove_body_headers, remove_e2ee_headers},
    errors::protocol,
    sse::{SseDecoder, SseRecord},
    InferenceError, VerificationError,
};

pub(crate) fn invalid() -> VerificationError {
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
            crate::util::decode_hex(value.ok_or_else(mismatch)?).map_err(|_| mismatch())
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
    pub fn verify_binding(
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
        let size = match self {
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        };
        if model.is_empty() || encryption.len() != 1216 || signing.len() != size {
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
            signing: signing.to_owned(),
        };

        Ok((keys, data))
    }
}

#[derive(Clone)]
pub struct ModelKeys {
    profile: Profile,
    model: String,
    digest: [u8; 64],
    encryption: Vec<u8>,
    signing: Vec<u8>,
}

impl ModelKeys {
    pub fn pin(&self) -> String {
        format!("{:02x}{}", self.profile.suite(), hex::encode(self.digest))
    }

    /// Encrypt a buffered POST and retain its original signer for receipt verification.
    #[cfg(test)]
    pub fn prepare(
        &self,
        request: reqwest::Request,
    ) -> Result<(reqwest::Request, Pending), InferenceError> {
        let path = v4::resolve_endpoint_path(request.url().path())?;
        let raw = request
            .body()
            .and_then(reqwest::Body::as_bytes)
            .ok_or_else(invalid)?;
        let value = serde_json::from_slice(raw).map_err(|_| invalid())?;
        self.prepare_at(request, path, &value)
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
        let request_hash = hex::encode(Sha512::digest(body.as_bytes()));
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
                keys: self.clone(),
                id,
                path,
                stream,
                request_hash,
            },
        };
        Ok((request, pending))
    }
}

struct ReceiptContext {
    keys: ModelKeys,
    id: [u8; 16],
    path: &'static str,
    stream: bool,
    request_hash: String,
}

pub struct Pending {
    sender: AeadCtxS<AesGcm256, HkdfSha256, XWing>,
    receipt: ReceiptContext,
}

impl ResponseCipher for Pending {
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
        let suite = ctx.keys.profile.suite();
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
            &ctx.keys.digest,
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

impl Pending {
    pub fn open_json(
        self,
        body: &[u8],
    ) -> Result<(Value, bytes::Bytes, ReceiptCheck), VerificationError> {
        let outer = serde_json::from_slice(body).map_err(|_| invalid())?;
        let (value, raw) = v4::decrypt_response_json(&outer, &self)?;
        Ok((
            value,
            raw,
            ReceiptCheck {
                ctx: self.receipt,
                response_hash: hex::encode(Sha512::digest(body)),
            },
        ))
    }

    pub fn into_stream(self) -> Result<Stream, VerificationError> {
        if !self.streaming() {
            return Err(invalid());
        }
        Ok(Stream {
            pending: self,
            decoder: SseDecoder::default(),
            state: V4SseState::default(),
            hash: Sha512::new(),
            first: true,
            done: false,
            failed: false,
        })
    }
}

pub struct Stream {
    pending: Pending,
    decoder: SseDecoder,
    state: V4SseState,
    hash: Sha512,
    first: bool,
    done: bool,
    failed: bool,
}

impl Stream {
    /// Supply the unmodified bytes, including SSE delimiters, in transport order.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<Value>, InferenceError> {
        if self.failed {
            return Err(invalid().into());
        }
        self.failed = true;
        self.hash.update(chunk);
        let mut values = Vec::new();
        for record in self.decoder.push(chunk, false) {
            let event = SseRecord::parse(&record, &mut self.first)?;
            if event.event == Some("error") {
                return Err(invalid().into());
            }
            if event.data_lines == 0 {
                continue;
            }
            if self.done {
                return Err(invalid().into());
            }
            if event.data == "[DONE]" {
                self.state.on_done()?;
                self.done = true;
                continue;
            }
            let mut value = serde_json::from_str(&event.data).map_err(|_| invalid())?;
            if self.state.transform_event(&mut value, &self.pending)? {
                values.push(value);
            }
        }
        self.failed = false;
        Ok(values)
    }

    pub fn finish(mut self) -> Result<ReceiptCheck, InferenceError> {
        if self.failed || !self.decoder.push(&[], true).is_empty() {
            return Err(invalid().into());
        }
        self.state.finish()?;
        Ok(ReceiptCheck {
            ctx: self.pending.receipt,
            response_hash: hex::encode(self.hash.finalize()),
        })
    }
}

/// Verify this receipt after the complete response has been consumed.
#[must_use = "the inference receipt still needs to be verified"]
pub struct ReceiptCheck {
    ctx: ReceiptContext,
    response_hash: String,
}

impl ReceiptCheck {
    /// Retain only the transcript and signing identity for later verification.
    pub fn record(&self, id: String) -> Record {
        let ctx = &self.ctx;
        let keys = &ctx.keys;
        let transcript = Transcript {
            profile: keys.profile,
            signing: &keys.signing,
            bundle: &keys.digest,
            nonce: &ctx.id,
            path: ctx.path,
            model: &keys.model,
            stream: ctx.stream,
        };
        transcript.record(id, &ctx.request_hash, &self.response_hash)
    }
}

struct Transcript<'a> {
    profile: Profile,
    signing: &'a [u8],
    bundle: &'a [u8],
    nonce: &'a [u8; 16],
    path: &'a str,
    model: &'a str,
    stream: bool,
}

impl Transcript<'_> {
    fn record(&self, id: String, request_hash: &str, response_hash: &str) -> Record {
        let algorithm = self.profile.name();
        let address = hex::encode(Sha512::digest(self.signing));
        let text = json!([
            "nearai-e2ee-receipt-v1",
            algorithm,
            address,
            hex::encode(self.bundle),
            hex::encode(self.nonce),
            self.path,
            self.model,
            self.stream,
            "success",
            request_hash,
            response_hash
        ])
        .to_string();

        Record {
            id,
            algorithm: algorithm.into(),
            public_key: hex::encode(self.signing),
            text,
        }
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
    let transcript = Transcript {
        profile,
        signing: &signing,
        bundle: &pin[1..],
        nonce,
        path,
        model,
        stream,
    };
    let record = transcript.record(
        String::new(),
        &hex::encode(Sha512::digest(request)),
        &hex::encode(Sha512::digest(response)),
    );

    record.verify_signature(signature, attestation.evidence.signer.signing_algo)
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Record {
    pub id: String,
    pub algorithm: String,
    pub public_key: String,
    pub text: String,
}

impl Record {
    pub(crate) fn verify_signature(
        &self,
        signature: &crate::CompletionSignature,
        signing_algo: crate::SigningAlgo,
    ) -> Result<(), VerificationError> {
        let invalid_signature = || VerificationError::SignatureInvalid { signing_algo };
        if signature.kind != crate::CompletionSignatureKind::ProviderTee
            || signature.signer.signing_algo != signing_algo
        {
            return Err(invalid_signature());
        }

        let bytes =
            crate::util::decode_hex(&signature.signature).map_err(|_| invalid_signature())?;
        self.verify(
            &signing_algo.to_string(),
            &signature.signer.signing_address,
            &signature.signed_text,
            &bytes,
        )
        .map_err(|_| invalid_signature())
    }

    pub fn verify(
        &self,
        algorithm: &str,
        address: &str,
        text: &str,
        signature: &[u8],
    ) -> Result<(), VerificationError> {
        let key = hex::decode(&self.public_key).map_err(|_| invalid())?;
        if algorithm != self.algorithm
            || text != self.text
            || address != hex::encode(Sha512::digest(&key))
        {
            return Err(invalid());
        }
        match algorithm {
            "ml-dsa-65" => verify_signature::<MlDsa65>(&key, text, signature),
            "ml-dsa-87" => verify_signature::<MlDsa87>(&key, text, signature),
            _ => return Err(invalid()),
        }
        .map_err(|_| invalid())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_transcripts() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../../test-fixtures/pq-interop.json")).unwrap();
        for case in cases {
            let receipt = &case["receipt"];
            let record = Record {
                id: "r.1".into(),
                algorithm: case["algorithm"].as_str().unwrap().into(),
                public_key: case["signing_key"].as_str().unwrap().into(),
                text: receipt["text"].as_str().unwrap().into(),
            };
            let data = serde_json::to_string(&record).unwrap();
            let loaded: Record = serde_json::from_str(&data).unwrap();
            let address = receipt["signing_address"].as_str().unwrap();
            let signature = hex::decode(receipt["signature"].as_str().unwrap()).unwrap();

            loaded
                .verify(&record.algorithm, address, &record.text, &signature)
                .unwrap();
            assert!(loaded
                .verify(&record.algorithm, address, "", &signature)
                .is_err());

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

    fn check_response(
        receiver: &hpke::aead::AeadCtxR<AesGcm256, HkdfSha256, XWing>,
        pending: Pending,
        omit_done: bool,
    ) {
        let ctx = &pending.receipt;
        let suite = ctx.keys.profile.suite();
        let salt = [0x54; 16];
        let info = |label: &[u8]| [label, &[suite], &ctx.id, &salt].concat();
        let mut key = [0; 32];
        let mut nonce = [0; 12];
        receiver
            .export(&info(b"nearai-e2ee-response-key-v4\0"), &mut key)
            .unwrap();
        receiver
            .export(&info(b"nearai-e2ee-response-nonce-v4\0"), &mut nonce)
            .unwrap();
        let seal = |kind, seq: u64, body: Value| {
            let mut iv = nonce;
            for (dst, byte) in iv[4..].iter_mut().zip(seq.to_be_bytes()) {
                *dst ^= byte;
            }
            let aad = v4::response_aad(
                suite,
                &ctx.keys.digest,
                &ctx.id,
                &salt,
                ctx.path,
                ctx.stream,
                kind,
                seq,
                kind != v4::FRAME_KIND_STREAM_EVENT,
            );
            let frame = v4::encode_response_frame(body.to_string().as_bytes()).unwrap();
            let sealed = Aes256Gcm::new((&key).into())
                .encrypt(
                    &iv.into(),
                    Payload {
                        msg: &frame,
                        aad: &aad,
                    },
                )
                .unwrap();
            hex::encode([salt.as_slice(), &sealed].concat())
        };

        let (wire, check) = if ctx.stream {
            let payload = json!({"id":"r.1","delta":"金"});
            let event = seal(v4::FRAME_KIND_STREAM_EVENT, 0, payload.clone());
            let end = seal(v4::FRAME_KIND_STREAM_END, 1, json!({"chunk_count":1}));
            let wire = format!(
                "data: {}\n\ndata: {}\n\n",
                json!({"encrypted_event": event}),
                json!({"encrypted_end": end})
            );
            let mut stream = pending.into_stream().unwrap();
            assert_eq!(stream.push(wire.as_bytes()).unwrap(), [payload]);
            if omit_done {
                let error = stream
                    .finish()
                    .err()
                    .expect("missing [DONE] must not yield a receipt");
                assert_eq!(error.code(), "e2ee.decryption_failed");
                return;
            }
            let done = "data: [DONE]\n\n";
            assert!(stream.push(done.as_bytes()).unwrap().is_empty());
            (wire + done, stream.finish().unwrap())
        } else {
            let payload = json!({"id":"r.1","result":"ok"});
            let sealed = seal(v4::FRAME_KIND_RESPONSE, 0, payload.clone());
            let wire = json!({"encrypted_response":sealed}).to_string();
            let (value, _, check) = pending.open_json(wire.as_bytes()).unwrap();
            assert_eq!(value, payload);
            (wire, check)
        };
        let record = check.record("r.1".into());
        let transcript: Vec<Value> = serde_json::from_str(&record.text).unwrap();
        assert_eq!(
            transcript.last().unwrap(),
            &hex::encode(Sha512::digest(wire.as_bytes()))
        );
    }

    #[test]
    fn request_response_round_trip_and_truncation() {
        for profile in [Profile::MlDsa65, Profile::MlDsa87] {
            let (secret, public) = XWing::gen_keypair();
            let keys = ModelKeys {
                profile,
                model: "model".into(),
                digest: [0x55; 64],
                encryption: public.to_bytes().to_vec(),
                signing: Vec::new(),
            };
            let path = "/v1/chat/completions";
            for (stream, omit_done) in [(false, false), (true, false), (true, true)] {
                let body = json!({
                    "model": keys.model,
                    "stream": stream,
                })
                .to_string();
                let mut request = reqwest::Request::new(
                    reqwest::Method::POST,
                    format!("https://example.test{path}").parse().unwrap(),
                );
                *request.body_mut() = Some(body.clone().into());

                let original = request.try_clone().unwrap();
                let (request, pending) = keys.prepare(request).unwrap();
                let raw = request.body().unwrap().as_bytes().unwrap();
                let outer: Value = serde_json::from_slice(raw).unwrap();
                let blob = hex::decode(outer["encrypted_request"].as_str().unwrap()).unwrap();
                let (enc, sealed) = blob.split_at(1120);
                let enc = <XWing as Kem>::EncappedKey::from_bytes(enc).unwrap();
                let aad = v4::request_aad(profile.suite(), &keys.digest, path, &keys.model, stream);
                let mut receiver = hpke::setup_receiver::<AesGcm256, HkdfSha256, XWing>(
                    &hpke::OpModeR::Base,
                    &secret,
                    &enc,
                    &aad,
                )
                .unwrap();
                let frame = receiver.open(sealed, &aad).unwrap();
                let (_, id, plain) = v4::decode_request_frame(&frame).unwrap();

                assert_eq!(plain, body.as_bytes());
                assert_eq!(id, pending.receipt.id);
                assert_eq!(request.headers()["x-model-pub-key"], keys.pin());
                assert!(!request.headers().contains_key("x-client-pub-key"));
                if stream {
                    let records: Value =
                        serde_json::from_str(include_str!("../../../test-fixtures/pq-sse.json"))
                            .unwrap();
                    let record = |name: &str| records[name].as_str().unwrap().as_bytes();
                    for name in ["errorDone", "errorOnly"] {
                        let (_, check) = keys.prepare(original.try_clone().unwrap()).unwrap();
                        let mut alternate = check.into_stream().unwrap();

                        assert!(alternate.push(record("keepalive")).unwrap().is_empty());
                        assert!(alternate.push(record(name)).is_err());
                        assert!(alternate.finish().is_err());
                    }

                    let (_, truncated) = keys.prepare(original).unwrap();
                    let mut stream = truncated.into_stream().unwrap();
                    assert!(stream.push(record("done")).is_err());
                    assert!(stream.finish().is_err());
                } else {
                    let (_, truncated) = keys.prepare(original).unwrap();
                    assert!(truncated.open_json(b"{}").is_err());
                }
                check_response(&receiver, pending, omit_done);
            }
        }
    }
}
