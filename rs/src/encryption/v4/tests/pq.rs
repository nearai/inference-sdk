//! A local provider opens the actual request and signs the original ciphertext.
use super::*;
use crate::{golden::tests as fixtures, *};
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit,
};
use futures_util::TryStreamExt;
use hpke::{
    aead::AesGcm256, kdf::HkdfSha256, kem::XWing, Deserializable, Kem, OpModeR, Serializable,
};
use ml_dsa::{Keypair, MlDsa65, Signer, SigningKey};
use std::sync::{Arc, Mutex};
use wiremock::{matchers::path, Mock, MockServer, Request, ResponseTemplate};

const CHAT: &str = "/v1/chat/completions";

#[tokio::test]
async fn standalone_binds_the_successful_attempt_and_verifies_online_and_offline() {
    for stream in [false, true] {
        let (secret, public) = XWing::gen_keypair();
        let signer = SigningKey::<MlDsa65>::from_seed(&[7; 32].into());
        let key = signer.verifying_key().encode();
        let algo = SigningAlgo::MlDsa65;
        let identity = SigningIdentity {
            signing_algo: algo,
            signing_address: hex::encode(Sha512::digest(key.as_slice())),
        };
        let keys = crate::encryption::pq_model_key::PqModelKeys::new(
            algo.pq_profile().unwrap(),
            "model",
            public.to_bytes().to_vec(),
            key.to_vec(),
        )
        .unwrap();
        let pin = keys.pin();
        let mut gateway = fixtures::gateway("ab");
        gateway.evidence.signer.signing_algo = algo;
        let mut model = fixtures::model();
        model.evidence.signer = identity.clone();
        model.model_key_id = Some(pin.clone());
        model.signing_public_key = Some(hex::encode(key));
        let report = Arc::make_mut(&mut model.report);
        report.model_name = Some("model".into());
        report.key_mode = Some("ephemeral".into());
        report.encryption_public_key = Some(hex::encode(public.to_bytes()));

        let server = MockServer::start().await;
        let signed = Arc::new(Mutex::new(None));
        let output = signed.clone();
        Mock::given(path(CHAT))
            .respond_with(ResponseTemplate::new(503).insert_header("retry-after-ms", "1"))
            .with_priority(1)
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path(CHAT)).respond_with(move |r: &Request| {
            assert_eq!(r.headers["x-model-pub-key"], pin);
            let bundle = hex::decode(&pin[2..]).unwrap();
            let outer: Value = serde_json::from_slice(&r.body).unwrap();
            let body = hex::decode(outer["encrypted_request"].as_str().unwrap()).unwrap();
            let (enc, ciphertext) = body.split_at(1120);
            let aad = request_aad(3, &bundle, CHAT, "model", stream);
            let mut receiver = hpke::setup_receiver::<AesGcm256, HkdfSha256, XWing>(
                &OpModeR::Base, &secret, &<XWing as Kem>::EncappedKey::from_bytes(enc).unwrap(), &aad).unwrap();
            let frame = receiver.open(ciphertext, &aad).unwrap();
            let (_, id, input) = decode_request_frame(&frame).unwrap();
            assert_eq!(serde_json::from_slice::<Value>(input).unwrap()["model"], "model");
            let salt = [2; 16];
            let info = |label: &[u8]| [label, &[3], &id, &salt].concat();
            let mut key = [0; 32];
            let mut base_nonce = [0; 12];
            receiver.export(&info(b"nearai-e2ee-response-key-v4\0"), &mut key).unwrap();
            receiver.export(&info(b"nearai-e2ee-response-nonce-v4\0"), &mut base_nonce).unwrap();
            let seal = |value: Value, kind, seq: u64, last| {
                let mut nonce = base_nonce;
                nonce[11] ^= seq as u8;
                let aad = response_aad(3, &bundle, &id, &salt, CHAT, stream, kind, seq, last);
                let frame = encode_response_frame(value.to_string().as_bytes()).unwrap();
                let encrypted = Aes256Gcm::new((&key).into()).encrypt(&nonce.into(), Payload { msg: &frame, aad: &aad }).unwrap();
                hex::encode([salt.as_slice(), &encrypted].concat())
            };
            let reply = json!({"id":"reply","choices":[]});
            let (raw, media) = if stream {
                let first = json!({"id":" ", "choices":[]});
                let placeholder = json!({"id":"", "encrypted_event":seal(first,FRAME_KIND_STREAM_EVENT,0,false)});
                let event = json!({"id":" ", "encrypted_event":seal(reply,FRAME_KIND_STREAM_EVENT,1,false)});
                let end = json!({"encrypted_end":seal(json!({"chunk_count":2}),FRAME_KIND_STREAM_END,2,true)});
                (format!("data: {placeholder}\n\ndata: {event}\n\ndata: {end}\n\ndata: [DONE]\n\n"), "text/event-stream")
            } else {
                (json!({"encrypted_response":seal(reply,FRAME_KIND_RESPONSE,0,true)}).to_string(), "application/json")
            };
            let text = json!(["nearai-e2ee-receipt-v1",algo,identity.signing_address,&pin[2..],hex::encode(id),CHAT,"model",stream,
                "success",hex::encode(Sha512::digest(&r.body)),hex::encode(Sha512::digest(raw.as_bytes()))]).to_string();
            *output.lock().unwrap() = Some(CompletionSignature {
                kind: CompletionSignatureKind::ProviderTee, signer: identity.clone(),
                signature: hex::encode(signer.sign(text.as_bytes()).encode()), signed_text:text,
            });
            ResponseTemplate::new(200).insert_header("inference-id","ignored").set_body_raw(raw,media)
        }).expect(1).mount(&server).await;

        let receipt = ResponseReceipt::new();
        let connection = CloudApiOptions {
            base_url: format!("{}/v1", server.uri()),
            max_retries: 6,
            ..Default::default()
        };
        let options = ChatCompletionOptions {
            connection: connection.clone(),
            model_key: ModelKey::from_report(&model),
            e2ee: true,
            ..Default::default()
        }
        .with_receipt(&receipt);
        let input = json!({"model":"model","messages":[]});
        let reply = if stream {
            let mut chunks = create_chat_completion_stream(input, options)
                .await
                .unwrap()
                .try_collect::<Vec<_>>()
                .await
                .unwrap();
            assert_eq!(chunks[0], json!({"choices": []}));
            chunks.remove(1)
        } else {
            create_chat_completion(input, options).await.unwrap()
        };
        assert_eq!(reply["id"], "reply");
        assert_eq!(receipt.id().unwrap(), "reply");
        let signature = signed.lock().unwrap().take().unwrap();
        let offline = VerifyResponseOptions {
            gateway: &gateway,
            models: std::slice::from_ref(&model),
            signature: SignatureSource::Offline(&signature),
        };
        let result = verify_response(&receipt, offline).await.unwrap();
        assert_eq!(result.attestations, [model.clone()]);
        let mut other = model.clone();
        other.model_key_id = Some("00".repeat(65));
        let mismatch = VerifyResponseOptions {
            models: &[other],
            ..offline
        };
        assert_eq!(
            verify_response(&receipt, mismatch)
                .await
                .unwrap_err()
                .code(),
            "signature.signer_mismatch"
        );
        let online = VerifyResponseOptions {
            signature: SignatureSource::Online(&connection),
            ..offline
        };
        let pending = if stream {
            json!({"status": "unavailable"})
        } else {
            json!({"error_code":"pending","message":"wait"})
        };
        for (priority, response) in [
            (1, ResponseTemplate::new(404)),
            (2, ResponseTemplate::new(200).set_body_json(pending)),
            (3, ResponseTemplate::new(200).set_body_json(json!({"signature_kind":"provider_tee","signing_algo":algo,
                "signing_address":signature.signer.signing_address, "text":signature.signed_text, "signature":signature.signature}))),
        ] {
            Mock::given(path("/v1/signature/reply")).respond_with(response).with_priority(priority).up_to_n_times(1).expect(1).mount(&server).await;
        }
        assert_eq!(
            verify_response(&receipt, online).await.unwrap().signature,
            signature
        );
        // A retry hint can prohibit polling, but cannot add a new polling status.
        let (status, hint) = if stream {
            (409, "true")
        } else {
            (429, "false")
        };
        Mock::given(path("/v1/signature/reply"))
            .respond_with(ResponseTemplate::new(status).insert_header("x-should-retry", hint))
            .with_priority(4)
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        assert_eq!(
            verify_response(&receipt, online).await.unwrap_err().code(),
            "api.http_status"
        );
        Mock::given(path("/v1/signature/reply"))
            .respond_with(ResponseTemplate::new(404))
            .expect(3)
            .mount(&server)
            .await;
        assert_eq!(
            verify_response(&receipt, online).await.unwrap_err().code(),
            "api.completion_signature_unavailable"
        );
    }
}

#[tokio::test]
async fn encrypted_stream_rejects_unverified_errors_and_incomplete_endings() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../../../../../test-fixtures/pq-interop.json")).unwrap();
    let records: Value =
        serde_json::from_str(include_str!("../../../../../test-fixtures/pq-sse.json")).unwrap();
    for case in cases {
        let key = ModelKey {
            signing_algo: serde_json::from_value(case["algorithm"].clone()).unwrap(),
            key_mode: Some(ModelKeyMode::Ephemeral),
            public_key: case["signing_key"].as_str().unwrap().into(),
            xwing: Some(XWingKey {
                model: case["model"].as_str().unwrap().into(),
                public_key: case["public_key"].as_str().unwrap().into(),
            }),
        };
        for error in ["errorOnly", "errorDone", "done"] {
            let request = reqwest::Client::new()
                .post("https://example.test/v1/chat/completions")
                .json(&json!({"model":case["model"],"stream":true}))
                .build()
                .unwrap();
            let prepared = prepare_e2ee_chat_request(request, &key).unwrap();
            let chunks = ["keepalive", error].map(|k| {
                Ok(bytes::Bytes::copy_from_slice(
                    records[k].as_str().unwrap().as_bytes(),
                ))
            });
            let mut stream = prepared.decrypt_sse(Box::pin(futures_util::stream::iter(chunks)));
            assert_eq!(
                stream.try_next().await.unwrap_err().code(),
                "e2ee.decryption_failed"
            );
        }
    }
}
