mod pq;
use super::*;
use crate::inference::e2ee::{
    encrypt_symmetric, prepare_e2ee_chat_request, prepare_e2ee_chat_request_with_version,
    E2eeVersion,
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
    payload: &(impl std::fmt::Display + ?Sized),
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
        serde_json::from_str(include_str!("../../../../../test-fixtures/e2ee-v4.json")).unwrap();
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
            .decrypt_bytes_with_aad_and_shared_secret(req["ciphertext_hex"].as_str().unwrap(), &aad)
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
        let jr_payload = decrypt_payload(
            jr["ciphertext_hex"].as_str().unwrap(),
            &json_ctx,
            FRAME_KIND_RESPONSE,
            0,
            true,
            None,
        )
        .unwrap();
        assert_eq!(jr_payload.salt, resp_salt);
        assert_eq!(Value::Object(jr_payload.fields), jr["plaintext"]);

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
        let mut frames: Vec<&Value> = suite["sse"]["events"].as_array().unwrap().iter().collect();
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
            let got = decrypt_payload(
                fv["ciphertext_hex"].as_str().unwrap(),
                &sse_ctx,
                fk,
                seq,
                is_final,
                Some(&resp_salt),
            )
            .unwrap();
            assert_eq!(Value::Object(got.fields), fv["plaintext"]);
        }
    }
}

#[tokio::test]
async fn prepare_v4_round_trip_and_malicious_responses() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../../../test-fixtures/e2ee-v4.json")).unwrap();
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
        let model = ModelKey {
            xwing: None,
            key_mode: None,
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
            serde_json::from_slice(prepared.request.body().unwrap().as_bytes().unwrap()).unwrap();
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
            json!({"untrusted_extra": "evil", "encrypted_response": enc_resp}),
        ] {
            assert!(prepared.decrypt_json(bad.to_string().as_bytes()).is_err());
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
            let aad = build_request_aad(algo, &pub_k, "/v1/chat/completions", "test-model", true)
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
        let raw_event = fixture["raw_stream_event"].as_str().unwrap();
        let ev0 = encrypt_v4_blob(
            raw_event,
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
            json!({"id": "chat-big", "model": "outer-model", "encrypted_event": ev0}),
            json!({"id": "chat-big", "encrypted_end": end1})
        );
        use crate::transport::sse::{OpenAiMode, OpenAiSseStream, SseDecoder};
        let mut events = OpenAiSseStream::new(OpenAiMode::Chat);
        let chunks: Vec<Value> = SseDecoder::default()
            .push(full_sse.as_bytes(), true)
            .into_iter()
            .filter_map(|record| events.transform(record, Some(&p_ok.ctx)).unwrap())
            .collect();
        assert_eq!(events.finish(true).unwrap(), "chat-big");
        assert_eq!(chunks, [serde_json::from_str::<Value>(raw_event).unwrap()]);
        let combined: String = p_ok
            .decrypt_sse(Box::pin(futures_util::stream::once(async move {
                Ok(bytes::Bytes::from(full_sse))
            })))
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .map(|r| String::from_utf8(r.unwrap().to_vec()).unwrap())
            .collect();
        let expected = raw_event
            .lines()
            .map(|line| format!("data: {line}\n"))
            .collect::<String>();
        assert_eq!(combined, format!("{expected}\ndata: [DONE]\n\n"));

        // Malicious SSE cases must fail with e2ee.decryption_failed.
        for case in 0..12 {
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
                0 => format!(
                    "data: {}\n\ndata: [DONE]\n\n",
                    json!({"encrypted_event": e0})
                ),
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
