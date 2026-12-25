use super::fixture::{ohttp_config, setup, Fixture};
use futures_util::{StreamExt, TryStreamExt};
use nearai_inference_sdk::*;
use serde_json::{json, Value};
use std::{sync::atomic::Ordering, time::Duration};

pub(super) fn message_request_body(streaming: bool) -> Value {
    json!({
        "model": "vendor/model", "max_tokens": 128, "stream": streaming,
        "messages": [
            {"role":"assistant", "content":[{"type":"tool_use", "id":"prior", "name":"weather", "input":{}}]},
            {"role":"user", "content":[{"type":"tool_result", "tool_use_id":"prior", "content":"{\"temperature\":20}"}]}
        ]
    })
}

#[tokio::test]
async fn keyless_evidence_allows_messages_but_cannot_disable_chat_pinning() {
    use wiremock::{
        matchers::{path, query_param},
        Mock,
    };
    let (server, fixture, options) = setup(Fixture::default()).await;
    let missing = Fixture {
        missing_model_key: true,
        ..Default::default()
    };
    Mock::given(path("/v1/attestation/report"))
        .and(query_param("model", "vendor/model"))
        .respond_with(missing)
        .with_priority(1)
        .up_to_n_times(3)
        .expect(3)
        .mount(&server)
        .await;
    let client = InferenceClient::with_options(options).unwrap();
    client
        .create_message(message_request_body(false))
        .await
        .unwrap();
    let requests = server.received_requests().await.unwrap();
    let sent = requests
        .iter()
        .find(|r| r.url.path() == "/v1/messages")
        .unwrap();
    assert!(!sent.headers.contains_key("x-model-pub-key"));
    for error in [
        client
            .create_chat_completion(super::body())
            .await
            .unwrap_err(),
        client.verify_deployment("vendor/model").await.unwrap_err(),
    ] {
        assert_eq!(error.code(), "e2ee.model_public_key_required");
        assert_eq!(error.partial_result().unwrap().models.len(), 1);
    }
    assert_eq!(fixture.chat.load(Ordering::SeqCst), 1);
    client.create_chat_completion(super::body()).await.unwrap();
    assert_eq!(fixture.chat.load(Ordering::SeqCst), 2);
    assert_eq!(fixture.model.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn messages_custom_prefix_and_protocol_headers() {
    use wiremock::{matchers::path_regex, Mock, Request, Respond};
    for request_override in [false, true] {
        let (server, fixture, mut options) = setup(Fixture::default()).await;
        options.base_url = format!("{}/custom/api/", server.uri());
        options
            .headers
            .insert("anthropic-version", "2026-10-21".parse().unwrap());
        Mock::given(path_regex("^/custom/api/"))
            .respond_with(move |r: &Request| {
                let mut request = r.clone();
                let path = request.url.path().replacen("/custom/api/", "/v1/", 1);
                request.url.set_path(&path);
                fixture.respond(&request)
            })
            .with_priority(1)
            .mount(&server)
            .await;
        let client = InferenceClient::with_options(options).unwrap();
        if request_override {
            let mut request = client.message_request(message_request_body(false)).unwrap();
            request
                .headers_mut()
                .insert("anthropic-version", "2023-06-01".parse().unwrap());
            request
                .headers_mut()
                .insert("anthropic-beta", "test-beta".parse().unwrap());
            client
                .send(request)
                .await
                .unwrap()
                .body
                .try_collect::<Vec<_>>()
                .await
                .unwrap();
        } else {
            client
                .create_message(message_request_body(false))
                .await
                .unwrap();
        }
        let requests = server.received_requests().await.unwrap();
        let sent = requests
            .iter()
            .find(|r| r.url.path() == "/custom/api/messages")
            .unwrap();
        assert_eq!(
            sent.headers["anthropic-version"],
            if request_override {
                "2023-06-01"
            } else {
                "2026-10-21"
            }
        );
        assert_eq!(
            sent.headers
                .get("anthropic-beta")
                .map(|v| v.to_str().unwrap()),
            request_override.then_some("test-beta")
        );
    }
}

#[tokio::test]
async fn messages_json_and_sse_retain_exact_gateway_receipts() {
    for (streaming, algo, oblivious) in [
        (false, SigningAlgo::Ed25519, false),
        (true, SigningAlgo::Ecdsa, false),
        (true, SigningAlgo::Ed25519, true),
    ] {
        let fixture = Fixture {
            ecdsa: algo == SigningAlgo::Ecdsa,
            ohttp: oblivious.then(ohttp_config),
            ..Default::default()
        };
        let (_server, f, mut options) = setup(fixture).await;
        options.ohttp = oblivious;
        options.signing_algo = algo;
        let client = InferenceClient::with_options(options).unwrap();
        let body = message_request_body(false);

        if streaming {
            let events: Vec<_> = client
                .create_message_stream(body)
                .await
                .unwrap()
                .try_collect()
                .await
                .unwrap();
            assert_eq!(events.first().unwrap()["message"]["id"], "msg_fixture");
            assert_eq!(events.last().unwrap()["type"], "message_stop");
            assert!(events.iter().all(|event| event["type"] != "ping"));
            assert!(events
                .iter()
                .any(|event| event["delta"]["type"] == "input_json_delta"));
        } else {
            let response = client.create_message(body).await.unwrap();
            assert_eq!(response["id"], "msg_fixture");
            assert_eq!(response["content"][1]["input"]["city"], "Beijing");
        }

        let receipt = client.verify_response("msg_fixture").await.unwrap();
        assert_eq!(receipt.signature_kind(), CompletionSignatureKind::Gateway);
        assert_eq!(receipt.signature.signer.signing_algo, algo);
        assert!(matches!(
            receipt.attestation,
            VerifiedCompletionAttestation::Gateway(_)
        ));
        assert_eq!(f.chat.load(Ordering::SeqCst), 1);
        assert_eq!(
            client
                .verify_response("toolu_fixture")
                .await
                .unwrap_err()
                .code(),
            "api.completion_not_found"
        );
    }
}

#[tokio::test]
async fn messages_reject_tampering_and_provider_receipts() {
    for streaming in [false, true] {
        for provider in [false, true] {
            let (_server, _f, options) = setup(Fixture {
                response_tamper: !provider,
                response_provider_receipt: provider,
                ..Default::default()
            })
            .await;
            let client = InferenceClient::with_options(options).unwrap();

            client
                .send(
                    client
                        .message_request(message_request_body(streaming))
                        .unwrap(),
                )
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap();

            assert_eq!(
                client
                    .verify_response("msg_fixture")
                    .await
                    .unwrap_err()
                    .code(),
                if provider {
                    "signature.kind_mismatch"
                } else {
                    "signature.payload_mismatch"
                }
            );
        }
    }
}

#[tokio::test]
async fn messages_missing_ids_and_http_errors_are_not_receipts() {
    for streaming in [false, true] {
        let raw = if streaming {
            b"data: {\"id\":\"item-only\",\"item\":{\"id\":\"msg_1\"}}\n\n".to_vec()
        } else {
            b"{\"output\":[]}".to_vec()
        };
        let (_server, _f, options) = setup(Fixture {
            response_body: Some(raw),
            ..Default::default()
        })
        .await;
        let client = InferenceClient::with_options(options).unwrap();

        let result = client
            .send(
                client
                    .message_request(message_request_body(streaming))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(
            result.bytes().await.unwrap_err().code(),
            "api.invalid_response"
        );
    }

    let (_server, _f, options) = setup(Fixture {
        response_status: Some(400),
        ..Default::default()
    })
    .await;
    let client = InferenceClient::with_options(options).unwrap();

    assert_eq!(
        client
            .create_message(message_request_body(false))
            .await
            .unwrap_err()
            .code(),
        "api.http_status"
    );
    assert_eq!(
        client
            .verify_response("msg_fixture")
            .await
            .unwrap_err()
            .code(),
        "api.completion_not_found"
    );
}

#[tokio::test]
async fn messages_unsupported_modes_are_rejected_before_deployment_verification() {
    let (_server, f, mut options) = setup(Fixture::default()).await;
    options.e2ee = true;
    let client = InferenceClient::with_options(options.clone()).unwrap();

    assert_eq!(
        client
            .create_message(message_request_body(false))
            .await
            .unwrap_err()
            .code(),
        "api.invalid_input"
    );

    options.e2ee = false;
    let client = InferenceClient::with_options(options).unwrap();

    assert_eq!(
        client
            .create_message(message_request_body(true))
            .await
            .unwrap_err()
            .code(),
        "api.invalid_input"
    );
    let mut request = client.message_request(message_request_body(false)).unwrap();
    request.url_mut().set_path("/v1/messages/resp_fixture");

    assert_eq!(
        client.send(request).await.err().unwrap().code(),
        "api.invalid_input"
    );
    assert_eq!(f.gateway.load(Ordering::SeqCst), 0);
    assert_eq!(f.chat.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn messages_dropped_stream_has_no_receipt() {
    let (_server, f, options) = setup(Fixture::default()).await;
    let client = InferenceClient::with_options(options).unwrap();
    let mut response = client
        .send(client.message_request(message_request_body(true)).unwrap())
        .await
        .unwrap();
    let keepalive = response.body.next().await.unwrap().unwrap();
    assert!(keepalive.starts_with(b": keepalive"));
    drop(response);
    assert_eq!(
        client
            .verify_response("msg_fixture")
            .await
            .unwrap_err()
            .code(),
        "api.completion_not_found"
    );
    assert_eq!(f.chat.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn messages_stream_contract() {
    let start = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_fixture\"}}\n\n";
    for crate::StreamReceiptCase {
        name,
        ending,
        error,
    } in crate::stream_receipt_cases("messages")
    {
        let visible = format!("{start}{ending}");
        let mut raw = visible.as_bytes().to_vec();
        if error.is_none() {
            raw.extend_from_slice(b"data: tail\n\n\xff");
        }
        let (_server, fixture, options) = setup(Fixture {
            response_body: Some(raw),
            ..Default::default()
        })
        .await;
        let client = InferenceClient::with_options(options).unwrap();
        let response = client
            .send(client.message_request(message_request_body(true)).unwrap())
            .await
            .unwrap();
        let body = response.bytes().await;
        if let Some(expected) = error.as_deref() {
            assert_eq!(body.unwrap_err().code(), expected, "{name}");
            assert_eq!(
                client
                    .verify_response("msg_fixture")
                    .await
                    .unwrap_err()
                    .code(),
                expected
            );
        } else {
            assert_eq!(body.unwrap(), visible.as_bytes(), "{name}");
            let receipt = client.verify_response("msg_fixture").await.unwrap();
            assert_eq!(receipt.id, "msg_fixture");
            assert_eq!(receipt.signature_kind(), CompletionSignatureKind::Gateway);
        }
        assert_eq!(
            client.verify_response("other").await.unwrap_err().code(),
            "api.completion_not_found",
            "{name}"
        );
        assert_eq!(
            fixture.signatures.load(Ordering::SeqCst),
            usize::from(error.is_none()),
            "{name}"
        );
        assert_eq!(fixture.chat.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn messages_duplicate_id_preserves_original_receipt() {
    for streaming in [false, true] {
        let (_server, fixture, options) = setup(Fixture::default()).await;
        let client = InferenceClient::with_options(options).unwrap();
        let request = client
            .message_request(message_request_body(streaming))
            .unwrap();

        let response = client.send(request).await.unwrap();
        response.bytes().await.unwrap();
        let receipt = client.verify_response("msg_fixture").await.unwrap();
        assert_eq!(receipt.id, "msg_fixture");

        let duplicate = client
            .message_request(message_request_body(streaming))
            .unwrap();
        let response = client.send(duplicate).await.unwrap();
        let error = response.bytes().await.unwrap_err();
        assert_eq!(error.code(), "api.duplicate_completion_id");
        assert_eq!(
            client.verify_response("msg_fixture").await.unwrap().id,
            receipt.id
        );
        assert_eq!(fixture.signatures.load(Ordering::SeqCst), 1);
        assert_eq!(fixture.chat.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test]
async fn messages_zero_response_ttl_disables_retention() {
    for streaming in [false, true] {
        let (_server, fixture, mut options) = setup(Fixture::default()).await;
        options.response_cache_ttl = Duration::ZERO;
        let client = InferenceClient::with_options(options).unwrap();

        for _ in 0..2 {
            let request = client
                .message_request(message_request_body(streaming))
                .unwrap();
            let response = client.send(request).await.unwrap();
            response.bytes().await.unwrap();

            let error = client.verify_response("msg_fixture").await.unwrap_err();
            assert_eq!(error.code(), "api.completion_not_found");
        }
        assert_eq!(fixture.signatures.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn messages_expired_id_can_be_reused() {
    for streaming in [false, true] {
        let (_server, fixture, mut options) = setup(Fixture::default()).await;
        options.response_cache_ttl = Duration::from_secs(1);
        let client = InferenceClient::with_options(options).unwrap();
        for index in 0..2 {
            let request = client
                .message_request(message_request_body(streaming))
                .unwrap();
            client.send(request).await.unwrap().bytes().await.unwrap();
            client.verify_response("msg_fixture").await.unwrap();
            if index == 0 {
                tokio::time::sleep(Duration::from_secs(1)).await;
                assert_eq!(
                    client
                        .verify_response("msg_fixture")
                        .await
                        .unwrap_err()
                        .code(),
                    "api.completion_not_found"
                );
            }
        }
        assert_eq!(fixture.signatures.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test]
async fn malformed_message_stream_respects_response_cache() {
    use wiremock::{matchers::path, Mock, ResponseTemplate};
    for scenario in ["duplicate", "cleared", "unknown", "disabled"] {
        let (server, f, mut options) = setup(Fixture::default()).await;
        if scenario == "disabled" {
            options.response_cache_ttl = Duration::ZERO;
        }
        let client = InferenceClient::with_options(options).unwrap();
        if scenario == "duplicate" {
            client
                .create_message(message_request_body(false))
                .await
                .unwrap();
            client.verify_response("msg_fixture").await.unwrap();
        }
        let damaged = if scenario == "unknown" {
            "data: invalid\n\n"
        } else {
            "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_fixture\"}}\n\n"
        };
        Mock::given(path("/v1/messages"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(damaged, "text/event-stream"))
            .with_priority(1)
            .mount(&server)
            .await;
        let stream = client
            .create_message_stream(message_request_body(true))
            .await
            .unwrap();
        if scenario == "cleared" {
            client.clear_response_cache().await;
        }
        assert_eq!(
            stream.try_collect::<Vec<_>>().await.unwrap_err().code(),
            if scenario == "duplicate" {
                "api.duplicate_completion_id"
            } else {
                "api.invalid_response"
            }
        );
        let result = client.verify_response("msg_fixture").await;
        if scenario == "duplicate" {
            assert_eq!(result.unwrap().id, "msg_fixture");
            assert_eq!(f.signatures.load(Ordering::SeqCst), 1);
        } else {
            assert_eq!(result.unwrap_err().code(), "api.completion_not_found");
            assert_eq!(f.signatures.load(Ordering::SeqCst), 0);
        }
    }
}
