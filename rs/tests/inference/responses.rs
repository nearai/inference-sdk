use super::fixture::{ohttp_config, response_request_body, setup, Fixture};
use futures_util::{StreamExt, TryStreamExt};
use nearai_inference_sdk::*;
use std::sync::atomic::Ordering;

#[tokio::test]
async fn responses_json_and_sse_retain_exact_gateway_receipts() {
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
        let body = response_request_body(false);

        if streaming {
            let events: Vec<_> = client
                .create_response_stream(body)
                .await
                .unwrap()
                .try_collect()
                .await
                .unwrap();
            assert_eq!(events.len(), 5);
            assert_eq!(events[0]["type"], "response.created");
            assert_eq!(events[4]["type"], "response.completed");
            assert_eq!(events[4]["response"]["future_field"]["preserved"], true);
        } else {
            let response = client.create_response(body).await.unwrap();
            assert_eq!(response["id"], "resp_fixture");
            assert_eq!(
                response["output"][2]["arguments"],
                "{\"city\":\"UTF-8 City é € 🌍\"}"
            );
        }

        let receipt = client.verify_response("resp_fixture").await.unwrap();
        assert_eq!(receipt.signature_kind(), CompletionSignatureKind::Gateway);
        assert!(matches!(
            receipt.attestation,
            VerifiedCompletionAttestation::Gateway(_)
        ));
        assert_eq!(f.chat.load(Ordering::SeqCst), 1);
        assert_eq!(
            client.verify_response("msg_1").await.unwrap_err().code(),
            "api.completion_not_found"
        );
    }
}

#[tokio::test]
async fn responses_stream_receipt() {
    let start = "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_fixture\",\"status\":\"in_progress\"}}\n\n";
    for (name, ending, valid) in [
        ("normal EOF", "", true),
        ("completed without DONE", "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_fixture\",\"status\":\"completed\"}}\n\n", true),
        ("output limit", "event: response.incomplete\ndata: {\"type\":\"response.incomplete\",\"response\":{\"id\":\"resp_fixture\",\"status\":\"incomplete\",\"incomplete_details\":{\"reason\":\"max_output_tokens\"}}}\n\n", true),
        ("failed response", "event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"id\":\"resp_fixture\",\"status\":\"failed\",\"error\":{\"code\":\"server_error\",\"message\":\"failed\"}}}\n\n", true),
        ("DONE with trailing bytes", "data: [DONE]\n\n", true),
        ("conflicting response ID", "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"other\",\"status\":\"completed\"}}\n\n", false),
        ("stream error", "event: error\ndata: {\"type\":\"error\",\"error\":{\"message\":\"failed\"}}\n\n", false),
    ] {
        let events = format!("{start}{ending}");
        let mut wire = events.as_bytes().to_vec();
        if valid && !ending.is_empty() {
            wire.extend_from_slice(b"data: tail\n\n\xff");
        }
        let (_server, f, options) = setup(Fixture {
            response_body: Some(wire),
            ..Default::default()
        })
        .await;
        let client = InferenceClient::with_options(options).unwrap();
        let mut response = client
            .send(
                client
                    .response_request(response_request_body(true))
                    .unwrap(),
            )
            .await
            .unwrap();
        if valid {
            let mut received = Vec::new();
            while let Some(chunk) = response.body.next().await {
                received.extend_from_slice(&chunk.unwrap());
                if !ending.is_empty() && received.len() >= events.len() {
                    break;
                }
            }
            assert_eq!(received, events.as_bytes(), "{name}");
            drop(response);
            let receipt = client.verify_response("resp_fixture").await.unwrap();
            assert_eq!(receipt.signature_kind(), CompletionSignatureKind::Gateway);
            assert!(receipt.attestations.is_empty());
            assert_eq!(f.signatures.load(Ordering::SeqCst), 1, "{name}");
        } else {
            assert_eq!(response.bytes().await.unwrap_err().code(), "api.invalid_response", "{name}");
            assert_eq!(
                client
                    .verify_response("resp_fixture")
                    .await
                    .unwrap_err()
                    .code(),
                "api.completion_not_found",
                "{name}"
            );
            assert_eq!(f.signatures.load(Ordering::SeqCst), 0, "{name}");
        }
        for unrelated_id in ["msg_1", "event_only", "other"] {
            assert_eq!(
                client
                    .verify_response(unrelated_id)
                    .await
                    .unwrap_err()
                    .code(),
                "api.completion_not_found",
                "{name}: {unrelated_id}"
            );
        }
        assert_eq!(f.chat.load(Ordering::SeqCst), 1, "{name}");
    }
}

#[tokio::test]
async fn responses_reject_tampering_and_provider_receipts() {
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
                        .response_request(response_request_body(streaming))
                        .unwrap(),
                )
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap();

            assert_eq!(
                client
                    .verify_response("resp_fixture")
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
async fn responses_missing_ids_and_http_errors_are_not_receipts() {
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
                    .response_request(response_request_body(streaming))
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
            .create_response(response_request_body(false))
            .await
            .unwrap_err()
            .code(),
        "api.http_status"
    );
    assert_eq!(
        client
            .verify_response("resp_fixture")
            .await
            .unwrap_err()
            .code(),
        "api.completion_not_found"
    );
}

#[tokio::test]
async fn responses_unsupported_modes_are_rejected_before_preflight() {
    let (_server, f, mut options) = setup(Fixture::default()).await;
    options.e2ee = true;
    let client = InferenceClient::with_options(options.clone()).unwrap();

    assert_eq!(
        client
            .create_response(response_request_body(false))
            .await
            .unwrap_err()
            .code(),
        "api.invalid_input"
    );

    options.e2ee = false;
    let direct = DirectInferenceClient::with_options(options.clone().into()).unwrap();
    let client = InferenceClient::with_options(options).unwrap();

    assert_eq!(
        client
            .create_response(response_request_body(true))
            .await
            .unwrap_err()
            .code(),
        "api.invalid_input"
    );
    assert_eq!(
        direct
            .send(
                client
                    .response_request(response_request_body(false))
                    .unwrap()
            )
            .await
            .err()
            .unwrap()
            .code(),
        "api.invalid_input"
    );

    let mut request = client
        .response_request(response_request_body(false))
        .unwrap();
    request.url_mut().set_path("/v1/responses/resp_fixture");

    assert_eq!(
        client.send(request).await.err().unwrap().code(),
        "api.invalid_input"
    );
    assert_eq!(f.gateway.load(Ordering::SeqCst), 0);
    assert_eq!(f.chat.load(Ordering::SeqCst), 0);
}
