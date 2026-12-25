use super::fixture::{post_json, setup, Fixture};
use nearai_inference_sdk::*;
use serde_json::json;
use std::sync::atomic::Ordering;
use wiremock::{matchers::path, Mock, ResponseTemplate};

#[tokio::test]
async fn embeddings_reject_invalid_responses() {
    for (encrypted, response) in [
        (false, ResponseTemplate::new(204)),
        (
            false,
            ResponseTemplate::new(200).set_body_json(json!({"id":null,"data":[{}]})),
        ),
        (
            false,
            ResponseTemplate::new(200).set_body_json(json!({"id":"","data":[{}]})),
        ),
        (
            false,
            ResponseTemplate::new(200).set_body_json(json!({"id":1,"data":[{}]})),
        ),
        (
            false,
            ResponseTemplate::new(200).set_body_json(json!({"data":[]})),
        ),
        (
            false,
            ResponseTemplate::new(200).set_body_string(r#"{"data":[{}]}"#),
        ),
        (
            true,
            ResponseTemplate::new(200).set_body_raw("data: [DONE]\n\n", "text/event-stream"),
        ),
    ] {
        let (server, _, mut options) = setup(Fixture::default()).await;
        options.e2ee = encrypted;
        options.e2ee_version = E2eeVersion::V4;
        Mock::given(path("/v1/embeddings"))
            .respond_with(response)
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        let client = InferenceClient::with_options(options).unwrap();
        let err = client
            .create_embedding(json!({"model":"vendor/model","input":"hello"}))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "api.invalid_response");
        assert!(matches!(
            err,
            InferenceError::Api(ApiError::InvalidResponse { path, .. }) if path == "embeddings"
        ));
    }
}

#[tokio::test]
async fn embeddings_support_plain_lists_and_v4_model_receipts() {
    for encrypted in [true, false] {
        let (_server, fixture, mut options) = setup(Fixture::default()).await;
        options.e2ee = encrypted;
        options.e2ee_version = E2eeVersion::V4;
        let client = InferenceClient::with_options(options).unwrap();
        let params: CreateEmbeddingParams = json!({
            "model":"vendor/model","input":[[1,2]],"dimensions":2
        });
        let result = client.create_embedding(params).await.unwrap();
        assert_eq!(result["data"][0]["embedding"], json!([1.0, -2.0]));
        assert_eq!(result["usage"]["total_tokens"], 2);
        if encrypted {
            assert_eq!(result["id"], "emb-test");
            let receipt = client
                .verify_response(result["id"].as_str().unwrap())
                .await
                .unwrap();
            assert_eq!(receipt.id, "emb-test");
            assert_eq!(
                receipt.signature_kind(),
                CompletionSignatureKind::ProviderTee
            );
        } else {
            assert!(result.get("id").is_none());
        }
        assert_eq!(
            fixture.signatures.load(Ordering::SeqCst),
            usize::from(encrypted)
        );
    }
}

#[tokio::test]
async fn embeddings_reject_unsupported_modes_before_deployment_verification() {
    for (encrypted, version, mode, stream) in [
        (true, E2eeVersion::V3, None, false),
        (true, E2eeVersion::V4, Some(ModelKeyMode::Ephemeral), false),
        (true, E2eeVersion::V4, None, true),
        (false, E2eeVersion::V4, None, true),
    ] {
        let (server, fixture, mut options) = setup(Fixture::default()).await;
        options.e2ee = encrypted;
        options.e2ee_version = version;
        options.model_key_mode = mode;
        let client = InferenceClient::with_options(options).unwrap();
        let body = json!({"model":"vendor/model","input":"hello","stream":stream});
        let request = post_json(&client, "embeddings", &body);
        for error in [
            client.create_embedding(body).await.unwrap_err(),
            client.send(request).await.err().unwrap(),
        ] {
            let InferenceError::Api(ApiError::InvalidInput { field, reason, .. }) = error else {
                panic!("expected invalid input, got {error:?}");
            };
            assert_eq!(field, if stream { "stream" } else { "e2ee" });
            if stream {
                assert_eq!(reason, "expected non-streaming embeddings");
            }
        }
        assert_eq!(fixture.gateway.load(Ordering::SeqCst), 0);
        assert!(server.received_requests().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn v4_raw_response_preserves_authenticated_json_and_verifies_wire_bytes() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../test-fixtures/e2ee-v4.json")).unwrap();
    let (server, fixture, mut options) = setup(Fixture::default()).await;
    options.e2ee = true;
    options.e2ee_version = E2eeVersion::V4;
    let expected = vectors["raw_json_response"].as_str().unwrap();
    let plaintext = expected.as_bytes().to_vec();
    Mock::given(path("/v1/embeddings"))
        .respond_with(move |r: &wiremock::Request| {
            let input: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            let encrypted = super::fixture::encryption::embedding_response(
                input["encrypted_request"].as_str().unwrap(),
                r.headers["x-client-pub-key"].to_str().unwrap(),
                &plaintext,
            );
            let wire = json!({"encrypted_response": encrypted})
                .to_string()
                .into_bytes();
            fixture.receipts.lock().unwrap().insert(
                "img-big-seed".into(),
                (r.body.clone(), wire.clone(), "provider_tee".into()),
            );
            ResponseTemplate::new(200).set_body_raw(wire, "application/json")
        })
        .with_priority(1)
        .expect(1)
        .mount(&server)
        .await;
    let client = InferenceClient::with_options(options).unwrap();
    let request = post_json(
        &client,
        "embeddings",
        &json!({
            "model":"vendor/model","input":[[1,2]],"dimensions":2
        }),
    );
    let response = client.send(request).await.unwrap();
    assert_eq!(response.bytes().await.unwrap(), expected.as_bytes());
    assert_eq!(
        client.verify_response("img-big-seed").await.unwrap().id,
        "img-big-seed"
    );
}
