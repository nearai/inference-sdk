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
            ResponseTemplate::new(200).set_body_json(json!({"data":[{"embedding":[1]}]})),
        ),
        (
            false,
            ResponseTemplate::new(200)
                .set_body_json(json!({"id":"  ", "data":[{"embedding":[1]}]})),
        ),
        (
            false,
            ResponseTemplate::new(200).set_body_json(json!({"id":null,"data":[{"embedding":[1]}]})),
        ),
        (
            false,
            ResponseTemplate::new(200).set_body_json(json!({"id":"","data":[{"embedding":[1]}]})),
        ),
        (
            false,
            ResponseTemplate::new(200).set_body_json(json!({"id":1,"data":[{"embedding":[1]}]})),
        ),
        (
            false,
            ResponseTemplate::new(200).set_body_json(json!({"data":[]})),
        ),
        (
            false,
            ResponseTemplate::new(200).set_body_string(r#"{"data":[{"embedding":[1]}]}"#),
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
async fn malformed_embedding_leaves_id_available() {
    let (server, _, mut options) = setup(Fixture::default()).await;
    options.e2ee = false;
    Mock::given(path("/v1/embeddings"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "emb-test", "data": [{"embedding": [1, 2]}, null]
        })))
        .with_priority(1)
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    let client = InferenceClient::with_options(options).unwrap();
    let params = json!({"model":"vendor/model","input":[[1,2]]});
    let err = client.create_embedding(params.clone()).await.unwrap_err();
    assert_eq!(err.code(), "api.invalid_response");
    let result = client.create_embedding(params).await.unwrap();
    assert_eq!(result["id"], "emb-test");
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
        assert_eq!(result["id"], "emb-test");
        let receipt = client
            .verify_response(result["id"].as_str().unwrap())
            .await
            .unwrap();
        assert_eq!(
            receipt.signature_kind(),
            CompletionSignatureKind::ProviderTee
        );
        assert_eq!(fixture.signatures.load(Ordering::SeqCst), 1);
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
            let InferenceError::Api(ApiError::InvalidInput { field, .. }) = error else {
                panic!("expected invalid input, got {error:?}");
            };
            assert_eq!(field, if stream { "stream" } else { "e2ee" });
        }
        assert_eq!(fixture.gateway.load(Ordering::SeqCst), 0);
        assert!(server.received_requests().await.unwrap().is_empty());
    }
}
