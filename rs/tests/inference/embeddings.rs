use super::fixture::{setup_with_default_version, Fixture};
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
        let (server, _, mut options) = setup_with_default_version(Fixture::default()).await;
        options.e2ee = encrypted;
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
    }
}

#[tokio::test]
async fn embeddings_support_plain_lists_and_v4_model_receipts() {
    for encrypted in [true, false] {
        let (_server, fixture, mut options) = setup_with_default_version(Fixture::default()).await;
        options.e2ee = encrypted;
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
async fn embeddings_reject_unsupported_modes_before_preflight() {
    for (version, mode, stream) in [
        (E2eeVersion::V3, None, false),
        (E2eeVersion::V4, Some(ModelKeyMode::Ephemeral), false),
        (E2eeVersion::V4, None, true),
    ] {
        let (server, fixture, mut options) = setup_with_default_version(Fixture::default()).await;
        options.e2ee = true;
        options.e2ee_version = version;
        options.model_key_mode = mode;
        let client = InferenceClient::with_options(options).unwrap();
        let request = client
            .embedding_request(json!({"model":"vendor/model","input":"hello","stream":stream}))
            .unwrap();
        assert_eq!(
            client.send(request).await.err().unwrap().code(),
            "api.invalid_input"
        );
        assert_eq!(fixture.gateway.load(Ordering::SeqCst), 0);
        assert!(server.received_requests().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn embeddings_validate_every_item_before_registering_the_receipt() {
    for encrypted in [false, true] {
        let (_server, fixture, mut options) = setup_with_default_version(Fixture::default()).await;
        options.e2ee = encrypted;
        let client = InferenceClient::with_options(options).unwrap();
        let params = json!({"model":"vendor/model","input":[[1,2]],"dimensions":2});
        for invalid in [
            json!(null),
            json!({}),
            json!({"embedding":[]}),
            json!({"embedding":[1,"bad"]}),
            json!({"embedding":" "}),
            json!({"embedding":42}),
        ] {
            let response = json!({"id":"emb-test", "data":[{"embedding":[1.0]}, invalid]});
            *fixture.next_embedding_body.lock().unwrap() =
                Some(serde_json::to_vec(&response).unwrap());
            let err = client.create_embedding(params.clone()).await.unwrap_err();
            assert_eq!(err.code(), "api.invalid_response");
            assert_eq!(
                client.verify_response("emb-test").await.unwrap_err().code(),
                "api.completion_not_found"
            );
        }
        let expected = br#"{ "id":"emb-test", "data":[{"embedding":"AAAAAA=="}] }"#.as_slice();
        *fixture.next_embedding_body.lock().unwrap() = Some(expected.to_vec());
        let request = client.embedding_request(params).unwrap();
        assert_eq!(
            client.send(request).await.unwrap().bytes().await.unwrap(),
            expected
        );
        assert_eq!(
            client.verify_response("emb-test").await.unwrap().id,
            "emb-test"
        );
    }
}
