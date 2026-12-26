use super::fixture::{post_json, setup, Fixture};
use nearai_inference_sdk::*;
use serde_json::json;
use std::sync::atomic::Ordering;
use wiremock::{matchers::path, Mock, ResponseTemplate};

#[tokio::test]
async fn image_generation_verifies_plain_and_v4_model_receipts() {
    for encrypted in [false, true] {
        let (_server, fixture, mut options) = setup(Fixture::default()).await;
        options.e2ee = encrypted;
        options.e2ee_version = E2eeVersion::V4;
        let client = InferenceClient::with_options(options).unwrap();
        let result = client
            .generate_image(json!({"model":"vendor/model","prompt":"a sailboat"}))
            .await
            .unwrap();
        assert_eq!(result["data"][0]["b64_json"], "YQ==");
        assert_eq!(result["id"], "img-test");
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
async fn v4_raw_response_preserves_authenticated_json_and_verifies_wire_bytes() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../../test-fixtures/e2ee-v4.json")).unwrap();
    let (server, fixture, mut options) = setup(Fixture::default()).await;
    options.e2ee = true;
    options.e2ee_version = E2eeVersion::V4;
    let expected = vectors["raw_json_response"].as_str().unwrap();
    let plaintext = expected.as_bytes().to_vec();
    Mock::given(path("/v1/images/generations"))
        .respond_with(move |r: &wiremock::Request| {
            let input: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            let encrypted = super::fixture::encryption::batch_response(
                input["encrypted_request"].as_str().unwrap(),
                r.headers["x-client-pub-key"].to_str().unwrap(),
                "/v1/images/generations",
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
        "images/generations",
        &json!({
            "model":"vendor/model","prompt":"a sailboat"
        }),
    );
    let response = client.send(request).await.unwrap();
    assert_eq!(response.bytes().await.unwrap(), expected.as_bytes());
    assert_eq!(
        client.verify_response("img-big-seed").await.unwrap().id,
        "img-big-seed"
    );
}
