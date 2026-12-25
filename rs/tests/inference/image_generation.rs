use super::fixture::{
    image_request_body, ohttp_config, setup_with_default_version, Fixture, IMAGE_RESPONSE,
};
use nearai_inference_sdk::*;
use serde_json::json;
use wiremock::{matchers::path, Mock, ResponseTemplate};

#[tokio::test]
async fn image_generation_verifies_gateway_and_encrypted_model_receipts() {
    for encrypted in [false, true] {
        let (_server, _, mut options) = setup_with_default_version(Fixture {
            ohttp: encrypted.then(ohttp_config),
            ..Default::default()
        })
        .await;
        options.e2ee = encrypted;
        options.ohttp = encrypted;
        let client = InferenceClient::with_options(options).unwrap();
        let images = client.generate_image(image_request_body()).await.unwrap();
        assert_eq!(images["data"][0]["b64_json"], "AA==");
        assert_eq!(images["seed"], 9007199254740993_u64);
        let receipt = client
            .verify_response(images["id"].as_str().unwrap())
            .await
            .unwrap();
        assert_eq!(
            receipt.signature_kind(),
            if encrypted {
                CompletionSignatureKind::ProviderTee
            } else {
                CompletionSignatureKind::Gateway
            }
        );
    }
}

#[tokio::test]
async fn image_http_preserves_v4_json_and_rejects_mismatched_ids() {
    for mismatch in [false, true] {
        let (_server, _, mut options) = setup_with_default_version(Fixture {
            response_tamper: mismatch,
            ..Default::default()
        })
        .await;
        options.e2ee = true;
        let client = InferenceClient::with_options(options).unwrap();
        let request = client
            .image_generation_request(image_request_body())
            .unwrap();
        let bytes = client.send(request).await.unwrap().bytes().await;
        if mismatch {
            assert_eq!(bytes.unwrap_err().code(), "e2ee.decryption_failed");
            assert_eq!(
                client.verify_response("img-test").await.unwrap_err().code(),
                "api.completion_not_found"
            );
        } else {
            assert_eq!(bytes.unwrap(), IMAGE_RESPONSE.as_bytes());
            assert_eq!(
                client.verify_response("img-test").await.unwrap().id,
                "img-test"
            );
        }
    }
}

#[tokio::test]
async fn image_generation_accepts_a_reply_without_an_id() {
    let (server, _, options) = setup_with_default_version(Fixture::default()).await;
    let result = json!({"created":1,"data":[{"url":"https://example.test/image.png"}]});
    Mock::given(path("/v1/images/generations"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&result))
        .with_priority(1)
        .expect(1)
        .mount(&server)
        .await;
    let client = InferenceClient::with_options(options).unwrap();
    assert_eq!(
        client.generate_image(image_request_body()).await.unwrap(),
        result
    );
}

#[tokio::test]
async fn image_generation_rejects_invalid_lists_and_streams() {
    for response in [
        ResponseTemplate::new(200).set_body_json(json!({"data":[]})),
        ResponseTemplate::new(200).set_body_json(json!({"id":"","data":[{"b64_json":"AA=="}]})),
        ResponseTemplate::new(200).set_body_raw("data: [DONE]\n\n", "text/event-stream"),
    ] {
        let (server, _, options) = setup_with_default_version(Fixture::default()).await;
        Mock::given(path("/v1/images/generations"))
            .respond_with(response)
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        let client = InferenceClient::with_options(options).unwrap();
        let err = client
            .generate_image(image_request_body())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            InferenceError::Api(ApiError::InvalidResponse { path, .. }) if path == "images/generations"
        ));
    }
}

#[tokio::test]
async fn image_generation_rejects_unsupported_modes_before_preflight() {
    for (encrypted, version, mode, stream) in [
        (true, E2eeVersion::V3, None, false),
        (true, E2eeVersion::V4, Some(ModelKeyMode::Ephemeral), false),
        (true, E2eeVersion::V4, None, true),
        (false, E2eeVersion::V4, None, true),
    ] {
        let (server, _, mut options) = setup_with_default_version(Fixture::default()).await;
        options.e2ee = encrypted;
        options.e2ee_version = version;
        options.model_key_mode = mode;
        let client = InferenceClient::with_options(options).unwrap();
        let mut body = image_request_body();
        body["stream"] = json!(stream);
        let request = client.image_generation_request(body.clone()).unwrap();
        for error in [
            client.generate_image(body).await.unwrap_err(),
            client.send(request).await.err().unwrap(),
        ] {
            let InferenceError::Api(ApiError::InvalidInput { field, .. }) = error else {
                panic!("expected invalid input, got {error:?}");
            };
            assert_eq!(field, if stream { "stream" } else { "e2ee" });
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn image_generation_validates_every_item_before_registering_the_receipt() {
    for encrypted in [false, true] {
        let (_server, fixture, mut options) = setup_with_default_version(Fixture::default()).await;
        options.e2ee = encrypted;
        let client = InferenceClient::with_options(options).unwrap();
        let params = image_request_body();
        for invalid in [
            json!(null),
            json!({}),
            json!({"url":" ", "b64_json":42}),
            json!({"url":false, "b64_json":"\t"}),
        ] {
            let response = json!({"id":"img-test", "data":[{"url":"https://example.test/image.png"}, invalid]});
            *fixture.next_image_body.lock().unwrap() = Some(serde_json::to_vec(&response).unwrap());
            let err = client.generate_image(params.clone()).await.unwrap_err();
            assert_eq!(err.code(), "api.invalid_response");
            assert_eq!(
                client.verify_response("img-test").await.unwrap_err().code(),
                "api.completion_not_found"
            );
        }
        let expected = IMAGE_RESPONSE.as_bytes();
        let request = client.image_generation_request(params).unwrap();
        assert_eq!(
            client.send(request).await.unwrap().bytes().await.unwrap(),
            expected
        );
        assert_eq!(
            client.verify_response("img-test").await.unwrap().id,
            "img-test"
        );
    }
}
