use nearai_inference_sdk::{
    fetch_completion_signature, fetch_gateway_attestation, fetch_model_attestations, ApiError,
    ApiResource, ApiTransportReason, CloudApiOptions, CompletionSignatureQuery,
    GatewayAttestationFetchOptions, ModelAttestationFetchOptions, SigningAlgo,
};
use serde::Deserialize;
use std::collections::HashMap;
use wiremock::{
    matchers::{header, method, path, query_param},
    Mock, MockServer, ResponseTemplate,
};

fn options(server: &MockServer, max_retries: u32) -> CloudApiOptions {
    CloudApiOptions {
        api_key: Some("test".into()),
        base_url: format!("{}/v1", server.uri()),
        max_retries,
        ..Default::default()
    }
}

#[derive(Deserialize)]
struct GatewayCase {
    status: u16,
    headers: HashMap<String, String>,
    sends: usize,
    retryable: bool,
}

#[tokio::test]
async fn gateway_retries_preserve_the_nonce_and_honor_response_hints() {
    #[derive(Deserialize)]
    struct Cases {
        gateway_retry: Vec<GatewayCase>,
    }
    let cases: Cases =
        serde_json::from_str(include_str!("../../test-fixtures/cloud-api-inputs.json")).unwrap();
    for case in cases.gateway_retry {
        let server = MockServer::start().await;
        let mut response = ResponseTemplate::new(case.status);
        for (key, value) in case.headers {
            response = response.insert_header(key.as_str(), value.as_str());
        }
        Mock::given(method("GET"))
            .and(path("/v1/attestation/report"))
            .respond_with(response)
            .mount(&server)
            .await;
        let mut cloud = options(&server, 1);
        cloud
            .headers
            .insert("api-key", "organization".parse().unwrap());
        cloud
            .headers
            .insert("x-api-key", "organization".parse().unwrap());
        let error = fetch_gateway_attestation(
            &cloud,
            GatewayAttestationFetchOptions {
                include_spki_fingerprint: false,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), "api.http_status");
        let ApiError::HttpStatus {
            resource, status, ..
        } = error
        else {
            panic!("unexpected error: {error}")
        };
        assert_eq!(resource, ApiResource::GatewayAttestation);
        assert_eq!(status, case.status);
        assert_eq!(error.retryable(), case.retryable, "{error:?}");
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), case.sends, "{error:?}");
        let url = &requests[0].url;
        let nonce = url.query_pairs().find(|(key, _)| key == "nonce").unwrap().1;
        assert_eq!(nonce.len(), 64);
        assert_eq!(hex::encode(hex::decode(nonce.as_bytes()).unwrap()), nonce);
        for request in &requests {
            assert_eq!(request.url, *url);
            for name in ["authorization", "api-key", "x-api-key"] {
                assert!(!request.headers.contains_key(name));
            }
        }
    }
}

#[tokio::test]
async fn missing_signature_retries_preserve_the_escaped_id_and_credentials() {
    for retries in [0, 2] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/signature/test%2F1"))
            .and(header("authorization", "Bearer test"))
            .and(query_param("signing_algo", "ed25519"))
            .respond_with(ResponseTemplate::new(404).insert_header("retry-after", "0"))
            .expect(1 + retries as u64)
            .mount(&server)
            .await;
        let query = CompletionSignatureQuery {
            completion_id: "test/1",
            signing_algo: Some(SigningAlgo::Ed25519),
        };
        let error = fetch_completion_signature(&options(&server, retries), query)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            ApiError::HttpStatus {
                resource: ApiResource::CompletionSignature,
                status: 404,
                retryable: true
            }
        ));
    }
}

#[tokio::test]
async fn invalid_and_unbound_responses_do_not_retry() {
    let other_nonce = serde_json::json!({
        "model_attestations": [{
            "request_nonce": "00".repeat(32),
            "signing_algo": "ed25519",
            "signing_address": "ab".repeat(32),
            "intel_quote": "ab",
            "event_log": [],
            "info": {"tcb_info": {"app_compose": "{}"}}
        }]
    })
    .to_string();
    for (body, code) in [
        (b"{".as_slice(), "api.invalid_json"),
        (
            br#"{"model_attestations":[],"extra":NaN}"#,
            "api.invalid_json",
        ),
        (b"{\"extra\":\"\xff\"}", "api.invalid_json"),
        (
            b"\xef\xbb\xbf{\"model_attestations\":false}",
            "api.invalid_response",
        ),
        (br#"{"model_attestations":false}"#, "api.invalid_response"),
        (other_nonce.as_bytes(), "api.nonce_mismatch"),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/json"))
            .expect(1)
            .mount(&server)
            .await;
        let error = fetch_model_attestations(
            &options(&server, 2),
            ModelAttestationFetchOptions::new("vendor/model"),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), code);
        assert!(!error.retryable());
    }
}

#[tokio::test]
async fn cloud_retry_budget_includes_transport_and_interrupted_body_failures() {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let body = r#"{"model_attestations":[]}"#;
    std::io::Write::write_all(&mut encoder, body.as_bytes()).unwrap();
    let mut truncated = encoder.finish().unwrap();
    truncated.truncate(truncated.len() - 8);
    for budget in [1, 2] {
        let server = MockServer::start().await;
        Mock::given(path("/v1/attestation/report"))
            .respond_with_err(|_: &wiremock::Request| {
                std::io::Error::from(std::io::ErrorKind::ConnectionReset)
            })
            .with_priority(1)
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/v1/attestation/report"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-encoding", "gzip")
                    .set_body_raw(truncated.clone(), "application/json"),
            )
            .with_priority(2)
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/v1/attestation/report"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .with_priority(3)
            .mount(&server)
            .await;
        let result = fetch_model_attestations(
            &options(&server, budget),
            ModelAttestationFetchOptions::new("vendor/model"),
        )
        .await;
        if budget == 1 {
            let error = result.unwrap_err();
            assert!(matches!(
                error,
                ApiError::Transport {
                    resource: ApiResource::ModelAttestation,
                    reason: ApiTransportReason::ResponseBody
                }
            ));
            assert!(error.retryable());
        } else {
            assert!(result.unwrap().attestations.is_empty());
        }
        assert_eq!(
            server.received_requests().await.unwrap().len(),
            budget as usize + 1
        );
    }
}
