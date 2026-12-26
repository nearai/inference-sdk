#[path = "inference/batches.rs"]
mod batches;
#[path = "inference/deployment_cache.rs"]
mod deployment_cache;
#[path = "inference/embeddings.rs"]
mod embeddings;
#[path = "inference/ephemeral_model_key.rs"]
mod ephemeral_model_key;
#[path = "inference/ephemeral_recovery.rs"]
mod ephemeral_recovery;
#[path = "support/inference.rs"]
mod fixture;
#[path = "inference/gateway_only.rs"]
mod gateway_only;
#[path = "inference/image_generation.rs"]
mod image_generation;
#[path = "inference/legacy.rs"]
mod legacy;
#[path = "inference/messages.rs"]
mod messages;
#[path = "inference/model_signers.rs"]
mod model_signers;
#[path = "inference/pq.rs"]
mod pq;
#[path = "inference/receipts.rs"]
mod receipts;
#[path = "inference/response_cache.rs"]
mod response_cache;
#[path = "inference/responses.rs"]
mod responses;
#[path = "inference/retry.rs"]
mod retry;
mod support;
#[path = "inference/systemone.rs"]
mod systemone;
#[path = "inference/systemone_input.rs"]
mod systemone_input;

use async_trait::async_trait;
use fixture::{
    body, ohttp_config, post_json, response_request_body, setup, systemone_request, Fixture, Quote,
};
use futures_util::{StreamExt, TryStreamExt};
use nearai_inference_sdk::*;
use serde_json::json;
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn clients_propagate_custom_amd_rejection_without_falling_back() {
    struct RejectAmd;
    #[async_trait]
    impl AmdCpuVerifier for RejectAmd {
        async fn verify(
            &self,
            evidence: &SnpReportEvidence,
        ) -> Result<SnpReportVerificationResult, VerificationError> {
            assert_eq!(evidence.report, [1, 2, 3]);
            Err(VerificationError::DebugEnabled)
        }
    }
    let (_server, _, mut options) = setup(Fixture {
        snp: true,
        ..Default::default()
    })
    .await;
    options.model_verification.cpu.amd = Some(Arc::new(RejectAmd));
    let error = {
        InferenceClient::with_options(options)
            .unwrap()
            .verify_deployment("vendor/model")
            .await
            .unwrap_err()
    };
    assert_eq!(error.code(), "policy.debug_enabled");
}

#[tokio::test]
async fn clients_use_the_configured_nvidia_verifier_for_each_model_report() {
    let (_server, _, mut options) = setup(Fixture {
        nvidia: true,
        extra_model: true,
        ..Default::default()
    })
    .await;
    options.model_verification.gpu.nvidia = Some(Arc::new(support::FixtureGpuVerifier));
    options.model_verification.policy = Some(ModelVerificationPolicy {
        gpu_evidence: GpuEvidenceRequirement::Required,
        ..Default::default()
    });
    let reports = {
        InferenceClient::with_options(options)
            .unwrap()
            .verify_deployment("vendor/model")
            .await
            .unwrap()
            .models
    };
    assert_eq!(reports.len(), 2);
    assert!(reports
        .iter()
        .all(|report| report.gpu_evidence == GpuEvidenceStatus::Verified));
}

#[derive(serde::Deserialize)]
struct StreamReceiptCase {
    name: String,
    ending: String,
    error: Option<String>,
}

fn stream_receipt_cases(endpoint: &str) -> Vec<StreamReceiptCase> {
    let mut cases: serde_json::Value =
        serde_json::from_str(include_str!("../../test-fixtures/stream-receipts.json")).unwrap();
    serde_json::from_value(cases[endpoint].take()).unwrap()
}

#[tokio::test]
async fn inference_retry_chat_stream_receipt() {
    let start = "data: {\"id\":\"chat-1\",\"choices\":[]}\n\n";
    for crate::StreamReceiptCase {
        name,
        ending,
        error,
    } in crate::stream_receipt_cases("chat")
    {
        let wire = format!("{start}{ending}").into_bytes();
        for e2ee in [false, true] {
            let (server, fixture, mut options) = setup(Fixture {
                chat: AtomicUsize::new(1),
                response_body: Some(wire.clone()),
                ..Default::default()
            })
            .await;
            options.e2ee = e2ee;
            let client = InferenceClient::with_options(options)
                .unwrap()
                .with_max_retries(1);
            let read = client
                .create_chat_completion_stream(body())
                .await
                .unwrap()
                .try_collect::<Vec<_>>()
                .await;
            let receipt = client.verify_response("chat-1").await;
            assert_eq!(retry::chat_sends(&server).await, 1);
            if let Some(expected) = error.as_deref() {
                assert_eq!(read.unwrap_err().code(), expected, "{name}");
                assert_eq!(receipt.unwrap_err().code(), expected, "{name}");
                assert_eq!(fixture.signatures.load(Ordering::SeqCst), 0);
            } else {
                let chunks = read.unwrap();
                assert_eq!(chunks.len(), if !ending.contains("[DONE]") { 2 } else { 1 });
                assert!(chunks.iter().all(|chunk| chunk["id"] == "chat-1"));
                assert_eq!(receipt.unwrap().id, "chat-1");
                assert_eq!(fixture.signatures.load(Ordering::SeqCst), 1);
            }
            assert_eq!(
                client.verify_response("other").await.unwrap_err().code(),
                "api.completion_not_found",
                "{name}"
            );
        }
    }
}

#[tokio::test]
async fn chat_http_errors_keep_completion_resource_and_retryability() {
    for status in [429, 503] {
        let (server, _, options) = setup(Fixture::default()).await;
        Mock::given(wiremock::matchers::path("/v1/chat/completions"))
            .respond_with(ResponseTemplate::new(status))
            .with_priority(1)
            .mount(&server)
            .await;
        let client = InferenceClient::with_options(options).unwrap();
        let errors = [
            client.create_chat_completion(body()).await.unwrap_err(),
            client
                .create_chat_completion_stream(body())
                .await
                .err()
                .unwrap(),
        ];
        for error in errors {
            assert!(error.retryable(), "{error}");
            assert!(matches!(
                error,
                InferenceError::Api(ApiError::HttpStatus {
                    resource: ApiResource::Completion,
                    status: actual,
                    ..
                }) if actual == status
            ));
        }
    }
}

#[tokio::test]
async fn first_encrypted_chat_defaults_to_v4() {
    let (server, fixture, mut options) =
        fixture::setup_with_default_version(Fixture::default()).await;
    Mock::given(wiremock::matchers::path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(400))
        .with_priority(1)
        .expect(1)
        .mount(&server)
        .await;
    options.e2ee = true;
    let client = InferenceClient::with_options(options).unwrap();
    let error = client.create_chat_completion(body()).await.unwrap_err();
    assert!(matches!(
        error,
        InferenceError::Api(ApiError::HttpStatus {
            resource: ApiResource::Completion,
            status: 400,
            ..
        })
    ));
    let requests = server.received_requests().await.unwrap();
    let chat = requests
        .iter()
        .find(|r| r.url.path() == "/v1/chat/completions")
        .unwrap();
    assert_eq!(chat.headers["x-encryption-version"], "4");
    assert_eq!(fixture.gateway.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.model.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn creation_rejects_unexpected_stream_modes_without_retaining_a_receipt() {
    for path in ["chat/completions", "responses", "messages"] {
        let (server, _, options) = setup(Fixture::default()).await;
        let client = InferenceClient::with_options(options)
            .unwrap()
            .with_max_retries(1);
        for stream in [true, false] {
            let response = if stream {
                ResponseTemplate::new(200).set_body_json(json!({"id":"unexpected"}))
            } else {
                ResponseTemplate::new(200)
                    .set_body_raw("data: {\"id\":\"unexpected\"}\n\n", "text/event-stream")
            };
            Mock::given(wiremock::matchers::path(format!("/v1/{path}")))
                .respond_with(response)
                .expect(1)
                .up_to_n_times(1)
                .with_priority(1)
                .mount(&server)
                .await;
            let error = match (path, stream) {
                ("chat/completions", true) => {
                    client.create_chat_completion_stream(body()).await.err()
                }
                ("chat/completions", false) => client.create_chat_completion(body()).await.err(),
                ("responses", true) => client
                    .create_response_stream(response_request_body(false))
                    .await
                    .err(),
                ("responses", false) => client
                    .create_response(response_request_body(false))
                    .await
                    .err(),
                (_, true) => client
                    .create_message_stream(messages::message_request_body(false))
                    .await
                    .err(),
                (_, false) => client
                    .create_message(messages::message_request_body(false))
                    .await
                    .err(),
            };
            assert_eq!(error.unwrap().code(), "api.invalid_response");
            assert_eq!(
                client
                    .verify_response("unexpected")
                    .await
                    .unwrap_err()
                    .code(),
                "api.completion_not_found"
            );
        }
        let posts = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .filter(|r| r.method == reqwest::Method::POST)
            .count();
        assert_eq!(posts, 2);
    }
}

#[tokio::test]
async fn verifies_before_chat_and_retains_exact_bytes_and_cached_evidence() {
    let (_server, f, options) = setup(Fixture::default()).await;
    let client = InferenceClient::with_options(options.clone()).unwrap();
    let independent = InferenceClient::with_options(options).unwrap();
    let first = client.verify_deployment("vendor/model").await.unwrap();
    let second = client
        .clone()
        .verify_deployment("vendor/model")
        .await
        .unwrap();
    assert_eq!(first.verified_at, second.verified_at);
    assert_eq!(first.models.len(), 1);
    let completion = client.create_chat_completion(body()).await.unwrap();
    let id = completion["id"].as_str().unwrap();
    let verified = client.verify_response(id).await.unwrap();
    assert_eq!(
        verified.signature_kind(),
        CompletionSignatureKind::ProviderTee
    );
    client
        .with_max_retries(1)
        .verify_response(id)
        .await
        .unwrap();
    assert_eq!(f.gateway.load(Ordering::SeqCst), 1);
    assert_eq!(f.signatures.load(Ordering::SeqCst), 1);

    assert_eq!(
        independent.verify_response(id).await.unwrap_err().code(),
        "api.completion_not_found"
    );
    let other = independent.verify_deployment("vendor/model").await.unwrap();
    assert_ne!(
        first.gateway.report.evidence.nonce,
        other.gateway.report.evidence.nonce
    );
    assert_eq!(f.gateway.load(Ordering::SeqCst), 2);
    assert_eq!(f.model.load(Ordering::SeqCst), 2);
    assert_eq!(f.signatures.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn done_without_id_is_rejected_before_exposing_it() {
    for endpoint in ["chat/completions", "responses"] {
        let (server, _, options) = setup(Fixture::default()).await;
        let payload = if endpoint == "responses" {
            json!({"response": {"id": "late-id"}})
        } else {
            json!({"id": "late-id"})
        };
        Mock::given(wiremock::matchers::path(format!("/v1/{endpoint}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_bytes(format!("data: [DONE]\n\ndata: {payload}\n\n").into_bytes()),
            )
            .with_priority(1)
            .mount(&server)
            .await;
        let client = InferenceClient::with_options(options).unwrap();
        let input = if endpoint == "responses" {
            response_request_body(true)
        } else {
            let mut input = body();
            input["stream"] = json!(true);
            input
        };
        let request = post_json(&client, endpoint, &input);
        let mut response = client.send(request).await.unwrap();
        assert_eq!(
            response.body.next().await.unwrap().unwrap_err().code(),
            "api.invalid_response"
        );
        assert_eq!(
            client.verify_response("late-id").await.unwrap_err().code(),
            "api.completion_not_found"
        );
    }
}

#[tokio::test]
async fn streaming_retains_tail_and_does_not_verify_partial_responses() {
    let (_server, _f, options) = setup(Fixture::default()).await;
    let client = InferenceClient::with_options(options).unwrap();
    let mut value = body();
    value["stream"] = json!(true);
    let request = post_json(&client, "chat/completions", &value);
    let mut response = client.send(request).await.unwrap();
    let first = response.body.next().await.unwrap().unwrap();
    assert!(std::str::from_utf8(&first).unwrap().contains("Hello"));
    let mut pending = Box::pin(client.verify_response("chat-0"));
    assert!(futures_util::poll!(&mut pending).is_pending());
    let terminal = response.body.next().await.unwrap().unwrap();
    assert!(terminal.starts_with(b"data: [DONE]"));
    drop(response);
    pending.await.unwrap();
    let mut response = client
        .send(post_json(&client, "chat/completions", &value))
        .await
        .unwrap();
    response.body.next().await.unwrap().unwrap();
    drop(response);
    assert_eq!(
        client.verify_response("chat-1").await.unwrap_err().code(),
        "api.transport_failed"
    );
}

#[tokio::test]
async fn compressed_chat_responses_keep_receipts() {
    for encoding in ["gzip", "br"] {
        for streaming in [false, true] {
            let (_server, _, options) = setup(Fixture {
                response_encoding: Some(encoding),
                ..Default::default()
            })
            .await;
            let client = InferenceClient::with_options(options).unwrap();
            let mut request = body();
            request["stream"] = json!(streaming);
            let response = client
                .send(post_json(&client, "chat/completions", &request))
                .await
                .unwrap();
            assert!(!response.headers.contains_key("content-encoding"));
            assert!(!response.headers.contains_key("content-length"));
            response.bytes().await.unwrap();
            client.verify_response("chat-0").await.unwrap();
        }
    }
}

#[tokio::test]
async fn owns_authentication_and_rejects_other_endpoints() {
    let (_server, f, options) = setup(Fixture::default()).await;
    let client = InferenceClient::with_options(options).unwrap();
    let mut request = post_json(&client, "chat/completions", &body());
    request
        .headers_mut()
        .insert("authorization", "Bearer wrong".parse().unwrap());
    request
        .headers_mut()
        .insert("api-key", "wrong".parse().unwrap());
    request
        .headers_mut()
        .insert("x-encryption-version", "99".parse().unwrap());
    client.send(request).await.unwrap().bytes().await.unwrap();
    let request = post_json(&client, "responses/resp_fixture", &body());
    assert!(matches!(
        client.send(request).await,
        Err(InferenceError::Api(ApiError::InvalidInput { field, .. })) if field == "request.url"
    ));
    assert_eq!(f.chat.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn header_credentials_override_adapted_requests_and_disable_compression() {
    let (_server, _f, mut options) = setup(Fixture {
        header_auth: true,
        ..Default::default()
    })
    .await;
    options.api_key = None;
    options
        .headers
        .insert("api-key", "fixture".parse().unwrap());
    let client = InferenceClient::with_options(options).unwrap();
    let mut request = post_json(&client, "chat/completions", &body());
    request
        .headers_mut()
        .insert("api-key", "wrong".parse().unwrap());
    request
        .headers_mut()
        .insert("authorization", "Bearer wrong".parse().unwrap());
    request
        .headers_mut()
        .insert("accept-encoding", "gzip".parse().unwrap());
    client.send(request).await.unwrap().bytes().await.unwrap();
    client.verify_response("chat-0").await.unwrap();
}

#[tokio::test]
async fn encrypted_json_and_sse_preserve_wire_receipts_for_both_algorithms() {
    for ecdsa in [false, true] {
        let (_server, f, mut options) = setup(Fixture {
            ecdsa,
            shared_model: true,
            extra_model: true,
            first_model_key_missing: true,
            ..Default::default()
        })
        .await;
        options.e2ee = true;
        if ecdsa {
            options.signing_algo = SigningAlgo::Ecdsa;
        }
        let client = InferenceClient::with_options(options).unwrap();
        let deployment = client.verify_deployment("vendor/model").await.unwrap();
        assert_eq!(deployment.models.len(), 4);
        assert!(deployment.models[0].signing_public_key.is_none());
        let selected = deployment.model_key.unwrap();
        assert_eq!(
            Some(selected.public_key),
            deployment.models[1].signing_public_key
        );
        assert_eq!(
            selected.signing_algo,
            deployment.models[1].evidence.signer.signing_algo
        );
        let expected = vec![deployment.models[1].clone(), deployment.models[3].clone()];
        let completion = client.create_chat_completion(body()).await.unwrap();
        assert_eq!(completion["choices"][0]["message"]["content"], "Hello");
        assert_eq!(
            client.verify_response("chat-0").await.unwrap().attestations,
            expected
        );
        let chunks: Vec<_> = client
            .create_chat_completion_stream(body())
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap();
        assert!(chunks
            .iter()
            .any(|chunk| chunk["choices"][0]["delta"]["content"] == "Hello"));
        assert_eq!(
            client.verify_response("chat-1").await.unwrap().attestations,
            expected
        );
        for (request, response, _) in f.receipts.lock().unwrap().values() {
            assert!(!String::from_utf8_lossy(request).contains("Hello"));
            assert!(!String::from_utf8_lossy(response).contains("Hello"));
        }
    }
}

#[tokio::test]
async fn incompatible_options_fail_before_client_or_standalone_deployment_verification() {
    let server = MockServer::start().await;
    let defaults = InferenceClientOptions {
        base_url: format!("{}/v1", server.uri()),
        ..Default::default()
    };
    let ohttp = InferenceClientOptions {
        ohttp: true,
        signing_algo: SigningAlgo::Ecdsa,
        ..defaults.clone()
    };
    let verification = VerifyDeploymentOptions {
        base_url: defaults.base_url.clone(),
        ohttp: true,
        signing_algo: SigningAlgo::Ecdsa,
        ..Default::default()
    };
    let ephemeral = InferenceClientOptions {
        model_key_mode: Some(ModelKeyMode::Ephemeral),
        ..defaults
    };
    let v3 = InferenceClientOptions {
        e2ee: true,
        e2ee_version: E2eeVersion::V3,
        ..ephemeral.clone()
    };
    for (error, field) in [
        (
            verify_deployment("example/model", verification).await.err(),
            "signing_algo",
        ),
        (InferenceClient::with_options(ohttp).err(), "signing_algo"),
        (
            InferenceClient::with_options(ephemeral).err(),
            "model_key_mode",
        ),
        (InferenceClient::with_options(v3).err(), "model_key_mode"),
    ] {
        let Some(InferenceError::Api(ApiError::InvalidInput {
            field: actual_field,
            reason,
            ..
        })) = error
        else {
            panic!("expected invalid {field}, got {error:?}");
        };
        assert_eq!(actual_field, field);
        assert_eq!(reason, "unsupported_value");
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn integrated_ohttp_authenticates_config_and_verifies_inner_receipts() {
    for case in [
        "valid",
        "missing",
        "wrong_signer",
        "bad_signature",
        "bad_config",
        "tampered_final",
    ] {
        let (server, f, mut options) = setup(Fixture {
            ohttp: if case == "missing" {
                None
            } else {
                Some(ohttp_config())
            },
            wrong_ohttp_signer: case == "wrong_signer",
            bad_ohttp_signature: case == "bad_signature",
            bad_ohttp_config: case == "bad_config",
            tampered_ohttp_response: case == "tampered_final",
            ..Default::default()
        })
        .await;
        options.ohttp = true;
        options.e2ee = true;
        // Exercise JSON and SSE, with encryption inside the OHTTP tunnel.
        for streaming in [false, true] {
            let mut request = body();
            request["stream"] = json!(streaming);
            let (result, receipt) = {
                let client = InferenceClient::with_options(options.clone())
                    .unwrap()
                    .with_max_retries(2);
                let result = match client
                    .send(post_json(&client, "chat/completions", &request))
                    .await
                {
                    Ok(r) => r.bytes().await,
                    Err(e) => Err(e),
                };
                let receipt = if result.is_ok() {
                    Some(
                        client
                            .verify_response(&format!("chat-{}", usize::from(streaming)))
                            .await
                            .map(|receipt| receipt.attestations.len()),
                    )
                } else {
                    assert_eq!(
                        client.verify_response("chat-0").await.unwrap_err().code(),
                        "api.completion_not_found"
                    );
                    None
                };
                (result, receipt)
            };
            if case == "valid" {
                assert!(String::from_utf8(result.unwrap())
                    .unwrap()
                    .contains("Hello"));
                let attestation_count = receipt.unwrap().unwrap();
                assert_eq!(attestation_count, 1);
            } else {
                let error = result.unwrap_err();
                assert_eq!(
                    error.code(),
                    match case {
                        "missing" => "ohttp.attestation_required",
                        "wrong_signer" => "ohttp.signer_mismatch",
                        "bad_signature" => "ohttp.signature_invalid",
                        "bad_config" => "ohttp.key_config_invalid",
                        "tampered_final" => "ohttp.decryption_failed",
                        _ => unreachable!(),
                    }
                );
                assert_eq!(
                    f.chat.load(Ordering::SeqCst),
                    if case == "tampered_final" {
                        1 + usize::from(streaming)
                    } else {
                        0
                    }
                );
                assert_eq!(f.signatures.load(Ordering::SeqCst), 0);
                if case == "tampered_final" {
                    assert!(error.partial_result().is_none());
                } else {
                    let partial = error.partial_result().expect("verified Gateway");
                    assert!(partial.models.is_empty());
                    assert!(partial.verified_at > 0);
                    assert_eq!(f.model.load(Ordering::SeqCst), 0);
                    let requests = server.received_requests().await.unwrap();
                    assert_eq!(requests.len(), 1 + usize::from(streaming));
                    let report = &requests.last().unwrap().url;
                    assert_eq!(report.path(), "/v1/attestation/report");
                    assert!(!report.query_pairs().any(|(key, _)| key == "model"));
                    assert!(report.query_pairs().any(|(key, value)| {
                        key == "nonce" && value == partial.gateway.report.evidence.nonce
                    }));
                }
            }
        }
    }
}
