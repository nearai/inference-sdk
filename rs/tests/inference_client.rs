#[path = "inference/embeddings.rs"]
mod embeddings;
#[path = "inference/ephemeral_recovery.rs"]
mod ephemeral_recovery;
#[path = "support/inference.rs"]
mod fixture;
#[path = "inference/legacy.rs"]
mod legacy;
#[path = "inference/messages.rs"]
mod messages;
#[path = "inference/pq.rs"]
mod pq;
#[path = "inference/receipts.rs"]
mod receipts;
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
    body, ohttp_config, response_request_body, setup, systemone_request, Fixture, Quote,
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
async fn chat_surfaces_stale_model_key_and_reattests_on_caller_retry() {
    for algo in [SigningAlgo::Ed25519, SigningAlgo::Ecdsa] {
        assert_ephemeral_stale_key_recovery(algo).await;
    }
}

async fn assert_ephemeral_stale_key_recovery(algo: SigningAlgo) {
    let (server, fixture, mut options) = setup(Fixture {
        ecdsa: algo == SigningAlgo::Ecdsa,
        ..Default::default()
    })
    .await;

    Mock::given(wiremock::matchers::path("/v1/chat/completions"))
        .and(wiremock::matchers::header("x-key-mode", "ephemeral"))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "error": {
                "code": "stale_model_key"
            }
        })))
        .with_priority(1)
        .expect(2)
        .mount(&server)
        .await;

    options.e2ee = true;
    options.e2ee_version = E2eeVersion::default();
    options.model_key_mode = Some(ModelKeyMode::Ephemeral);
    options.signing_algo = algo;
    let client = InferenceClient::with_options(options).unwrap();

    for attempt in 1..=2 {
        let error = client.create_chat_completion(body()).await.unwrap_err();

        assert!(matches!(
            error,
            InferenceError::Api(ApiError::StaleModelKey)
        ));
        assert_eq!(error.code(), "api.stale_model_key");
        assert!(!error.retryable());
        assert_eq!(fixture.model.load(Ordering::SeqCst), attempt);
    }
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
async fn gateway_shared_signer_preserves_all_verified_reports() {
    let (_server, fixture, options) = setup(Fixture {
        shared_model: true,
        extra_model: true,
        ..Default::default()
    })
    .await;
    let client = InferenceClient::with_options(options).unwrap();
    let deployment = client.verify_deployment("vendor/model").await.unwrap();
    assert_eq!(deployment.models.len(), 3);
    assert_ne!(deployment.models[0], deployment.models[2]);
    assert_eq!(
        deployment.models[0].evidence.signer,
        deployment.models[2].evidence.signer
    );
    assert_ne!(
        deployment.models[0].evidence.signer,
        deployment.models[1].evidence.signer
    );
    let expected = vec![deployment.models[0].clone(), deployment.models[2].clone()];
    client.create_chat_completion(body()).await.unwrap();
    let receipt = client.verify_response("chat-0").await.unwrap();
    assert_eq!(receipt.attestations, expected);
    assert_eq!(
        client.verify_response("chat-0").await.unwrap().attestations,
        expected
    );
    assert_eq!(fixture.model.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.signatures.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn gateway_stream_receipt_keeps_gateway_evidence_with_attested_models() {
    let (_server, _fixture, options) = setup(Fixture {
        shared_model: true,
        gateway_chat_receipt: true,
        ..Default::default()
    })
    .await;
    let client = InferenceClient::with_options(options).unwrap();
    let deployment = client.verify_deployment("vendor/model").await.unwrap();
    assert_eq!(deployment.models.len(), 2);
    let mut request = body();
    request["stream"] = json!(true);
    client
        .send(client.chat_request(request).unwrap())
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let receipt = client.verify_response("chat-0").await.unwrap();
    assert_eq!(receipt.signature_kind(), CompletionSignatureKind::Gateway);
    assert!(receipt.attestations.is_empty());
    let VerifiedCompletionAttestation::Gateway(gateway) = receipt.attestation else {
        panic!("gateway receipt must retain gateway evidence");
    };
    assert_eq!(gateway, deployment.gateway);
}

#[tokio::test]
async fn gateway_shared_signer_rejects_second_report_evidence_and_policy_failures() {
    struct RejectSecond(AtomicUsize);
    #[async_trait]
    impl DeploymentPolicy for RejectSecond {
        async fn verify(
            &self,
            model: &str,
            _: &MeasuredDeployment,
        ) -> Result<(), VerificationError> {
            assert_eq!(model, "vendor/model");
            if self.0.fetch_add(1, Ordering::SeqCst) == 1 {
                return Err(VerificationError::DebugEnabled);
            }
            Ok(())
        }
    }
    for bad_evidence in [true, false] {
        let (_server, fixture, mut options) = setup(Fixture {
            shared_model: true,
            bad_model: bad_evidence,
            ..Default::default()
        })
        .await;
        if !bad_evidence {
            options.model_verification.policy = Some(ModelVerificationPolicy {
                deployment: Some(Arc::new(RejectSecond(AtomicUsize::new(0)))),
                ..Default::default()
            });
        }
        let client = InferenceClient::with_options(options).unwrap();
        let error = client.create_chat_completion(body()).await.unwrap_err();
        let partial = error.partial_result().unwrap();
        assert_eq!(partial.models.len(), 1);
        assert!(partial.verified_at > 0);
        if bad_evidence {
            assert_eq!(error.code(), "binding.report_data_mismatch");
        } else {
            assert_eq!(error.code(), "policy.deployment_rejected");
            assert!(matches!(
                error.root_error(),
                InferenceError::Verification(VerificationError::DeploymentRejected { source })
                    if matches!(**source, VerificationError::DebugEnabled)
            ));
            let retry = client.verify_deployment("vendor/model").await.unwrap();
            assert_eq!(retry.models.len(), 2);
            assert_eq!(fixture.model.load(Ordering::SeqCst), 2);
        }
        assert_eq!(fixture.chat.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn gateway_policy_guards_credentials_and_gpu_policy_guards_model_callbacks() {
    struct Reject;
    #[async_trait]
    impl GatewayDeploymentPolicy for Reject {
        async fn verify(&self, deployment: &MeasuredDeployment) -> Result<(), VerificationError> {
            assert_eq!(deployment.app_compose, support::APP_COMPOSE);
            Err(VerificationError::DebugEnabled)
        }
    }
    #[async_trait]
    impl DeploymentPolicy for Reject {
        async fn verify(&self, _: &str, _: &MeasuredDeployment) -> Result<(), VerificationError> {
            panic!("model policy requires verified GPU evidence")
        }
    }
    let (server, fixture, mut options) = setup(Fixture::default()).await;
    let catalog = MockServer::start().await;
    options.golden_measurements = Some(Arc::new(
        DefaultGoldenMeasurementsVerifier::from_url(catalog.uri(), Duration::ZERO).unwrap(),
    ));
    options.gateway_verification.policy = Some(GatewayVerificationPolicy {
        deployment: Some(Arc::new(Reject)),
        ..Default::default()
    });
    options.model_verification.policy = Some(ModelVerificationPolicy {
        gpu_evidence: GpuEvidenceRequirement::Required,
        deployment: Some(Arc::new(Reject)),
        ..Default::default()
    });
    let denied = InferenceClient::with_options(options.clone())
        .unwrap()
        .create_chat_completion(body())
        .await
        .unwrap_err();
    assert_eq!(denied.code(), "policy.deployment_rejected");
    assert!(denied.partial_result().is_none());
    assert_eq!(server.received_requests().await.unwrap().len(), 1);

    options.gateway_verification.policy = None;
    let missing_gpu = InferenceClient::with_options(options)
        .unwrap()
        .create_chat_completion(body())
        .await
        .unwrap_err();
    assert_eq!(missing_gpu.code(), "policy.gpu_evidence_required");
    assert!(missing_gpu.partial_result().unwrap().models.is_empty());
    assert_eq!(fixture.model.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.chat.load(Ordering::SeqCst), 0);
    assert!(catalog.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn gateway_receipt_rejects_another_verified_routing_key() {
    let (_server, _fixture, options) = setup(Fixture {
        extra_model: true,
        ..Default::default()
    })
    .await;
    let client = InferenceClient::with_options(options).unwrap();
    assert_eq!(
        client
            .verify_deployment("vendor/model")
            .await
            .unwrap()
            .models
            .len(),
        2
    );
    // The first key (seed 8) is selected, but the fixture signs with seed 7.
    client.create_chat_completion(body()).await.unwrap();
    assert_eq!(
        client.verify_response("chat-0").await.unwrap_err().code(),
        "signature.signer_mismatch"
    );
}

#[tokio::test]
async fn gateway_receipt_keeps_its_original_signer_group_after_refresh() {
    let (_server, fixture, mut options) = setup(Fixture {
        shared_model: true,
        ..Default::default()
    })
    .await;
    options.attestation_cache_ttl = Duration::ZERO;
    let client = InferenceClient::with_options(options).unwrap();
    client.create_chat_completion(body()).await.unwrap();
    let refreshed = client.verify_deployment("vendor/model").await.unwrap();
    assert!(refreshed.models[1]
        .evidence
        .advisory_ids
        .iter()
        .any(|id| id == "shared-1"));
    let receipt = client.verify_response("chat-0").await.unwrap();
    assert_eq!(receipt.attestations.len(), 2);
    assert!(receipt.attestations[1]
        .evidence
        .advisory_ids
        .iter()
        .any(|id| id == "shared-0"));
    assert_eq!(fixture.model.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn gateway_verification_precedes_authenticated_requests() {
    struct CheckingGateway {
        server: Arc<MockServer>,
        reject: bool,
    }
    #[async_trait]
    impl IntelCpuVerifier for CheckingGateway {
        async fn verify(
            &self,
            quote: &str,
        ) -> Result<TdxQuoteVerificationResult, VerificationError> {
            // Leave the verifier pending while the executor can poll other work.
            tokio::time::sleep(Duration::from_millis(30)).await;
            let requests = self.server.received_requests().await.unwrap();
            assert_eq!(
                requests.len(),
                1,
                "credentials sent before Gateway verification"
            );
            assert!(requests[0].headers.get("authorization").is_none());
            if self.reject {
                return Err(VerificationError::DebugEnabled);
            }
            Quote.verify(quote).await
        }
    }
    for reject in [false, true] {
        let (server, fixture, mut options) = setup(Fixture::default()).await;
        let server = Arc::new(server);
        options.gateway_verification.cpu.intel = Some(Arc::new(CheckingGateway {
            server: server.clone(),
            reject,
        }));
        let client = InferenceClient::with_options(options).unwrap();
        let result = client.verify_deployment("vendor/model").await;
        if reject {
            assert_eq!(result.unwrap_err().code(), "policy.debug_enabled");
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
        } else {
            result.unwrap();
            assert_eq!(fixture.model.load(Ordering::SeqCst), 1);
        }
    }
}

#[tokio::test]
async fn clear_response_cache_preserves_session_and_applies_to_clones() {
    for tee in [false, true] {
        let fixture = Fixture::default();
        if !tee {
            *fixture.metadata.lock().unwrap() = Some(json!({
                "metadata": {"providerType": "external", "attestationSupported": false}
            }));
        }
        let (_server, f, options) = setup(fixture).await;
        let client = InferenceClient::with_options(options).unwrap();
        let first = client.create_chat_completion(body()).await.unwrap();
        let id = first["id"].as_str().unwrap();
        client.verify_response(id).await.unwrap();
        client.clone().clear_response_cache().await;
        client.clear_response_cache().await;
        assert_eq!(
            client.verify_response(id).await.unwrap_err().code(),
            "api.completion_not_found"
        );

        let next = client.create_chat_completion(body()).await.unwrap();
        client
            .verify_response(next["id"].as_str().unwrap())
            .await
            .unwrap();
        assert_eq!(f.gateway.load(Ordering::SeqCst), 1);
        assert_eq!(f.model.load(Ordering::SeqCst), usize::from(tee));
    }
}

#[tokio::test]
async fn clear_response_cache_allows_reusing_response_and_decision_ids() {
    let (_server, _f, options) = setup(Fixture::default()).await;
    let client = InferenceClient::with_options(options).unwrap();
    for _ in 0..2 {
        let response = client
            .create_response(response_request_body(false))
            .await
            .unwrap();
        let decision = client.system_one(&systemone_request()).await.unwrap();
        let ids = [
            response["id"].as_str().unwrap(),
            decision.decision_id.as_str(),
        ];
        for id in ids {
            client.verify_response(id).await.unwrap();
        }
        client.clear_response_cache().await;
        for id in ids {
            assert_eq!(
                client.verify_response(id).await.unwrap_err().code(),
                "api.completion_not_found"
            );
        }
    }
}

#[tokio::test]
async fn clear_response_cache_during_stream_prevents_late_registration() {
    for responses in [false, true] {
        let (_server, _f, options) = setup(Fixture::default()).await;
        let client = InferenceClient::with_options(options).unwrap();
        let (mut stream, id) = if responses {
            (
                client
                    .create_response_stream(response_request_body(false))
                    .await
                    .unwrap(),
                "resp_fixture",
            )
        } else {
            (
                client.create_chat_completion_stream(body()).await.unwrap(),
                "chat-0",
            )
        };
        assert!(stream.try_next().await.unwrap().is_some());
        client.clear_response_cache().await;
        while stream.try_next().await.unwrap().is_some() {}
        assert_eq!(
            client.verify_response(id).await.unwrap_err().code(),
            "api.completion_not_found"
        );
    }
}

#[tokio::test]
async fn incognito_requires_explicitly_valid_metadata_and_rejects_model_policy() {
    let fixture = Fixture {
        metadata: Mutex::new(Some(
            json!({"metadata":{"providerType":"external","attestationSupported":false}}),
        )),
        ..Default::default()
    };
    let (_server, f, mut options) = setup(fixture).await;
    let client = InferenceClient::with_options(options.clone()).unwrap();
    let deployment = client.verify_deployment("vendor/model").await.unwrap();
    assert!(deployment.models.is_empty());
    assert!(deployment.model_key.is_none());
    let c = client.create_chat_completion(body()).await.unwrap();
    assert_eq!(
        client
            .verify_response(c["id"].as_str().unwrap())
            .await
            .unwrap()
            .signature_kind(),
        CompletionSignatureKind::Gateway
    );
    assert_eq!(f.model.load(Ordering::SeqCst), 0);
    options.e2ee = true;
    assert_eq!(
        InferenceClient::with_options(options.clone())
            .unwrap()
            .verify_deployment("vendor/model")
            .await
            .unwrap_err()
            .code(),
        "policy.model_attestation_required"
    );
    options.e2ee = false;
    options.model_verification.policy = Some(Default::default());
    assert_eq!(
        InferenceClient::with_options(options)
            .unwrap()
            .verify_deployment("vendor/model")
            .await
            .unwrap_err()
            .code(),
        "policy.model_attestation_required"
    );
}

#[tokio::test]
async fn golden_requires_model_attestation_for_builtin_and_custom_verifiers() {
    struct Unreachable;

    #[async_trait]
    impl GoldenMeasurementsVerifier for Unreachable {
        async fn verify(
            &self,
            _: &VerifiedGatewayAttestation,
            _: &[VerifiedModelAttestation],
        ) -> Result<GoldenMeasurementsResult, VerificationError> {
            panic!("Golden verifier must not receive Gateway-only evidence")
        }
    }

    let catalog = MockServer::start().await;
    let built_in =
        DefaultGoldenMeasurementsVerifier::from_url(catalog.uri(), Duration::ZERO).unwrap();
    let verifiers: [Arc<dyn GoldenMeasurementsVerifier>; 2] =
        [Arc::new(built_in), Arc::new(Unreachable)];
    for verifier in verifiers {
        for (provider, supported) in [("external", true), ("vllm", false)] {
            let (_server, fixture, mut options) = setup(Fixture {
                metadata: Mutex::new(Some(json!({
                    "metadata": {"providerType": provider, "attestationSupported": supported}
                }))),
                ..Default::default()
            })
            .await;
            options.golden_measurements = Some(verifier.clone());
            let client = InferenceClient::with_options(options).unwrap();
            for error in [
                client.verify_deployment("vendor/model").await.unwrap_err(),
                client.create_chat_completion(body()).await.unwrap_err(),
            ] {
                assert_eq!(error.code(), "policy.model_attestation_required");
                assert!(error.partial_result().unwrap().models.is_empty());
            }
            // Neither attempt may cache a Gateway-only session.
            assert_eq!(fixture.gateway.load(Ordering::SeqCst), 2);
            assert_eq!(fixture.model.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.chat.load(Ordering::SeqCst), 0);
        }
    }
    assert!(catalog.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn golden_refreshes_only_cached_mismatches_and_returns_the_last_evidence() {
    #[derive(serde::Deserialize)]
    struct Case<'a> {
        reason: &'a str,
        attestations: bool,
    }
    struct Reject {
        reason: &'static str,
        calls: AtomicUsize,
    }
    #[async_trait]
    impl GoldenMeasurementsVerifier for Reject {
        async fn verify(
            &self,
            _: &VerifiedGatewayAttestation,
            models: &[VerifiedModelAttestation],
        ) -> Result<GoldenMeasurementsResult, VerificationError> {
            assert_eq!(models.len(), 2);
            Err(VerificationError::GoldenMeasurements {
                reason: self.reason,
            })
        }

        async fn verify_with_options(
            &self,
            gateway: &VerifiedGatewayAttestation,
            models: &[VerifiedModelAttestation],
            options: GoldenVerificationOptions,
        ) -> Result<GoldenMeasurementsResult, VerificationError> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(options.is_retry(), call == 2);
            assert!(!options.force_refresh());
            self.verify(gateway, models).await
        }
    }

    let cases: Vec<Case<'static>> =
        serde_json::from_str(include_str!("../../test-fixtures/golden-retries.json")).unwrap();
    for Case {
        reason,
        attestations: retry,
    } in cases
    {
        let (_server, fixture, mut options) = setup(Fixture {
            shared_model: true,
            ..Default::default()
        })
        .await;
        let verifier = Arc::new(Reject {
            reason,
            calls: AtomicUsize::new(0),
        });
        options.golden_measurements = Some(verifier.clone());
        let client = InferenceClient::with_options(options).unwrap();
        let first = client.verify_deployment("vendor/model").await.unwrap_err();
        assert_eq!(fixture.model.load(Ordering::SeqCst), 1, "{reason}");
        let last = client.create_chat_completion(body()).await.unwrap_err();
        for failure in [&first, &last] {
            assert!(matches!(failure.root_error(),
                InferenceError::Verification(VerificationError::GoldenMeasurements { reason: actual })
                    if *actual == reason
            ));
        }
        let before = first.partial_result().unwrap();
        let after = last.partial_result().unwrap();
        assert_eq!(before.gateway != after.gateway, retry, "{reason}");
        assert_eq!(before.models != after.models, retry, "{reason}");
        assert_eq!(after.models.len(), 2);
        assert_eq!(
            verifier.calls.load(Ordering::SeqCst),
            2 + usize::from(retry)
        );
        assert_eq!(fixture.model.load(Ordering::SeqCst), 1 + usize::from(retry));
        assert_eq!(fixture.chat.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn malformed_metadata_never_falls_back_to_incognito() {
    for metadata in [
        json!({"metadata":{}}),
        json!({"metadata":{"providerType":"vllm","attestationSupported":"true"}}),
        json!({"metadata":["external",false]}),
        json!([{"providerType":"external","attestationSupported":false}]),
    ] {
        let (_server, f, options) = setup(Fixture {
            metadata: Mutex::new(Some(metadata)),
            ..Default::default()
        })
        .await;
        let error = InferenceClient::with_options(options)
            .unwrap()
            .create_chat_completion(body())
            .await
            .unwrap_err();
        assert_eq!(error.code(), "api.invalid_response");
        assert!(error.partial_result().unwrap().models.is_empty());
        assert_eq!(f.model.load(Ordering::SeqCst), 0);
        assert_eq!(f.chat.load(Ordering::SeqCst), 0);
    }
}
#[tokio::test]
async fn empty_reports_invalid_candidate_and_unbound_keys_block_chat() {
    for (fixture, expected, verified_count) in [
        (
            Fixture {
                empty: true,
                ..Default::default()
            },
            "policy.model_attestation_required",
            0,
        ),
        (
            Fixture {
                bad_model: true,
                ..Default::default()
            },
            "binding.report_data_mismatch",
            1,
        ),
        (
            Fixture {
                bad_key: true,
                ..Default::default()
            },
            "binding.model_public_key_mismatch",
            0,
        ),
        (
            Fixture {
                missing_model_key: true,
                ..Default::default()
            },
            "e2ee.model_public_key_required",
            1,
        ),
    ] {
        let (_server, f, options) = setup(fixture).await;
        let error = InferenceClient::with_options(options)
            .unwrap()
            .create_chat_completion(body())
            .await
            .unwrap_err();
        assert_eq!(error.code(), expected);
        assert_eq!(error.partial_result().unwrap().models.len(), verified_count);
        assert_eq!(f.chat.load(Ordering::SeqCst), 0);
    }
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
        let request = if endpoint == "responses" {
            client
                .response_request(response_request_body(true))
                .unwrap()
        } else {
            let mut request = body();
            request["stream"] = json!(true);
            client.chat_request(request).unwrap()
        };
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
    let request = client.chat_request(value.clone()).unwrap();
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
        .send(client.chat_request(value).unwrap())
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
                .send(client.chat_request(request).unwrap())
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
    let mut request = client.chat_request(body()).unwrap();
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
    let mut request = client.chat_request(body()).unwrap();
    request.url_mut().set_path("/v1/responses/resp_fixture");
    assert!(matches!(
        client.send(request).await,
        Err(InferenceError::Api(ApiError::InvalidInput { field, .. })) if field == "request.url"
    ));
    assert_eq!(f.chat.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn permanent_receipt_failure_is_cached() {
    let (_server, f, options) = setup(Fixture {
        wrong_signer: true,
        ..Default::default()
    })
    .await;
    let client = InferenceClient::with_options(options).unwrap();
    client.create_chat_completion(body()).await.unwrap();
    for _ in 0..2 {
        assert_eq!(
            client.verify_response("chat-0").await.unwrap_err().code(),
            "signature.signer_mismatch"
        );
    }
    assert_eq!(f.signatures.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn shares_inflight_verification_and_can_disable_cache() {
    let (_server, f, mut options) = setup(Fixture::default()).await;
    let client = InferenceClient::with_options(options.clone()).unwrap();
    let (a, b) = tokio::join!(
        client.verify_deployment("vendor/model"),
        client.verify_deployment("vendor/model")
    );
    assert_eq!(a.unwrap().verified_at, b.unwrap().verified_at);
    assert_eq!(f.gateway.load(Ordering::SeqCst), 1);
    options.attestation_cache_ttl = Duration::ZERO;
    let client = InferenceClient::with_options(options).unwrap();
    client.verify_deployment("vendor/model").await.unwrap();
    client.verify_deployment("vendor/model").await.unwrap();
    assert_eq!(f.gateway.load(Ordering::SeqCst), 3);
}
#[tokio::test]
async fn forced_refresh_shares_verification_and_keeps_the_current_session_available() {
    let (_server, fixture, options) = setup(Fixture {
        shared_model: true,
        ..Default::default()
    })
    .await;
    let client = InferenceClient::with_options(options).unwrap();
    let model = "vendor/model";
    let original = client.verify_deployment(model).await.unwrap();
    let other = client.verify_deployment("vendor/other").await.unwrap();
    let refresh = VerifyOptions {
        force_refresh: true,
    };
    let mut first = Box::pin(client.verify_deployment_with_options(model, refresh));
    assert!(futures_util::poll!(&mut first).is_pending());

    let (cached, second, first) = tokio::join!(
        biased;
        client.verify_deployment(model),
        client.verify_deployment_with_options(model, refresh),
        first
    );
    assert_eq!(cached.unwrap().models, original.models);
    let refreshed = first.unwrap().models;
    assert_ne!(refreshed, original.models);
    assert_eq!(second.unwrap().models, refreshed);
    assert_eq!(
        client.verify_deployment(model).await.unwrap().models,
        refreshed
    );
    assert_eq!(
        client
            .verify_deployment("vendor/other")
            .await
            .unwrap()
            .models,
        other.models
    );
    assert_eq!(fixture.gateway.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn failed_refresh_preserves_the_cached_session_and_can_be_retried() {
    let (_server, fixture, options) = setup(Fixture {
        shared_model: true,
        ..Default::default()
    })
    .await;
    let client = InferenceClient::with_options(options).unwrap();
    let model = "vendor/model";
    let original = client.verify_deployment(model).await.unwrap();
    let refresh = VerifyOptions {
        force_refresh: true,
    };
    *fixture.metadata.lock().unwrap() = Some(json!({"metadata":{}}));
    let error = client
        .verify_deployment_with_options(model, refresh)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "api.invalid_response");
    let partial = error.partial_result().unwrap();
    assert_ne!(partial.gateway, original.gateway);
    assert!(partial.models.is_empty());
    assert_eq!(
        client.verify_deployment(model).await.unwrap().models,
        original.models
    );
    *fixture.metadata.lock().unwrap() = None;
    let refreshed = client
        .verify_deployment_with_options(model, refresh)
        .await
        .unwrap();
    assert_ne!(refreshed.models, original.models);
    assert_eq!(fixture.gateway.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn zero_response_ttl_disables_retention() {
    let (_server, _f, mut options) = setup(Fixture::default()).await;
    options.response_cache_ttl = Duration::ZERO;
    let client = InferenceClient::with_options(options).unwrap();
    client.create_chat_completion(body()).await.unwrap();
    assert_eq!(
        client.verify_response("chat-0").await.unwrap_err().code(),
        "api.completion_not_found"
    );
}

#[tokio::test]
async fn canceled_verifications_keep_other_waiters_alive() {
    let (server, fixture, options) = setup(Fixture::default()).await;
    let client = InferenceClient::with_options(options).unwrap();
    let model = "vendor/model";
    let blocked = Mock::given(wiremock::matchers::path("/v1/attestation/report"))
        .respond_with(ResponseTemplate::new(503).set_delay(Duration::from_secs(2)))
        .with_priority(1)
        .up_to_n_times(1)
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    tokio::select! {
        _ = blocked.wait_until_satisfied() => {}
        result = client.verify_deployment(model) => panic!("verification completed early: {result:?}"),
    }
    // Both new callers must share a fresh verification after the last waiter cancelled.
    let mut canceled = Box::pin(client.verify_deployment(model));
    let mut remaining = Box::pin(client.verify_deployment(model));
    assert!(futures_util::poll!(&mut canceled).is_pending());
    assert!(futures_util::poll!(&mut remaining).is_pending());
    drop(canceled);
    remaining.await.unwrap();
    assert_eq!(fixture.gateway.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.model.load(Ordering::SeqCst), 1);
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
    let mut request = client.chat_request(body()).unwrap();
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
async fn shares_concurrent_receipt_fetches_and_retries_transient_failures() {
    let (_server, f, options) = setup(Fixture {
        retry_signature: true,
        ..Default::default()
    })
    .await;
    let client = InferenceClient::with_options(options).unwrap();
    client.create_chat_completion(body()).await.unwrap();
    let (a, b) = tokio::join!(
        client.verify_response("chat-0"),
        client.verify_response("chat-0")
    );
    assert!(a.unwrap_err().retryable());
    assert!(b.unwrap_err().retryable());
    assert_eq!(f.signatures.load(Ordering::SeqCst), 1);
    let (a, b) = tokio::join!(
        tokio::time::timeout(Duration::from_millis(5), client.verify_response("chat-0")),
        client.verify_response("chat-0")
    );
    assert!(a.is_err());
    b.unwrap();
    client.verify_response("chat-0").await.unwrap();
    assert_eq!(f.signatures.load(Ordering::SeqCst), 2);
    assert_eq!(f.chat.load(Ordering::SeqCst), 1);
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
                let result = match client.send(client.chat_request(request).unwrap()).await {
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

#[tokio::test]
async fn new_completions_keep_unexpired_receipts_verifiable() {
    let (_server, _, mut options) = setup(Fixture::default()).await;
    // Keep the mock server's connection recycling out of this retention test.
    options
        .headers
        .insert("connection", "close".parse().unwrap());

    let client = InferenceClient::with_options(options).unwrap();
    for _ in 0..=1024 {
        client.create_chat_completion(body()).await.unwrap();
    }
    client.verify_response("chat-0").await.unwrap();
    client.verify_response("chat-1024").await.unwrap();
}

#[tokio::test]
async fn ephemeral_verification_rejects_missing_or_mismatched_metadata() {
    for algo in [SigningAlgo::Ed25519, SigningAlgo::Ecdsa] {
        for (field, value) in [
            ("key_mode", None),
            ("key_mode", Some("kms")),
            ("model_name", None),
            ("model_name", Some("other/model")),
        ] {
            let (_server, fixture, mut options) = setup(Fixture {
                ecdsa: algo == SigningAlgo::Ecdsa,
                model_metadata_override: Some((field, value)),
                ..Default::default()
            })
            .await;
            options.e2ee = true;
            options.e2ee_version = E2eeVersion::V4;
            options.model_key_mode = Some(ModelKeyMode::Ephemeral);
            options.signing_algo = algo;
            let client = InferenceClient::with_options(options).unwrap();

            let error = client.verify_deployment("vendor/model").await.unwrap_err();

            assert_eq!(error.code(), "binding.model_public_key_mismatch");
            assert!(error.partial_result().unwrap().models.is_empty());
            assert_eq!(fixture.chat.load(Ordering::SeqCst), 0);
        }
    }
}

#[tokio::test]
async fn default_verification_rejects_explicit_key_mode() {
    for algo in [SigningAlgo::Ed25519, SigningAlgo::Ecdsa] {
        for mode in [None, Some("ephemeral"), Some("kms")] {
            let (_server, fixture, mut options) = setup(Fixture {
                ecdsa: algo == SigningAlgo::Ecdsa,
                model_metadata_override: Some(("key_mode", mode)),
                ..Default::default()
            })
            .await;
            options.e2ee = true;
            options.e2ee_version = E2eeVersion::V4;
            options.signing_algo = algo;
            let client = InferenceClient::with_options(options).unwrap();

            let result = client.verify_deployment("vendor/model").await;

            if mode.is_some() {
                assert_eq!(
                    result.unwrap_err().code(),
                    "binding.model_public_key_mismatch"
                );
            } else {
                result.unwrap();
            }
            assert_eq!(fixture.chat.load(Ordering::SeqCst), 0);
        }
    }
}

#[tokio::test]
async fn ephemeral_recovery_covers_streaming_and_ohttp_without_replay() {
    for status in [409, 429, 503] {
        for streaming in [false, true] {
            for oblivious in [false, true] {
                let (_server, fixture, mut options) = setup(Fixture {
                    chat_status: Some(status),
                    ohttp: oblivious.then(ohttp_config),
                    ..Default::default()
                })
                .await;
                options.e2ee = true;
                options.e2ee_version = E2eeVersion::V4;
                options.model_key_mode = Some(ModelKeyMode::Ephemeral);
                options.ohttp = oblivious;
                let client = InferenceClient::with_options(options).unwrap();

                for attempt in 1..=2 {
                    let error = if streaming {
                        client
                            .create_chat_completion_stream(body())
                            .await
                            .err()
                            .unwrap()
                    } else {
                        client.create_chat_completion(body()).await.unwrap_err()
                    };
                    if status == 409 {
                        assert_eq!(error.code(), "api.stale_model_key");
                    }
                    assert_eq!(
                        fixture.chat.load(Ordering::SeqCst),
                        attempt,
                        "status={status} streaming={streaming} ohttp={oblivious}: {error:?}"
                    );
                    assert_eq!(fixture.model.load(Ordering::SeqCst), attempt);
                }
            }
        }
    }
}

#[tokio::test]
async fn ephemeral_session_keeps_a_valid_candidate_when_another_fails() {
    let (_server, _, mut options) = setup(Fixture {
        extra_model: true,
        bad_model: true,
        malformed_model: true,
        ..Default::default()
    })
    .await;
    options.e2ee = true;
    options.e2ee_version = E2eeVersion::V4;
    options.model_key_mode = Some(ModelKeyMode::Ephemeral);
    let client = InferenceClient::with_options(options).unwrap();

    let verified = client.verify_deployment("vendor/model").await.unwrap();

    assert_eq!(verified.models.len(), 2);
}

#[tokio::test]
async fn public_ephemeral_fetch_and_verify_and_manual_headers() {
    let (_server, _, options) = setup(Fixture::default()).await;
    let api = CloudApiOptions {
        api_key: options.api_key.clone(),
        base_url: options.base_url.clone(),
        headers: options.headers.clone(),
        ..Default::default()
    };
    let fetched = fetch_model_attestations(
        &api,
        ModelAttestationFetchOptions {
            key_mode: Some(ModelKeyMode::Ephemeral),
            ..ModelAttestationFetchOptions::new("vendor/model")
        },
    )
    .await
    .unwrap();
    assert_eq!(
        fetched.client_binding.key_mode,
        Some(ModelKeyMode::Ephemeral)
    );
    assert_eq!(
        fetched.client_binding.signing_algo,
        Some(SigningAlgo::Ed25519)
    );
    let verified = verify_model_attestation(
        &fetched.attestations[0],
        &fetched.client_binding,
        None,
        ModelAttestationVerifiers {
            cpu: CpuVerifiers {
                intel: Some(&Quote),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let key = ModelKey {
        xwing: None,
        key_mode: None,
        signing_algo: SigningAlgo::Ed25519,
        public_key: verified.signing_public_key.unwrap(),
    };
    for version in [E2eeVersion::V3, E2eeVersion::V4] {
        let request = reqwest::Client::new()
            .post(format!("{}/chat/completions", options.base_url))
            .json(&body())
            .build()
            .unwrap();
        let result = prepare_e2ee_chat_request_with_key_mode(
            request,
            &key,
            version,
            Some(ModelKeyMode::Ephemeral),
        );
        if version == E2eeVersion::V3 {
            assert!(matches!(
                result,
                Err(InferenceError::Api(ApiError::InvalidInput { field, .. })) if field == "key_mode"
            ));
        } else {
            let prepared: PreparedE2eeRequest = result.unwrap();
            assert_eq!(prepared.request.headers()["x-key-mode"], "ephemeral");
        }
    }
}

#[test]
fn manual_ephemeral_ecdsa_pin_and_endpoints() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../../test-fixtures/ephemeral-model-key.json")).unwrap();
    let public = fixture["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["algorithm"] == "ecdsa")
        .unwrap()["public_key"]
        .as_str()
        .unwrap();
    for encoded in [public.to_owned(), format!("04{public}")] {
        let key = ModelKey {
            xwing: None,
            key_mode: None,
            signing_algo: SigningAlgo::Ecdsa,
            public_key: encoded,
        };
        for endpoint in [
            "/v1/chat/completions",
            "/v1/embeddings",
            "/v1/messages",
            "/v1/responses",
            "/v1/completions",
            "/v1/images/generations",
        ] {
            let request = reqwest::Client::new()
                .post(format!("https://example.test{endpoint}"))
                .json(&body())
                .build()
                .unwrap();
            let result = prepare_e2ee_v4_request_with_key_mode(
                request,
                &key,
                None,
                Some(ModelKeyMode::Ephemeral),
            );
            if endpoint == "/v1/chat/completions" {
                let prepared: PreparedE2eeRequest = result.unwrap();
                assert_eq!(prepared.request.headers()["x-model-pub-key"], public);
            } else {
                assert!(matches!(
                    result,
                    Err(InferenceError::Api(ApiError::InvalidInput { field, .. })) if field == "endpoint_path"
                ));
            }
        }
    }
}

#[tokio::test]
async fn ephemeral_fetch_rejects_unusable_responses() {
    for payload in [
        json!(null),
        json!({"model_attestations": null}),
        json!({"model_attestations": {}}),
        json!({"model_attestations": [null, {}]}),
    ] {
        let server = wiremock::MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).set_body_json(payload))
            .mount(&server)
            .await;
        let api = CloudApiOptions {
            base_url: server.uri(),
            ..Default::default()
        };

        let result = fetch_model_attestations(
            &api,
            ModelAttestationFetchOptions {
                key_mode: Some(ModelKeyMode::Ephemeral),
                ..ModelAttestationFetchOptions::new("model")
            },
        )
        .await;

        assert!(matches!(result, Err(ApiError::InvalidResponse { .. })));
    }
}

#[tokio::test]
async fn verify_deployment_rejects_invalid_model_ids_before_dispatch() {
    let (server, _, options) = setup(Fixture::default()).await;
    let client = InferenceClient::with_options(options).unwrap();
    let cases: serde_json::Value =
        serde_json::from_str(include_str!("../../test-fixtures/cloud-api-inputs.json")).unwrap();
    for invalid in cases["invalid_path_ids"].as_array().unwrap() {
        let id = invalid.as_str().unwrap();
        let expected = if id.is_empty() {
            "missing_model"
        } else {
            "unsupported_value"
        };
        let err = client.verify_deployment(id).await.unwrap_err();
        assert!(
            matches!(err, InferenceError::Api(ApiError::InvalidInput {field, reason, ..})
            if field == "model" && reason == expected)
        );
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn verify_deployment_uses_only_the_named_attestation_capabilities() {
    let (server, fixture, options) = setup(Fixture::default()).await;
    let client = InferenceClient::with_options(options).unwrap();
    *fixture.metadata.lock().unwrap() = Some(json!({
        "metadata":{"providerType":"vllm","attestationSupported":true,"AttestationSupported":false},
        "inputCostPerToken":{"amount":1000,"scale":9}
    }));
    let report = client.verify_deployment("vendor/model").await.unwrap();
    assert_eq!(report.models.len(), 1);
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.url.path() == "/v1/model/vendor%2Fmodel")
            .count(),
        1
    );
    assert_eq!(fixture.model.load(Ordering::SeqCst), 1);
}
