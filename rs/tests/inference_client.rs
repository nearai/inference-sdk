#[path = "inference/embeddings.rs"]
mod embeddings;
#[path = "support/inference.rs"]
mod fixture;
#[path = "inference/image_generation.rs"]
mod image_generation;
#[path = "inference/legacy.rs"]
mod legacy;
#[path = "inference/messages.rs"]
mod messages;
#[path = "inference/responses.rs"]
mod responses;
#[path = "inference/retry.rs"]
mod retry;
mod support;
#[path = "inference/systemone.rs"]
mod systemone;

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
async fn client_propagates_custom_amd_rejection_without_falling_back() {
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
    let error = InferenceClient::with_options(options)
        .unwrap()
        .verify("vendor/model")
        .await
        .unwrap_err();
    assert_eq!(error.code(), "policy.debug_enabled");
}

#[tokio::test]
async fn client_uses_the_configured_nvidia_verifier_for_each_model_report() {
    let (_server, _, mut options) = setup(Fixture {
        nvidia: true,
        extra_model: true,
        ..Default::default()
    })
    .await;
    options.model_verification.gpu.nvidia = Some(Arc::new(support::FixtureGpuVerifier));
    options.model_verification.policy = Some(ModelAttestationPolicy {
        gpu_evidence: GpuEvidenceRequirement::Required,
        ..Default::default()
    });
    let reports = InferenceClient::with_options(options)
        .unwrap()
        .verify("vendor/model")
        .await
        .unwrap()
        .models;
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
    let mut cases: std::collections::HashMap<String, Vec<StreamReceiptCase>> =
        serde_json::from_str(include_str!("../../test-fixtures/stream-receipts.json")).unwrap();
    cases.remove(endpoint).unwrap()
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
async fn streaming_creation_rejects_a_json_response_without_retaining_a_receipt() {
    let (server, _, options) = setup(Fixture::default()).await;
    Mock::given(wiremock::matchers::path("/v1/chat/completions"))
        .and(wiremock::matchers::body_partial_json(
            json!({"stream": true}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id":"unexpected"})))
        .expect(1)
        .with_priority(1)
        .mount(&server)
        .await;
    let client = InferenceClient::with_options(options).unwrap();
    let error = client
        .create_chat_completion_stream(body())
        .await
        .err()
        .unwrap();
    assert_eq!(error.code(), "api.invalid_response");
    assert_eq!(
        client
            .verify_response("unexpected")
            .await
            .unwrap_err()
            .code(),
        "api.completion_not_found"
    );
}

#[tokio::test]
async fn verifies_before_chat_and_retains_exact_bytes_and_cached_evidence() {
    let (_server, f, options) = setup(Fixture::default()).await;
    let client = InferenceClient::with_options(options).unwrap();
    let first = client.verify("vendor/model").await.unwrap();
    let second = client.verify("vendor/model").await.unwrap();
    assert_eq!(first.verified_at, second.verified_at);
    assert_eq!(first.models.len(), 1);
    let completion = client.create_chat_completion(body()).await.unwrap();
    let id = completion["id"].as_str().unwrap();
    let verified = client.verify_response(id).await.unwrap();
    assert_eq!(
        verified.signature_kind(),
        CompletionSignatureKind::ProviderTee
    );
    client.verify_response(id).await.unwrap();
    assert_eq!(f.gateway.load(Ordering::SeqCst), 1);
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
    let preflight = client.verify("vendor/model").await.unwrap();
    assert_eq!(preflight.models.len(), 3);
    assert_ne!(preflight.models[0], preflight.models[2]);
    assert_eq!(
        preflight.models[0].evidence.signer,
        preflight.models[2].evidence.signer
    );
    assert_ne!(
        preflight.models[0].evidence.signer,
        preflight.models[1].evidence.signer
    );
    let expected = vec![preflight.models[0].clone(), preflight.models[2].clone()];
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
    let preflight = client.verify("vendor/model").await.unwrap();
    assert_eq!(preflight.models.len(), 2);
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
    assert_eq!(gateway, preflight.gateway);
}

#[tokio::test]
async fn model_attestation_503_blocks_chat_and_recovers_on_next_call() {
    let (_server, f, mut options) = setup(Fixture {
        first_model_attestation_status: Some(503),
        ..Default::default()
    })
    .await;
    options.e2ee = false;
    let client = InferenceClient::with_options(options).unwrap();

    let error = client.create_chat_completion(body()).await.unwrap_err();
    assert!(matches!(
        error,
        InferenceError::Api(ApiError::HttpStatus {
            resource: ApiResource::ModelAttestation,
            status: 503,
        })
    ));
    assert!(error.retryable());
    assert_eq!(f.gateway.load(Ordering::SeqCst), 1);
    assert_eq!(f.model.load(Ordering::SeqCst), 1);
    assert_eq!(f.chat.load(Ordering::SeqCst), 0);
    assert_eq!(f.signatures.load(Ordering::SeqCst), 0);

    let completion = client.create_chat_completion(body()).await.unwrap();
    let id = completion["id"].as_str().unwrap();
    let receipt = client.verify_response(id).await.unwrap();
    assert_eq!(receipt.id, id);
    assert_eq!(
        receipt.signature_kind(),
        CompletionSignatureKind::ProviderTee
    );
    assert_eq!(f.gateway.load(Ordering::SeqCst), 2);
    assert_eq!(f.model.load(Ordering::SeqCst), 2);
    assert_eq!(f.chat.load(Ordering::SeqCst), 1);
    assert_eq!(f.signatures.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn gateway_shared_signer_rejects_second_report_evidence_and_policy_failures() {
    struct RejectSecond(AtomicUsize);
    #[async_trait]
    impl DeploymentVerifier for RejectSecond {
        async fn verify(&self, _: &MeasuredDeployment) -> Result<(), VerificationError> {
            if self.0.fetch_add(1, Ordering::SeqCst) == 1 {
                return Err(VerificationError::DeploymentProvenanceRejected);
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
            options.model_verification.deployment =
                Some(Arc::new(RejectSecond(AtomicUsize::new(0))));
        }
        let client = InferenceClient::with_options(options).unwrap();
        assert!(client.create_chat_completion(body()).await.is_err());
        assert_eq!(fixture.chat.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn gateway_receipt_rejects_another_verified_routing_key() {
    let (_server, _fixture, options) = setup(Fixture {
        extra_model: true,
        ..Default::default()
    })
    .await;
    let client = InferenceClient::with_options(options).unwrap();
    assert_eq!(client.verify("vendor/model").await.unwrap().models.len(), 2);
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
    let refreshed = client.verify("vendor/model").await.unwrap();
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
    for (reject, pq) in [(false, false), (true, false), (true, true)] {
        let (server, fixture, mut options) = setup(Fixture::default()).await;
        let server = Arc::new(server);
        options.gateway_verification.cpu.intel = Some(Arc::new(CheckingGateway {
            server: server.clone(),
            reject,
        }));
        if pq {
            options.e2ee = true;
            options.e2ee_version = E2eeVersion::V4;
            options.signing_algo = SigningAlgo::MlDsa65;
        }
        let client = InferenceClient::with_options(options).unwrap();
        if pq {
            let result = client
                .create_chat_completion(json!({"model":"vendor/model"}))
                .await;

            assert_eq!(result.unwrap_err().code(), "policy.debug_enabled");
            assert_eq!(server.received_requests().await.unwrap().len(), 1);
            continue;
        }

        let result = client.verify("vendor/model").await;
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
async fn encrypted_ml_dsa_rejects_a_classical_gateway_before_model_requests() {
    for signing_algo in [SigningAlgo::MlDsa65, SigningAlgo::MlDsa87] {
        let (server, _, mut options) = setup(Fixture::default()).await;
        options.e2ee = true;
        options.e2ee_version = E2eeVersion::V4;
        options.signing_algo = signing_algo;
        let client = InferenceClient::with_options(options).unwrap();

        let failure = client.verify("vendor/model").await.unwrap_err();
        let requests = server.received_requests().await.unwrap();

        assert_eq!(failure.code(), "signature.signer_mismatch");
        assert_eq!(requests.len(), 1);
        assert!(!requests[0].headers.contains_key("authorization"));

        let query = requests[0]
            .url
            .query_pairs()
            .collect::<std::collections::HashMap<_, _>>();
        assert_eq!(query["signing_algo"], signing_algo.to_string());
        assert!(!query.contains_key("model"));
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
    assert!(client
        .verify("vendor/model")
        .await
        .unwrap()
        .models
        .is_empty());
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
            .verify("vendor/model")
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
            .verify("vendor/model")
            .await
            .unwrap_err()
            .code(),
        "policy.model_attestation_required"
    );
}

/* Golden Measurements is only available to unit tests.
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

    // Keep the built-in verifier's parallel catalog request local.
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
                client.verify("vendor/model").await.unwrap_err(),
                client.create_chat_completion(body()).await.unwrap_err(),
            ] {
                assert_eq!(error.code(), "policy.model_attestation_required");
            }
            // Neither attempt may cache a Gateway-only session.
            assert_eq!(fixture.gateway.load(Ordering::SeqCst), 2);
            assert_eq!(fixture.model.load(Ordering::SeqCst), 0);
            assert_eq!(fixture.chat.load(Ordering::SeqCst), 0);
        }
    }
}
*/

#[tokio::test]
async fn malformed_metadata_never_falls_back_to_incognito() {
    for metadata in [
        json!({"metadata":{}}),
        json!({"metadata":{"providerType":"vllm","attestationSupported":"true"}}),
    ] {
        let (_server, f, options) = setup(Fixture {
            metadata: Mutex::new(Some(metadata)),
            ..Default::default()
        })
        .await;
        assert!(InferenceClient::with_options(options)
            .unwrap()
            .create_chat_completion(body())
            .await
            .is_err());
        assert_eq!(f.chat.load(Ordering::SeqCst), 0);
    }
}
#[tokio::test]
async fn empty_reports_invalid_candidate_and_unbound_keys_block_chat() {
    for fixture in [
        Fixture {
            empty: true,
            ..Default::default()
        },
        Fixture {
            bad_model: true,
            ..Default::default()
        },
        Fixture {
            bad_key: true,
            ..Default::default()
        },
    ] {
        let (_server, f, options) = setup(fixture).await;
        assert!(InferenceClient::with_options(options)
            .unwrap()
            .create_chat_completion(body())
            .await
            .is_err());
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
    assert_eq!(
        client.verify_response("chat-0").await.unwrap_err().code(),
        "api.completion_not_found"
    );
    let terminal = response.body.next().await.unwrap().unwrap();
    assert!(terminal.starts_with(b"data: [DONE]"));
    drop(response);
    client.verify_response("chat-0").await.unwrap();
    let mut response = client
        .send(client.chat_request(value).unwrap())
        .await
        .unwrap();
    response.body.next().await.unwrap().unwrap();
    drop(response);
    assert_eq!(
        client.verify_response("chat-1").await.unwrap_err().code(),
        "api.completion_not_found"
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
    assert!(client.send(request).await.is_err());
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
    let (a, b) = tokio::join!(client.verify("vendor/model"), client.verify("vendor/model"));
    assert_eq!(a.unwrap().verified_at, b.unwrap().verified_at);
    assert_eq!(f.gateway.load(Ordering::SeqCst), 1);
    options.attestation_cache_ttl = Duration::ZERO;
    let client = InferenceClient::with_options(options).unwrap();
    client.verify("vendor/model").await.unwrap();
    client.verify("vendor/model").await.unwrap();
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
    let original = client.verify(model).await.unwrap();
    let other = client.verify("vendor/other").await.unwrap();
    let refresh = VerifyOptions {
        force_refresh: true,
    };
    let mut first = Box::pin(client.verify_with_options(model, refresh));
    assert!(futures_util::poll!(&mut first).is_pending());

    let (cached, second, first) = tokio::join!(
        biased;
        client.verify(model),
        client.verify_with_options(model, refresh),
        first
    );
    assert_eq!(cached.unwrap().models, original.models);
    let refreshed = first.unwrap().models;
    assert_ne!(refreshed, original.models);
    assert_eq!(second.unwrap().models, refreshed);
    assert_eq!(client.verify(model).await.unwrap().models, refreshed);
    assert_eq!(
        client.verify("vendor/other").await.unwrap().models,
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
    let original = client.verify(model).await.unwrap();
    let refresh = VerifyOptions {
        force_refresh: true,
    };
    *fixture.metadata.lock().unwrap() = Some(json!({"metadata":{}}));
    assert!(client.verify_with_options(model, refresh).await.is_err());
    assert_eq!(client.verify(model).await.unwrap().models, original.models);
    *fixture.metadata.lock().unwrap() = None;
    let refreshed = client.verify_with_options(model, refresh).await.unwrap();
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
    let (_server, f, options) = setup(Fixture::default()).await;
    let client = InferenceClient::with_options(options).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(5), client.verify("abandoned"))
            .await
            .is_err()
    );
    client.verify("vendor/model").await.unwrap();
    let (canceled, remaining) = tokio::join!(
        tokio::time::timeout(Duration::from_millis(5), client.verify("shared")),
        client.verify("shared")
    );
    assert!(canceled.is_err());
    remaining.unwrap();
    assert!((2..=3).contains(&f.gateway.load(Ordering::SeqCst)));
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
        let preflight = client.verify("vendor/model").await.unwrap();
        assert_eq!(preflight.models.len(), 4);
        assert!(preflight.models[0].signing_public_key.is_none());
        let expected = vec![preflight.models[1].clone(), preflight.models[3].clone()];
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
                assert_eq!(
                    result.unwrap_err().code(),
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
                if case != "tampered_final" {
                    assert_eq!(f.model.load(Ordering::SeqCst), 0);
                    assert!(server
                        .received_requests()
                        .await
                        .unwrap()
                        .iter()
                        .all(|request| {
                            request.url.path() == "/v1/attestation/report"
                                && !request.url.query_pairs().any(|(key, _)| key == "model")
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

            let error = client.verify("vendor/model").await.unwrap_err();

            assert!(matches!(
                error,
                InferenceError::Verification(VerificationError::ReportDataMismatch { .. })
            ));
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

            let result = client.verify("vendor/model").await;

            if mode.is_some() {
                assert!(matches!(
                    result,
                    Err(InferenceError::Verification(
                        VerificationError::ReportDataMismatch { .. }
                    ))
                ));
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
async fn model_replica_verification() {
    #[derive(serde::Deserialize)]
    struct Case {
        reports: Vec<String>,
        default_errors: Vec<String>,
        ephemeral_errors: Vec<String>,
    }

    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../test-fixtures/model-replicas.json")).unwrap();
    for case in cases {
        for (mode, expected) in [
            (None, &case.default_errors),
            (Some(ModelKeyMode::Ephemeral), &case.ephemeral_errors),
        ] {
            let (_server, f, mut options) = setup(Fixture {
                model_replicas: case.reports.clone(),
                ..Default::default()
            })
            .await;
            options.e2ee = true;
            options.e2ee_version = E2eeVersion::V4;
            options.model_key_mode = mode;
            let client = InferenceClient::with_options(options).unwrap();

            let result = client.verify("vendor/model").await;
            assert_eq!(f.model.load(Ordering::SeqCst), 1);
            if !expected.is_empty() {
                let error = result.unwrap_err();
                let code = error.code();
                assert!(
                    expected.iter().any(|c| c == code),
                    "unexpected error: {error}"
                );
                assert_eq!(error.retryable(), code == "quote.collateral_unavailable");
            } else {
                let verified = result.unwrap();
                let seed = if case.reports[0] == "valid" { 7 } else { 8 };
                let key = hex::encode(fixture::key(seed).verifying_key().as_bytes());
                assert_eq!(verified.models.len(), 1);
                assert_eq!(verified.models[0].signing_public_key.as_ref(), Some(&key));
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

    let verified = client.verify("vendor/model").await.unwrap();

    assert_eq!(verified.models.len(), 2);
}

#[tokio::test]
async fn public_ephemeral_fetch_and_verify_and_manual_headers() {
    let (_server, _, options) = setup(Fixture::default()).await;
    let api = AttestationClient::with_base_url(options.api_key.clone(), &options.base_url)
        .unwrap()
        .with_headers(options.headers.clone());
    let fetched = api
        .fetch_model_attestations_with_mode(
            "vendor/model",
            None,
            None,
            Some(ModelKeyMode::Ephemeral),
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
    let key = E2eeModelKey {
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
            assert!(result.is_err());
        } else {
            assert_eq!(result.unwrap().request.headers()["x-key-mode"], "ephemeral");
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
        let key = E2eeModelKey {
            signing_algo: SigningAlgo::Ecdsa,
            public_key: encoded,
        };
        for endpoint in [
            "/v1/chat/completions",
            "/v1/embeddings",
            "/v1/messages",
            "/v1/responses",
            "/v1/rerank",
            "/v1/score",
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
                assert_eq!(result.unwrap().request.headers()["x-model-pub-key"], public);
            } else {
                assert!(matches!(
                    result,
                    Err(InferenceError::Api(ApiError::InvalidInput { .. }))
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
        let api = AttestationClient::with_base_url(None, &server.uri()).unwrap();

        let result = api
            .fetch_model_attestations_with_mode("model", None, None, Some(ModelKeyMode::Ephemeral))
            .await;

        assert!(matches!(result, Err(ApiError::InvalidResponse { .. })));
    }
}

#[tokio::test]
async fn ephemeral_recovery_reuses_candidates_and_preserves_gateway_limits() {
    for code in [
        "stale_model_key",
        "ephemeral_replica_unavailable",
        "rate_limit_exceeded",
        "",
    ] {
        let (server, fixture, mut options) = setup(Fixture {
            extra_model: true,
            ..Default::default()
        })
        .await;
        let status = if code == "stale_model_key" { 409 } else { 429 };
        Mock::given(wiremock::matchers::path("/v1/chat/completions"))
            .respond_with(
                ResponseTemplate::new(status).set_body_json(json!({"error":{"code":code}})),
            )
            .with_priority(1)
            .expect(3)
            .mount(&server)
            .await;
        options.e2ee = true;
        options.e2ee_version = E2eeVersion::V4;
        options.model_key_mode = Some(ModelKeyMode::Ephemeral);
        let client = InferenceClient::with_options(options).unwrap();
        let rotates = matches!(code, "stale_model_key" | "ephemeral_replica_unavailable");

        for attempt in 0..3 {
            assert!(client.create_chat_completion(body()).await.is_err());
            assert_eq!(
                fixture.model.load(Ordering::SeqCst),
                if rotates && attempt == 2 { 2 } else { 1 }
            );
        }
        let requests = server.received_requests().await.unwrap();
        let pins: Vec<_> = requests
            .iter()
            .filter(|r| r.url.path() == "/v1/chat/completions")
            .map(|r| r.headers["x-model-pub-key"].to_str().unwrap())
            .collect();
        assert_eq!(pins.len(), 3);
        assert_eq!(pins[0] != pins[1], rotates);
    }
}

#[test]
fn ml_dsa_allows_plaintext_and_rejects_v3() {
    for signing_algo in [SigningAlgo::MlDsa65, SigningAlgo::MlDsa87] {
        let options = InferenceClientOptions {
            signing_algo,
            ..Default::default()
        };
        assert!(InferenceClient::with_options(options).is_ok());

        let options = InferenceClientOptions {
            signing_algo,
            e2ee: true,
            e2ee_version: E2eeVersion::V3,
            ..Default::default()
        };
        assert!(InferenceClient::with_options(options).is_err());
    }
}
