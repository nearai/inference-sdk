use super::*;
use crate::cloud_api::CloudApiClient;
use crate::golden::tests as golden;
use serde_json::Value;

fn selection_report(seed: u8) -> VerifiedModelAttestation {
    let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let public_key = hex::encode(key.verifying_key().as_bytes());
    let mut model = golden::model();
    model
        .evidence
        .signer
        .signing_address
        .clone_from(&public_key);
    model.signing_public_key = Some(public_key);
    let report = Arc::make_mut(&mut model.report);
    report.evidence.signer = model.evidence.signer.clone();
    report.signing_public_key = model.signing_public_key.clone();
    model
}

#[test]
fn ephemeral_selection_pins_encryption_and_receipt_signer() {
    use ed25519_dalek::Signer;

    let mut missing_key = selection_report(9);
    missing_key.signing_public_key = None;
    let mut other_algorithm = selection_report(10);
    other_algorithm.evidence.signer.signing_algo = SigningAlgo::Ecdsa;
    let models = vec![
        missing_key,
        selection_report(7),
        other_algorithm,
        selection_report(8),
    ];
    let request = br#"{"model":"test-model"}"#;
    let response = b"{}";
    let text = format!(
        "test-model:{}:{}",
        hex::encode(crate::utils::sha256(request)),
        hex::encode(crate::utils::sha256(response)),
    );

    let ephemeral = InferenceClientOptions {
        e2ee: true,
        model_key_mode: Some(ModelKeyMode::Ephemeral),
        ..Default::default()
    };
    for choice in 0..2 {
        let selected_index = select_model_index(&models, &ephemeral, &[], |count| {
            assert_eq!(count, 2);
            choice
        });
        let session = Session {
            models: models.clone(),
            selected_index,
            ..empty_session()
        };
        let selected = session.selected_model().unwrap();

        assert_eq!(selected_index, Some(if choice == 0 { 1 } else { 3 }));
        assert_eq!(
            session.model_key().unwrap().public_key,
            selected.signing_public_key.clone().unwrap()
        );

        for (signer_index, seed) in [7, 8].into_iter().enumerate() {
            let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
            let signature = CompletionSignature {
                kind: CompletionSignatureKind::ProviderTee,
                signer: SigningIdentity {
                    signing_algo: SigningAlgo::Ed25519,
                    signing_address: hex::encode(key.verifying_key().as_bytes()),
                },
                signed_text: text.clone(),
                signature: hex::encode(key.sign(text.as_bytes()).to_bytes()),
            };
            let result = verify_model_response(request, response, &signature, selected);

            if signer_index == choice {
                assert!(result.is_ok());
            } else {
                assert!(matches!(
                    result,
                    Err(VerificationError::SignatureSignerMismatch)
                ));
            }
        }
    }

    let no_random = |_| panic!("unexpected random selection");
    assert_eq!(
        select_model_index(&models, &InferenceClientOptions::default(), &[], no_random),
        Some(1)
    );
    let retired = [
        models[1].signing_public_key.clone().unwrap(),
        models[3].signing_public_key.clone().unwrap(),
    ];
    assert_eq!(
        select_model_index(&models, &ephemeral, &retired[..1], no_random),
        Some(3)
    );
    assert_eq!(
        select_model_index(&models, &ephemeral, &retired, no_random),
        None
    );
}

pub(crate) fn empty_session() -> Session {
    Session {
        retired_keys: Vec::new(),
        pin_failed: Arc::default(),
        gateway: golden::gateway("gateway"),
        models: Vec::new(),
        selected_index: None,
        verified_at: 0,
        transport: crate::transport::Transport::Http(reqwest::Client::new()),
        api: CloudApiClient::new(None),
        ohttp_key_config: None,
    }
}

fn golden_session(image: &str) -> Arc<Session> {
    Arc::new(Session {
        gateway: golden::gateway(image),
        models: vec![selection_report(7)],
        selected_index: Some(0),
        ..empty_session()
    })
}

async fn allow_golden_once(options: InferenceClientOptions) -> InferenceClient {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct AllowOnce(AtomicBool);

    #[async_trait::async_trait]
    impl GoldenMeasurementsVerifier for AllowOnce {
        async fn verify(
            &self,
            gateway: &VerifiedGatewayAttestation,
            models: &[VerifiedModelAttestation],
        ) -> Result<GoldenMeasurementsResult, VerificationError> {
            if self.0.swap(false, Ordering::Relaxed) {
                return GoldenMeasurementsCatalog::fixture()
                    .verify(gateway, models)
                    .await;
            }
            Err(VerificationError::GoldenMeasurements { reason: "revoked" })
        }
    }

    let client = InferenceClient::with_options(InferenceClientOptions {
        golden_measurements: Some(Arc::new(AllowOnce(AtomicBool::new(true)))),
        ..options
    })
    .unwrap();
    client
        .sessions
        .state
        .lock()
        .await
        .cached
        .insert("model".into(), (Instant::now(), golden_session("ab")));
    client
}

#[tokio::test]
async fn system_one_rechecks_golden_before_retry() {
    use wiremock::{matchers::path, Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(path("/v1/systemone"))
        .respond_with(ResponseTemplate::new(503).insert_header("retry-after-ms", "1"))
        .expect(1)
        .mount(&server)
        .await;
    let client = allow_golden_once(InferenceClientOptions {
        base_url: format!("{}/v1", server.uri()),
        max_retries: 1,
        ..Default::default()
    })
    .await;
    let request = serde_json::from_value(serde_json::json!({
        "model": "model", "state": "Hello",
        "questions": {"match": {"type": "noul", "instructions": "Greeting?"}}
    }))
    .unwrap();
    let error = client.system_one(&request).await.unwrap_err();
    assert_eq!(error.partial_result().unwrap().models.len(), 1);
    assert!(matches!(
        error.root_error(),
        InferenceError::Verification(VerificationError::GoldenMeasurements { reason: "revoked" })
    ));
    server.verify().await;
}

#[tokio::test]
async fn cached_evidence_does_not_reuse_a_golden_decision() {
    let client = allow_golden_once(InferenceClientOptions::default()).await;
    assert!(client
        .verify_deployment("model")
        .await
        .unwrap()
        .golden_measurements
        .is_some());
    let error = client.verify_deployment("model").await.unwrap_err();
    assert_eq!(error.partial_result().unwrap().models.len(), 1);
    assert!(matches!(
        error.root_error(),
        InferenceError::Verification(VerificationError::GoldenMeasurements { reason: "revoked" })
    ));
}

#[tokio::test]
async fn golden_refreshes_attestation_and_online_catalog_together() {
    let steps: Vec<Value> = serde_json::from_str(include_str!(
        "../../../../test-fixtures/golden-refresh.json"
    ))
    .unwrap();
    let catalog = GoldenMeasurementsCatalog::fixture();
    for fixed in [false, true] {
        let cache = Arc::new(if fixed {
            DefaultGoldenMeasurementsVerifier::from_catalog(catalog.clone())
        } else {
            DefaultGoldenMeasurementsVerifier::default()
        });
        let client = InferenceClient::with_options(InferenceClientOptions {
            golden_measurements: Some(cache.clone()),
            ..Default::default()
        })
        .unwrap();
        let (mut attestations, mut catalogs) = (0usize, 0usize);
        for step in &steps {
            // Queue both inputs. Only a cache miss or a forced refresh should poll them.
            let att = std::future::ready(Ok(golden_session("ab")))
                .boxed()
                .shared();
            client
                .sessions
                .state
                .lock()
                .await
                .pending
                .insert("model".into(), att.downgrade().unwrap());
            let download = cache.queue_catalog(catalog.clone()).await;
            let result = client
                .verify_deployment_with_options(
                    "model",
                    VerifyOptions {
                        force_refresh: step["force"].as_bool().unwrap(),
                    },
                )
                .await
                .unwrap();
            assert_eq!(result.golden_measurements.unwrap().digest, catalog.digest());
            attestations += usize::from(att.peek().is_some());
            catalogs += usize::from(download.peek().is_some());
            assert_eq!(step["attestations"], attestations, "{step}");
            assert_eq!(
                catalogs,
                if fixed {
                    0
                } else {
                    step["catalogs"].as_u64().unwrap() as usize
                },
                "{step}"
            );
        }
    }
}

#[tokio::test]
async fn golden_mismatch_refreshes_the_catalog_before_cached_evidence() {
    let cache = Arc::new(DefaultGoldenMeasurementsVerifier::default());
    let client = InferenceClient::with_options(InferenceClientOptions {
        golden_measurements: Some(cache.clone()),
        ..Default::default()
    })
    .unwrap();
    let _initial = cache
        .queue_catalog(GoldenMeasurementsCatalog::fixture())
        .await;
    cache.get(false).await.unwrap();
    let download = cache
        .queue_catalog(GoldenMeasurementsCatalog::fixture())
        .await;
    let (release, wait) = tokio::sync::oneshot::channel();
    let attestation = async move {
        wait.await.unwrap();
        Ok(golden_session("ab"))
    }
    .boxed()
    .shared();
    {
        let mut state = client.sessions.state.lock().await;
        state
            .cached
            .insert("model".into(), (Instant::now(), golden_session("cd")));
        state
            .pending
            .insert("model".into(), attestation.downgrade().unwrap());
    }
    let check = client.verify_deployment("model");
    tokio::pin!(check);
    assert!(futures_util::poll!(&mut check).is_pending());
    assert!(
        download.peek().is_some(),
        "catalog refresh must precede evidence refresh"
    );
    release.send(()).unwrap();
    assert!(check.await.unwrap().golden_measurements.is_some());
}

#[tokio::test]
async fn fixed_catalog_refreshes_cached_evidence_and_blocks_mismatched_chat() {
    let server = wiremock::MockServer::start().await;
    let client = InferenceClient::with_options(InferenceClientOptions {
        base_url: format!("{}/v1", server.uri()),
        golden_measurements: Some(Arc::new(GoldenMeasurementsCatalog::fixture())),
        ..Default::default()
    })
    .unwrap();
    client
        .sessions
        .state
        .lock()
        .await
        .cached
        .insert("model".into(), (Instant::now(), golden_session("cd")));
    let pending = std::future::ready(Ok(golden_session("cd")))
        .boxed()
        .shared();
    client
        .sessions
        .state
        .lock()
        .await
        .pending
        .insert("model".into(), pending.downgrade().unwrap());
    let error = client
        .create_chat_completion(serde_json::json!({
            "model":"model", "messages":[{"role":"user","content":"test"}]
        }))
        .await
        .unwrap_err();
    assert!(matches!(
        error.root_error(),
        InferenceError::Verification(VerificationError::GoldenMeasurements { reason: "image" })
    ));
    assert!(
        pending.peek().is_some(),
        "cached evidence must be refreshed once"
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}
