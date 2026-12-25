use super::*;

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
        serde_json::from_str(include_str!("../../../test-fixtures/golden-retries.json")).unwrap();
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
async fn verify_deployment_rejects_invalid_model_ids_before_dispatch() {
    let (server, _, options) = setup(Fixture::default()).await;
    let client = InferenceClient::with_options(options).unwrap();
    let cases: serde_json::Value =
        serde_json::from_str(include_str!("../../../test-fixtures/cloud-api-inputs.json")).unwrap();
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
