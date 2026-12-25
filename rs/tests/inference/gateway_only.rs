use super::*;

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
