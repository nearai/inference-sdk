use super::*;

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
