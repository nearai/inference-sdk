use super::*;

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
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../test-fixtures/ephemeral-model-key.json"
    ))
    .unwrap();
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
