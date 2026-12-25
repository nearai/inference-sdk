use super::fixture::{body, response_request_body, setup, systemone_request, Fixture};
use futures_util::{poll, TryStreamExt};
use nearai_inference_sdk::*;
use serde_json::json;
use std::{sync::atomic::Ordering, time::Duration};
use wiremock::{matchers::path, Mock, ResponseTemplate};

fn connection(options: &InferenceClientOptions) -> CloudApiOptions {
    CloudApiOptions {
        api_key: options.api_key.clone(),
        base_url: options.base_url.clone(),
        headers: options.headers.clone(),
        ..Default::default()
    }
}

fn chat(options: &InferenceClientOptions) -> ChatCompletionOptions<'static> {
    ChatCompletionOptions {
        connection: connection(options),
        ..Default::default()
    }
}

fn deployment_options(options: &InferenceClientOptions) -> VerifyDeploymentOptions {
    VerifyDeploymentOptions {
        api_key: options.api_key.clone(),
        base_url: options.base_url.clone(),
        headers: options.headers.clone(),
        gateway_verification: options.gateway_verification.clone(),
        model_verification: options.model_verification.clone(),
        ..Default::default()
    }
}

fn verification<'a>(
    connection: &'a CloudApiOptions,
    deployment: &'a AttestationVerificationResult,
) -> VerifyResponseOptions<'a> {
    VerifyResponseOptions {
        signature: SignatureSource::Online(connection),
        gateway: &deployment.gateway,
        models: &deployment.models,
    }
}

#[tokio::test]
async fn standalone_chat_posts_json_and_sse_without_any_lookups() {
    let server = wiremock::MockServer::start().await;
    Mock::given(path("/v1/chat/completions"))
        .respond_with(|request: &wiremock::Request| {
            assert_eq!(request.method.as_str(), "POST");
            assert_eq!(request.headers["authorization"], "Bearer fixture");
            assert!(request.headers.get("x-model-pub-key").is_none());
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            if body["stream"] == true {
                ResponseTemplate::new(200).set_body_raw(
                    "data: {\"id\":\"stream\"}\n\ndata: [DONE]\n\n",
                    "text/event-stream",
                )
            } else {
                ResponseTemplate::new(200).set_body_json(json!({"id": "json"}))
            }
        })
        .expect(2)
        .mount(&server)
        .await;
    let mut options = ChatCompletionOptions::new("fixture".to_owned());
    options.connection.base_url = format!("{}/v1", server.uri());
    let reply = create_chat_completion(body(), options.clone())
        .await
        .unwrap();
    assert_eq!(reply["id"], "json");
    let events: Vec<_> = create_chat_completion_stream(body(), options)
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(events, [json!({"id": "stream"})]);
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn invalid_standalone_config_leaves_the_receipt_available() {
    let (server, _, options) = setup(Fixture::default()).await;
    let receipt = ResponseReceipt::new();
    for (e2ee, version) in [(false, E2eeVersion::V4), (true, E2eeVersion::V3)] {
        let mut invalid = chat(&options).with_receipt(&receipt);
        invalid.e2ee = e2ee;
        invalid.e2ee_version = version;
        invalid.model_key_mode = Some(ModelKeyMode::Ephemeral);
        let error = create_chat_completion(body(), invalid).await.unwrap_err();
        assert!(matches!(
            error,
            InferenceError::Api(ApiError::InvalidInput { field, .. }) if field == "model_key_mode"
        ));
    }
    let mut missing_key = chat(&options).with_receipt(&receipt);
    missing_key.e2ee = true;
    let error = create_chat_completion(body(), missing_key)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        InferenceError::Api(ApiError::InvalidInput { field, .. }) if field == "model_key"
    ));
    assert!(server.received_requests().await.unwrap().is_empty());

    let reply = create_chat_completion(body(), chat(&options).with_receipt(&receipt))
        .await
        .unwrap();
    let deployment = verify_deployment("vendor/model", deployment_options(&options))
        .await
        .unwrap();
    let connection = connection(&options);
    let verify = verification(&connection, &deployment);
    assert_eq!(
        verify_response(&receipt, verify).await.unwrap().id,
        reply["id"]
    );
}

#[tokio::test]
async fn standalone_receipt_binds_the_successful_attempt_and_retries_only_the_lookup() {
    let (server, counters, options) = setup(Fixture {
        retry_signature: true,
        ..Fixture::default()
    })
    .await;
    Mock::given(path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(503).insert_header("retry-after-ms", "0"))
        .with_priority(1)
        .up_to_n_times(1)
        .mount(&server)
        .await;

    let deployment = verify_deployment("vendor/model", deployment_options(&options))
        .await
        .unwrap();
    let connection = connection(&options);
    let verify = verification(&connection, &deployment);
    let receipt = ResponseReceipt::new();
    assert_eq!(
        verify_response(&receipt, verify).await.unwrap_err().code(),
        "api.completion_not_found"
    );
    let mut request = chat(&options).with_receipt(&receipt);
    request.request.max_retries = Some(1);
    request.model_key = deployment.model_key.clone();
    request.e2ee = true;
    request.e2ee_version = E2eeVersion::V3;
    let value = create_chat_completion(body(), request).await.unwrap();
    let id = value["id"].as_str().unwrap();
    let duplicate = create_chat_completion(body(), chat(&options).with_receipt(&receipt)).await;
    assert_eq!(duplicate.unwrap_err().code(), "api.invalid_input");

    let client = InferenceClient::with_options(options).unwrap();
    assert_eq!(
        client.verify_response(id).await.unwrap_err().code(),
        "api.completion_not_found"
    );
    assert!(verify_response(&receipt, verify)
        .await
        .unwrap_err()
        .retryable());
    let (first, second) = tokio::join!(
        verify_response(&receipt, verify),
        verify_response(&receipt, verify)
    );
    assert_eq!(first.unwrap().id, id);
    assert_eq!(second.unwrap().id, id);
    assert_eq!(counters.signatures.load(Ordering::SeqCst), 3);
    assert_eq!(counters.gateway.load(Ordering::SeqCst), 1);
    let requests = server.received_requests().await.unwrap();
    let sent: Vec<_> = requests
        .iter()
        .filter(|r| r.url.path() == "/v1/chat/completions")
        .collect();
    assert_eq!(sent.len(), 2);
    assert_ne!(
        sent[0].headers["x-client-pub-key"],
        sent[1].headers["x-client-pub-key"]
    );
    assert_ne!(sent[0].body, sent[1].body);
}

#[tokio::test]
async fn standalone_verification_rechecks_model_evidence_and_honors_the_supplied_connection() {
    let (server, fixture, options) = setup(Fixture {
        extra_model: true,
        ..Default::default()
    })
    .await;
    // The fixture selects the first report but signs with the second.
    let deployment = verify_deployment("vendor/model", deployment_options(&options))
        .await
        .unwrap();
    let mut request = chat(&options);
    let connection = request.connection.clone();
    let verify = verification(&connection, &deployment);
    let unpinned = ResponseReceipt::new();
    create_chat_completion(body(), request.clone().with_receipt(&unpinned))
        .await
        .unwrap();
    let result = verify_response(&unpinned, verify).await.unwrap();
    assert_eq!(result.attestations, deployment.models[1..]);
    let offline = VerifyResponseOptions {
        signature: SignatureSource::Offline(&result.signature),
        ..verify
    };
    let other_signer = VerifyResponseOptions {
        models: &deployment.models[..1],
        ..offline
    };
    assert_eq!(
        verify_response(&unpinned, other_signer)
            .await
            .unwrap_err()
            .code(),
        "api.model_attestation_signer_not_found"
    );
    assert_eq!(
        verify_response(&unpinned, offline)
            .await
            .unwrap()
            .attestations,
        result.attestations
    );
    assert_eq!(fixture.signatures.load(Ordering::SeqCst), 1);

    let other = wiremock::MockServer::start().await;
    Mock::given(path("/signature/chat-0"))
        .and(wiremock::matchers::header("authorization", "Bearer lookup"))
        .and(wiremock::matchers::query_param("signing_algo", "ed25519"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&other)
        .await;
    let lookup = CloudApiOptions {
        base_url: other.uri(),
        ..CloudApiOptions::new("lookup".to_owned())
    };
    let error = verify_response(
        &unpinned,
        VerifyResponseOptions {
            signature: SignatureSource::Online(&lookup),
            ..verify
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        InferenceError::Api(ApiError::HttpStatus { status: 401, .. })
    ));

    let pinned = ResponseReceipt::new();
    request.model_key = deployment.model_key.clone();
    create_chat_completion(body(), request.with_receipt(&pinned))
        .await
        .unwrap();
    for models in [&deployment.models[..], &deployment.models[1..]] {
        let error = verify_response(&pinned, VerifyResponseOptions { models, ..verify })
            .await
            .unwrap_err();
        assert_eq!(error.code(), "signature.signer_mismatch");
    }
    let sent = server.received_requests().await.unwrap();
    let chat: Vec<_> = sent
        .iter()
        .filter(|r| r.url.path() == "/v1/chat/completions")
        .collect();
    assert!(chat[0].headers.get("x-model-pub-key").is_none());
    assert_eq!(
        chat[1].headers["x-model-pub-key"],
        deployment.model_key.unwrap().public_key
    );
    assert_eq!(fixture.model.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.signatures.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn selected_key_mode_cannot_be_overridden_or_enable_encryption() {
    let (server, _, options) = setup(Fixture::default()).await;
    let mut check = deployment_options(&options);
    for (mode, conflict) in [
        (ModelKeyMode::Ephemeral, ModelKeyMode::Standard),
        (ModelKeyMode::Standard, ModelKeyMode::Ephemeral),
    ] {
        check.model_key_mode = Some(mode);
        let key = verify_deployment("vendor/model", check.clone())
            .await
            .unwrap()
            .model_key
            .unwrap();
        assert_eq!(key.key_mode, Some(mode));
        let mut request = chat(&options);
        request.model_key = Some(key.clone());
        if mode == ModelKeyMode::Ephemeral {
            assert_eq!(
                create_chat_completion(body(), request.clone())
                    .await
                    .unwrap_err()
                    .code(),
                "api.invalid_input"
            );
        }
        request.e2ee = true;
        request.model_key_mode = Some(conflict);
        assert_eq!(
            create_chat_completion(body(), request)
                .await
                .unwrap_err()
                .code(),
            "api.invalid_input"
        );
        let raw = || {
            reqwest::Client::new()
                .post(format!("{}/v1/chat/completions", server.uri()))
                .json(&body())
                .build()
                .unwrap()
        };
        assert!(prepare_e2ee_v4_request_with_key_mode(raw(), &key, None, Some(conflict)).is_err());
        let prepared = prepare_e2ee_chat_request(raw(), &key).unwrap();
        assert_eq!(
            prepared.request.headers().contains_key("x-key-mode"),
            mode == ModelKeyMode::Ephemeral
        );
    }
    assert!(server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .all(|r| r.method != reqwest::Method::POST));
}

#[tokio::test]
async fn standalone_ephemeral_stream_requires_the_successful_attempts_model_signature() {
    let (server, fixture, options) = setup(Fixture::default()).await;
    let mut check = deployment_options(&options);
    let default = verify_deployment("vendor/model", check.clone())
        .await
        .unwrap();
    check.model_key_mode = Some(ModelKeyMode::Ephemeral);
    let deployment = verify_deployment("vendor/model", check).await.unwrap();
    let provider = fixture.clone();
    Mock::given(path("/v1/chat/completions"))
        .respond_with(move |request: &wiremock::Request| {
            if provider.chat.fetch_add(1, Ordering::SeqCst) == 0 {
                return ResponseTemplate::new(409)
                    .insert_header("retry-after", "0")
                    .set_body_json(json!({"error":{"code":"stale_model_key"}}));
            }
            let input: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            let wire = super::fixture::encryption::chat_stream(
                input["encrypted_request"].as_str().unwrap(),
                request.headers["x-client-pub-key"].to_str().unwrap(),
                &json!({"id":"chat-1","choices":[]}),
            );
            provider.receipts.lock().unwrap().insert(
                "chat-1".into(),
                (request.body.clone(), wire.clone(), "provider_tee".into()),
            );
            ResponseTemplate::new(200).set_body_raw(wire, "text/event-stream")
        })
        .with_priority(1)
        .expect(2)
        .mount(&server)
        .await;
    let receipt = ResponseReceipt::new();
    let mut request = chat(&options).with_receipt(&receipt);
    request.e2ee = true;
    assert_eq!(
        deployment.model_key.as_ref().unwrap().key_mode,
        Some(ModelKeyMode::Ephemeral)
    );
    request.model_key = deployment.model_key.clone();
    request.connection.max_retries = 1;
    let connection = request.connection.clone();
    let events: Vec<_> = create_chat_completion_stream(body(), request)
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(events.len(), 2);
    for request in server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/v1/chat/completions")
    {
        assert_eq!(request.headers["x-key-mode"], "ephemeral");
        assert_eq!(
            request.headers["x-model-pub-key"],
            deployment.model_key.as_ref().unwrap().public_key
        );
    }
    let reports = [default.models.clone(), deployment.models.clone()].concat();
    let verify = VerifyResponseOptions {
        models: &reports,
        ..verification(&connection, &deployment)
    };
    let verified = verify_response(&receipt, verify).await.unwrap();
    assert_eq!(verified.id, "chat-1");
    assert_eq!(verified.attestations, deployment.models);
    let other_mode = verification(&connection, &default);
    assert_eq!(
        verify_response(&receipt, other_mode)
            .await
            .unwrap_err()
            .code(),
        "signature.signer_mismatch"
    );
    fixture
        .receipts
        .lock()
        .unwrap()
        .get_mut("chat-1")
        .unwrap()
        .2 = "gateway".into();
    assert_eq!(
        verify_response(&receipt, verify).await.unwrap_err().code(),
        "signature.kind_mismatch"
    );
}

#[tokio::test]
async fn standalone_ohttp_uses_the_explicit_transport_and_gateway_receipt() {
    let config = super::fixture::ohttp_config();
    let (server, fixture, options) = setup(Fixture {
        ohttp: Some(config.clone()),
        gateway_chat_receipt: true,
        ..Default::default()
    })
    .await;
    let mut check = deployment_options(&options);
    check.ohttp = true;
    let deployment = verify_deployment("vendor/model", check).await.unwrap();
    let raw = deployment.ohttp_key_config.as_ref().unwrap();
    assert_eq!(*raw, config.encode().unwrap());
    let receipt = ResponseReceipt::new();
    let mut request = chat(&options).with_receipt(&receipt);
    request.ohttp_client = Some(
        create_ohttp_client(
            raw,
            &options.base_url,
            reqwest::Client::new(),
            vec!["x-test".into()],
        )
        .unwrap(),
    );
    let connection = request.connection.clone();
    let reply = create_chat_completion(body(), request).await.unwrap();
    assert_eq!(receipt.id().unwrap(), reply["id"]);
    let signature = fetch_completion_signature(
        &connection,
        CompletionSignatureQuery {
            completion_id: receipt.id().unwrap(),
            signing_algo: Some(deployment.gateway.evidence.signer.signing_algo),
        },
    )
    .await
    .unwrap();
    let verify = VerifyResponseOptions {
        signature: SignatureSource::Offline(&signature),
        gateway: &deployment.gateway,
        models: &[],
    };
    assert_eq!(
        verify_response(&receipt, verify)
            .await
            .unwrap()
            .signature_kind(),
        CompletionSignatureKind::Gateway
    );
    let mut invalid = signature.clone();
    invalid.signed_text.clear();
    let error = verify_response(
        &receipt,
        VerifyResponseOptions {
            signature: SignatureSource::Offline(&invalid),
            ..verify
        },
    )
    .await
    .unwrap_err();
    assert_eq!(error.code(), "signature.payload_mismatch");
    assert_eq!(fixture.signatures.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.gateway.load(Ordering::SeqCst), 1);
    let sent = server.received_requests().await.unwrap();
    let posts: Vec<_> = sent
        .iter()
        .filter(|r| r.method.as_str() == "POST")
        .map(|r| r.url.path())
        .collect();
    assert_eq!(posts, ["/ohttp"]);
}

#[tokio::test]
async fn standalone_embeddings_use_v4_with_the_verified_model_key() {
    let (_server, counts, options) = setup(Fixture::default()).await;
    let deployment = verify_deployment("vendor/model", deployment_options(&options))
        .await
        .unwrap();
    let connection = connection(&options);
    let receipt = ResponseReceipt::new();
    let embedding = create_embedding(
        json!({"model":"vendor/model", "input":[[1,2]], "dimensions":2}),
        EmbeddingOptions {
            connection: connection.clone(),
            model_key: deployment.model_key.clone(),
            e2ee: true,
            receipt: Some(&receipt),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(embedding["data"][0]["embedding"], json!([1.0, -2.0]));
    let verified = verify_response(&receipt, verification(&connection, &deployment))
        .await
        .unwrap();
    assert_eq!(
        verified.signature_kind(),
        CompletionSignatureKind::ProviderTee
    );
    assert_eq!(counts.model.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn standalone_responses_and_messages_reject_a_model_signature() {
    let (server, fixture, options) = setup(Fixture {
        response_provider_receipt: true,
        ..Default::default()
    })
    .await;
    let deployment = verify_deployment("vendor/model", deployment_options(&options))
        .await
        .unwrap();
    let connection = connection(&options);
    let verify = verification(&connection, &deployment);
    let response = ResponseReceipt::new();
    create_response(
        response_request_body(false),
        ResponseOptions {
            connection: connection.clone(),
            model_key: deployment.model_key.clone(),
            receipt: Some(&response),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let message = ResponseReceipt::new();
    create_message(
        super::messages::message_request_body(false),
        MessageOptions {
            connection: connection.clone(),
            receipt: Some(&message),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let requests = server.received_requests().await.unwrap();
    let routed = requests
        .iter()
        .find(|r| r.url.path() == "/v1/responses")
        .unwrap();
    assert_eq!(
        routed.headers["x-model-pub-key"],
        deployment.model_key.as_ref().unwrap().public_key
    );
    for receipt in [&response, &message] {
        assert_eq!(
            verify_response(receipt, verify).await.unwrap_err().code(),
            "signature.kind_mismatch"
        );
    }
    assert_eq!(fixture.gateway.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn standalone_stream_owns_its_transport_and_wakes_waiters_on_finish_or_drop() {
    for complete in [true, false] {
        let (_server, counters, options) = setup(Fixture::default()).await;
        let deployment = verify_deployment("vendor/model", deployment_options(&options))
            .await
            .unwrap();
        let connection = connection(&options);
        let verify = verification(&connection, &deployment);
        let receipt = ResponseReceipt::new();
        let mut stream =
            create_chat_completion_stream(body(), chat(&options).with_receipt(&receipt))
                .await
                .unwrap();
        drop(options);
        assert!(matches!(receipt.id(), Err(ApiError::CompletionNotFound)));
        assert_eq!(
            verify_response(&receipt, verify).await.unwrap_err().code(),
            "api.completion_not_found"
        );
        assert_eq!(stream.try_next().await.unwrap().unwrap()["id"], "chat-0");
        assert_eq!(receipt.id().unwrap(), "chat-0");

        let mut waiter = Box::pin(verify_response(&receipt, verify));
        assert!(poll!(&mut waiter).is_pending());
        let mut cancelled = Box::pin(verify_response(&receipt, verify));
        assert!(poll!(&mut cancelled).is_pending());
        drop(cancelled);
        assert_eq!(counters.signatures.load(Ordering::SeqCst), 0);

        tokio::spawn(async move {
            if complete {
                assert!(stream.try_next().await.unwrap().is_none());
            }
            drop(stream);
        })
        .await
        .unwrap();

        let result = tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .unwrap();
        if complete {
            assert_eq!(result.unwrap().id, "chat-0");
        } else {
            assert_eq!(result.unwrap_err().code(), "api.transport_failed");
            assert_eq!(
                verify_response(&receipt, verify).await.unwrap_err().code(),
                "api.transport_failed"
            );
        }
        assert_eq!(
            counters.signatures.load(Ordering::SeqCst),
            usize::from(complete)
        );
        assert_eq!(counters.chat.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn standalone_endpoints_verify_independently_including_visible_terminal_events() {
    let (_server, counters, options) = setup(Fixture::default()).await;
    let deployment = verify_deployment("vendor/model", deployment_options(&options))
        .await
        .unwrap();
    let connection = connection(&options);
    let verify = verification(&connection, &deployment);
    let receipt = ResponseReceipt::new();
    let mut stream = create_response_stream(
        response_request_body(false),
        ResponseOptions {
            connection: connection.clone(),
            receipt: Some(&receipt),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    loop {
        let event = stream.try_next().await.unwrap().unwrap();
        if event["type"] == "response.completed" {
            break;
        }
    }
    drop(stream);
    let verified = verify_response(&receipt, verify).await.unwrap();
    assert_eq!(verified.id, "resp_fixture");
    assert_eq!(verified.signature_kind(), CompletionSignatureKind::Gateway);

    let receipt = ResponseReceipt::new();
    let mut stream = create_message_stream(
        super::messages::message_request_body(false),
        MessageOptions {
            connection: connection.clone(),
            receipt: Some(&receipt),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    loop {
        let event = stream.try_next().await.unwrap().unwrap();
        if event["type"] == "message_stop" {
            break;
        }
    }
    drop(stream);
    let verified = verify_response(&receipt, verify).await.unwrap();
    assert_eq!(verified.id, "msg_fixture");
    assert_eq!(verified.signature_kind(), CompletionSignatureKind::Gateway);

    let receipt = ResponseReceipt::new();
    let decision = system_one(
        &systemone_request(),
        SystemOneOptions {
            connection: connection.clone(),
            model_key: deployment.model_key.clone(),
            receipt: Some(&receipt),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(
        verify_response(&receipt, verify).await.unwrap().id,
        decision.decision_id
    );

    let receipt = ResponseReceipt::new();
    let embedding = create_embedding(
        json!({"model":"vendor/model", "input":[[1,2]], "dimensions":2}),
        EmbeddingOptions {
            connection: connection.clone(),
            receipt: Some(&receipt),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(embedding.get("id").is_none());
    assert!(matches!(receipt.id(), Err(ApiError::CompletionNotFound)));
    assert!(!embedding["data"].as_array().unwrap().is_empty());
    assert_eq!(
        verify_response(&receipt, verify).await.unwrap_err().code(),
        "api.completion_not_found"
    );
    assert_eq!(counters.signatures.load(Ordering::SeqCst), 3);
    assert_eq!(counters.gateway.load(Ordering::SeqCst), 1);
    assert_eq!(counters.model.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn stream_validation_runs_even_without_retention_and_preserves_earlier_events() {
    let (_server, counters, options) = setup(Fixture {
        response_body: Some(b"data: {\"id\":\"chat-0\"}\n\ndata: malformed\n\n".to_vec()),
        ..Fixture::default()
    })
    .await;
    let mut stream = create_chat_completion_stream(body(), chat(&options))
        .await
        .unwrap();
    assert_eq!(stream.try_next().await.unwrap().unwrap()["id"], "chat-0");
    assert_eq!(
        stream.try_next().await.unwrap_err().code(),
        "api.invalid_response"
    );
    assert_eq!(counters.signatures.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn v4_receipt_requires_the_complete_authenticated_stream_after_its_first_id() {
    let cases: serde_json::Value =
        serde_json::from_str(include_str!("../../../test-fixtures/stream-receipts.json")).unwrap();
    for case in cases["chat_v4"].as_array().unwrap() {
        let (server, counts, mut options) = setup(Fixture::default()).await;
        let event = case["event"].clone();
        let fixture = counts.clone();
        Mock::given(path("/v1/chat/completions"))
            .respond_with(move |request: &wiremock::Request| {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let wire = super::fixture::encryption::chat_stream(
                    body["encrypted_request"].as_str().unwrap(),
                    request.headers["x-client-pub-key"].to_str().unwrap(),
                    &event,
                );
                fixture.receipts.lock().unwrap().insert(
                    "chat-1".into(),
                    (request.body.clone(), wire.clone(), "provider_tee".into()),
                );
                ResponseTemplate::new(200).set_body_raw(wire, "text/event-stream")
            })
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        options.e2ee = true;
        options.e2ee_version = E2eeVersion::V4;
        let client = InferenceClient::with_options(options)
            .unwrap()
            .with_max_retries(1);
        let mut stream = client.create_chat_completion_stream(body()).await.unwrap();
        assert_eq!(stream.try_next().await.unwrap().unwrap()["id"], "chat-1");
        let rest = stream.try_collect::<Vec<_>>().await;
        let result = client.verify_response("chat-1").await;
        if let Some(code) = case["error"].as_str() {
            assert_eq!(rest.unwrap_err().code(), code, "{}", case["name"]);
            assert_eq!(result.unwrap_err().code(), code);
            assert_eq!(counts.signatures.load(Ordering::SeqCst), 0);
        } else {
            assert_eq!(rest.unwrap(), [case["event"].clone()]);
            assert_eq!(
                result.unwrap().signature_kind(),
                CompletionSignatureKind::ProviderTee
            );
            assert_eq!(counts.signatures.load(Ordering::SeqCst), 1);
        }
    }
}

#[tokio::test]
async fn verify_deployment_accepts_gateway_only_models_unless_model_evidence_is_required() {
    let (server, counts, options) = setup(Fixture::default()).await;
    Mock::given(wiremock::matchers::path_regex("^/v1/model/"))
        .respond_with(|request: &wiremock::Request| {
            assert!(!request.headers.contains_key("authorization"));
            ResponseTemplate::new(200).set_body_json(json!({
                "metadata": {"providerType":"external", "attestationSupported":false}
            }))
        })
        .with_priority(1)
        .mount(&server)
        .await;
    let mut check = deployment_options(&options);
    check.api_key = None;
    let deployment = verify_deployment("vendor/model", check.clone())
        .await
        .unwrap();
    assert!(deployment.models.is_empty());
    assert!(deployment.model_key.is_none());

    let mut ephemeral = check.clone();
    ephemeral.model_key_mode = Some(ModelKeyMode::Ephemeral);
    let mut golden = check;
    golden.golden_measurements = Some(std::sync::Arc::new(
        DefaultGoldenMeasurementsVerifier::from_url(server.uri(), Duration::ZERO).unwrap(),
    ));
    for required in [ephemeral, golden] {
        let error = verify_deployment("vendor/model", required)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "policy.model_attestation_required");
        assert!(error.partial_result().unwrap().models.is_empty());
    }
    assert_eq!(counts.model.load(Ordering::SeqCst), 0);
    assert_eq!(counts.chat.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn standalone_verify_deployment_is_isolated_and_only_returns_accepted_evidence() {
    struct Reject;
    #[async_trait::async_trait]
    impl DeploymentPolicy for Reject {
        async fn verify(
            &self,
            model: &str,
            _: &MeasuredDeployment,
        ) -> Result<(), VerificationError> {
            assert_eq!(model, "vendor/model");
            Err(VerificationError::Protocol {
                code: "example.policy",
                reason: "unexpected deployment".into(),
            })
        }
    }

    let (_server, counts, options) = setup(Fixture::default()).await;
    let mut check = deployment_options(&options);
    for _ in 0..2 {
        let result = verify_deployment("vendor/model", check.clone())
            .await
            .unwrap();
        assert_eq!(result.models.len(), 1);
        assert_eq!(
            result.model_key.unwrap().public_key,
            *result.models[0].signing_public_key.as_ref().unwrap()
        );
        assert!(result.ohttp_key_config.is_none());
    }
    assert_eq!(counts.model.load(Ordering::SeqCst), 2);
    check.model_verification.policy = Some(ModelVerificationPolicy {
        deployment: Some(std::sync::Arc::new(Reject)),
        ..Default::default()
    });
    let error = verify_deployment("vendor/model", check).await.unwrap_err();
    assert_eq!(error.code(), "policy.deployment_rejected");
    assert!(matches!(
        error.root_error(),
        InferenceError::Verification(_)
    ));
    assert!(!error.retryable());
    let evidence = error.partial_result().unwrap();
    assert!(evidence.models.is_empty());
    assert!(!evidence.gateway.report.evidence.nonce.is_empty());
    assert_eq!(counts.gateway.load(Ordering::SeqCst), 3);
    assert_eq!(counts.chat.load(Ordering::SeqCst), 0);
}
