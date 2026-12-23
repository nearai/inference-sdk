use super::fixture::{body, response_request_body, setup, systemone_request, Fixture};
use futures_util::{poll, TryStreamExt};
use nearai_inference_sdk::*;
use serde_json::json;
use std::{sync::atomic::Ordering, time::Duration};
use wiremock::{matchers::path, Mock, ResponseTemplate};

fn standalone(options: &InferenceClientOptions) -> InferenceOptions<'static> {
    let mut bare = InferenceOptions::new(options.api_key.clone());
    bare.config.base_url = options.base_url.clone();
    bare.config.headers = options.headers.clone();
    bare.config.gateway_verification = options.gateway_verification.clone();
    bare.config.model_verification = options.model_verification.clone();
    bare
}

#[tokio::test]
async fn invalid_standalone_config_leaves_the_receipt_available() {
    let (server, _, options) = setup(Fixture::default()).await;
    let receipt = ResponseReceipt::new();
    let mut invalid = standalone(&options).with_receipt(&receipt);
    invalid.config.model_key_mode = Some(ModelKeyMode::Ephemeral);
    let error = create_chat_completion(body(), invalid).await.unwrap_err();
    assert!(matches!(
        error,
        InferenceError::Api(ApiError::InvalidInput { field, .. }) if field == "model_key_mode"
    ));
    assert!(server.received_requests().await.unwrap().is_empty());

    let reply = create_chat_completion(body(), standalone(&options).with_receipt(&receipt))
        .await
        .unwrap();
    assert_eq!(verify_response(&receipt).await.unwrap().id, reply["id"]);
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

    let receipt = ResponseReceipt::new();
    assert_eq!(
        verify_response(&receipt).await.unwrap_err().code(),
        "api.completion_not_found"
    );
    let mut request = standalone(&options).with_receipt(&receipt);
    request.request.max_retries = Some(1);
    request.config.e2ee = true;
    request.config.e2ee_version = E2eeVersion::V3;
    let value = create_chat_completion(body(), request).await.unwrap();
    let id = value["id"].as_str().unwrap();
    let duplicate =
        create_chat_completion(body(), standalone(&options).with_receipt(&receipt)).await;
    assert_eq!(duplicate.unwrap_err().code(), "api.invalid_input");

    let client = InferenceClient::with_options(options).unwrap();
    assert_eq!(
        client.verify_response(id).await.unwrap_err().code(),
        "api.completion_not_found"
    );
    assert!(verify_response(&receipt).await.unwrap_err().retryable());
    let (first, second) = tokio::join!(verify_response(&receipt), verify_response(&receipt));
    assert_eq!(first.unwrap().id, id);
    assert_eq!(second.unwrap().id, id);
    assert_eq!(counters.signatures.load(Ordering::SeqCst), 2);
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
async fn standalone_stream_owns_its_transport_and_wakes_waiters_on_finish_or_drop() {
    for complete in [true, false] {
        let (_server, counters, options) = setup(Fixture::default()).await;
        let receipt = ResponseReceipt::new();
        let mut stream =
            create_chat_completion_stream(body(), standalone(&options).with_receipt(&receipt))
                .await
                .unwrap();
        drop(options);
        assert_eq!(
            verify_response(&receipt).await.unwrap_err().code(),
            "api.completion_not_found"
        );
        assert_eq!(stream.try_next().await.unwrap().unwrap()["id"], "chat-0");

        let mut waiter = Box::pin(verify_response(&receipt));
        assert!(poll!(&mut waiter).is_pending());
        let mut cancelled = Box::pin(verify_response(&receipt));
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
                verify_response(&receipt).await.unwrap_err().code(),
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
    let receipt = ResponseReceipt::new();
    let mut stream = create_response_stream(
        response_request_body(false),
        standalone(&options).with_receipt(&receipt),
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
    let verified = verify_response(&receipt).await.unwrap();
    assert_eq!(verified.id, "resp_fixture");
    assert_eq!(verified.signature_kind(), CompletionSignatureKind::Gateway);

    let receipt = ResponseReceipt::new();
    let mut stream = create_message_stream(
        super::messages::message_request_body(false),
        standalone(&options).with_receipt(&receipt),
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
    let verified = verify_response(&receipt).await.unwrap();
    assert_eq!(verified.id, "msg_fixture");
    assert_eq!(verified.signature_kind(), CompletionSignatureKind::Gateway);

    let receipt = ResponseReceipt::new();
    let decision = system_one(
        &systemone_request(),
        standalone(&options).with_receipt(&receipt),
    )
    .await
    .unwrap();
    assert_eq!(
        verify_response(&receipt).await.unwrap().id,
        decision.decision_id
    );

    let receipt = ResponseReceipt::new();
    let embedding = create_embedding(
        json!({"model":"vendor/model", "input":[[1,2]], "dimensions":2}),
        standalone(&options).with_receipt(&receipt),
    )
    .await
    .unwrap();
    assert!(embedding.get("id").is_none());
    assert!(!embedding["data"].as_array().unwrap().is_empty());
    assert_eq!(
        verify_response(&receipt).await.unwrap_err().code(),
        "api.completion_not_found"
    );
    assert_eq!(counters.signatures.load(Ordering::SeqCst), 3);
    assert_eq!(counters.gateway.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn stream_validation_runs_even_without_retention_and_preserves_earlier_events() {
    let (_server, counters, options) = setup(Fixture {
        response_body: Some(b"data: {\"id\":\"chat-0\"}\n\ndata: malformed\n\n".to_vec()),
        ..Fixture::default()
    })
    .await;
    let mut stream = create_chat_completion_stream(body(), standalone(&options))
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
async fn standalone_preflight_is_isolated_and_only_returns_accepted_evidence() {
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
    let mut preflight = PreflightOptions {
        config: standalone(&options).config,
        ..Default::default()
    };
    for _ in 0..2 {
        let result = verify_deployment("vendor/model", preflight.clone())
            .await
            .unwrap();
        assert_eq!(result.models.len(), 1);
    }
    assert_eq!(counts.model.load(Ordering::SeqCst), 2);
    preflight.config.model_verification.policy = Some(ModelVerificationPolicy {
        deployment: Some(std::sync::Arc::new(Reject)),
        ..Default::default()
    });
    let error = verify_deployment("vendor/model", preflight)
        .await
        .unwrap_err();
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
