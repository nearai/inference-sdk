use super::*;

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
