use super::*;
use serde::Deserialize;
use wiremock::matchers::path;

const CHAT: &str = "/v1/chat/completions";

#[derive(Deserialize)]
struct Cases {
    recovery: Vec<Recovery>,
    interrupted_rejection: Interrupted,
}

#[derive(Deserialize)]
struct Recovery {
    name: String,
    status: u16,
    body: String,
    rotate: bool,
}

#[derive(Deserialize)]
struct Interrupted {
    status: u16,
    body: String,
    next_body: String,
    max_retries: u32,
    sends: usize,
}

fn cases() -> Cases {
    serde_json::from_str(include_str!(
        "../../../test-fixtures/ephemeral-model-key.json"
    ))
    .unwrap()
}

async fn replicas() -> (MockServer, Arc<Fixture>, InferenceClient) {
    ephemeral(Fixture {
        extra_model: true,
        ..Default::default()
    })
    .await
}

async fn ephemeral(fixture: Fixture) -> (MockServer, Arc<Fixture>, InferenceClient) {
    let (server, fixture, mut options) = setup(fixture).await;
    options.e2ee = true;
    options.e2ee_version = E2eeVersion::V4;
    options.model_key_mode = Some(ModelKeyMode::Ephemeral);
    (
        server,
        fixture,
        InferenceClient::with_options(options).unwrap(),
    )
}

async fn pins(server: &MockServer) -> Vec<reqwest::header::HeaderValue> {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == CHAT)
        .map(|r| r.headers["x-model-pub-key"].clone())
        .collect()
}

#[tokio::test]
async fn standalone_retries_keep_the_supplied_ephemeral_key() {
    let server = MockServer::start().await;
    Mock::given(path(CHAT))
        .respond_with(
            ResponseTemplate::new(409)
                .insert_header("retry-after", "0")
                .set_body_json(json!({"error":{"code":"stale_model_key"}})),
        )
        .mount(&server)
        .await;

    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key();
    let public_key = hex::encode(key.as_bytes());
    let options = ChatCompletionOptions {
        connection: CloudApiOptions {
            base_url: format!("{}/v1", server.uri()),
            max_retries: 1,
            ..Default::default()
        },
        model_key: Some(ModelKey {
            xwing: None,
            key_mode: None,
            signing_algo: SigningAlgo::Ed25519,
            public_key: public_key.clone(),
        }),
        model_key_mode: Some(ModelKeyMode::Ephemeral),
        e2ee: true,
        ..Default::default()
    };
    let error = create_chat_completion(body(), options).await.unwrap_err();
    assert!(matches!(
        error,
        InferenceError::Api(ApiError::StaleModelKey)
    ));
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    for request in requests {
        assert_eq!(request.url.path(), CHAT);
        assert_eq!(request.headers["x-model-pub-key"], public_key);
        assert_eq!(request.headers["x-key-mode"], "ephemeral");
        assert_eq!(request.headers["x-encryption-version"], "4");
    }
}

#[tokio::test]
async fn reuses_candidates_and_preserves_gateway_limits() {
    for case in cases().recovery {
        let (server, fixture, client) = replicas().await;
        Mock::given(path(CHAT))
            .respond_with(
                ResponseTemplate::new(case.status)
                    .set_body_raw(case.body.clone(), "application/json"),
            )
            .with_priority(1)
            .mount(&server)
            .await;

        for attempt in 1..=3 {
            let response = client
                .send(post_json(&client, "chat/completions", &body()))
                .await
                .unwrap();
            assert_eq!(response.status, case.status, "{}", case.name);
            assert_eq!(
                response.bytes().await.unwrap(),
                case.body.as_bytes(),
                "{}",
                case.name
            );
            assert_eq!(pins(&server).await.len(), attempt, "{}", case.name);
            assert_eq!(
                fixture.model.load(Ordering::SeqCst),
                if case.rotate && attempt == 3 { 2 } else { 1 },
                "{}",
                case.name
            );
        }
        let keys = pins(&server).await;
        assert_eq!(keys[0] != keys[1], case.rotate, "{}", case.name);
    }
}

#[tokio::test]
async fn stale_key_retires_even_when_the_gateway_forbids_replay() {
    for forbid_replay in [true, false] {
        let (server, fixture, client) = replicas().await;
        let mut rejection = ResponseTemplate::new(409)
            .insert_header("retry-after-ms", "1")
            .set_body_json(json!({"error":{"code":"stale_model_key"}}));
        if forbid_replay {
            rejection = rejection.insert_header("x-should-retry", "false");
        }
        Mock::given(path(CHAT))
            .respond_with(rejection)
            .with_priority(1)
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(path(CHAT))
            .respond_with(ResponseTemplate::new(400))
            .with_priority(2)
            .mount(&server)
            .await;
        let client = client.with_max_retries(1);
        let send = || client.send(post_json(&client, "chat/completions", &body()));
        let first = send().await.unwrap();
        if forbid_replay {
            assert_eq!(first.status, 409);
            assert_eq!(pins(&server).await.len(), 1);
            assert_eq!(send().await.unwrap().status, 400);
        } else {
            assert_eq!(first.status, 400);
        }
        let keys = pins(&server).await;
        assert_eq!(keys.len(), 2);
        assert_ne!(keys[0], keys[1]);
        assert_eq!(fixture.model.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn interrupted_rejection_retries_by_status_without_rotating() {
    let case = cases().interrupted_rejection;
    let (server, fixture, client) = replicas().await;
    // The compressed payload contains the entire refusal, but reading the
    // response fails at the missing gzip trailer.
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut encoder, case.body.as_bytes()).unwrap();
    let mut interrupted = encoder.finish().unwrap();
    interrupted.truncate(interrupted.len() - 8);
    Mock::given(path(CHAT))
        .respond_with(
            ResponseTemplate::new(case.status)
                .insert_header("content-encoding", "gzip")
                .insert_header("retry-after", "0")
                .set_body_raw(interrupted, "application/json"),
        )
        .with_priority(1)
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(path(CHAT))
        .respond_with(
            ResponseTemplate::new(case.status)
                .set_body_raw(case.next_body.clone(), "application/json"),
        )
        .with_priority(2)
        .mount(&server)
        .await;

    let mut input = body();
    input["stream"] = json!(true);
    let response = client
        .with_max_retries(case.max_retries)
        .send(post_json(&client, "chat/completions", &input))
        .await
        .unwrap();
    assert_eq!(response.status, case.status);
    assert_eq!(response.bytes().await.unwrap(), case.next_body.as_bytes());
    let keys = pins(&server).await;
    assert_eq!(keys.len(), case.sends);
    assert_eq!(keys[0], keys[1]);
    assert_eq!(fixture.model.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn retried_stream_keeps_its_successful_signer_after_a_session_refresh() {
    for sign_with_refreshed_key in [false, true] {
        // Each generation has a single replica. The local v4 provider uses
        // key 7 and the fixture can also sign the same bytes with key 8.
        let (server, fixture, client) = ephemeral(Fixture {
            model_seed_by_generation: &[6, 7, 8],
            wrong_signer: sign_with_refreshed_key,
            ..Default::default()
        })
        .await;
        let provider = fixture.clone();
        Mock::given(path(CHAT))
            .respond_with(move |request: &wiremock::Request| {
                if provider.chat.fetch_add(1, Ordering::SeqCst) == 0 {
                    return ResponseTemplate::new(409)
                        .insert_header("retry-after", "0")
                        .set_body_json(json!({"error":{"code":"stale_model_key"}}));
                }
                let input: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let wire = fixture::encryption::chat_stream(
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

        let mut stream = client
            .with_max_retries(1)
            .create_chat_completion_stream(body())
            .await
            .unwrap();
        assert_eq!(stream.try_next().await.unwrap().unwrap()["id"], "chat-1");
        let keys = pins(&server).await;
        assert_eq!(keys.len(), 2);
        assert_ne!(keys[0], keys[1]);
        let refreshed = client
            .verify_deployment_with_options(
                "vendor/model",
                VerifyOptions {
                    force_refresh: true,
                },
            )
            .await
            .unwrap();
        let current = refreshed.models[0].signing_public_key.as_deref().unwrap();
        assert_ne!(keys[1], current);
        assert_eq!(stream.try_collect::<Vec<_>>().await.unwrap().len(), 1);

        let receipt = client.verify_response("chat-1").await;
        if sign_with_refreshed_key {
            assert_eq!(receipt.unwrap_err().code(), "signature.signer_mismatch");
        } else {
            let verified = receipt.unwrap();
            assert_eq!(keys[1], verified.signature.signer.signing_address);
            assert_eq!(verified.attestations.len(), 1);
            assert_eq!(
                keys[1],
                verified.attestations[0]
                    .signing_public_key
                    .as_deref()
                    .unwrap()
            );
        }
        assert_eq!(fixture.model.load(Ordering::SeqCst), 3);
        assert_eq!(fixture.signatures.load(Ordering::SeqCst), 1);
    }
}
