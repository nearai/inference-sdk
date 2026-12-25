use super::*;
#[derive(serde::Deserialize)]
struct Cases {
    send_counts: Vec<SendCount>,
    http_decisions: Vec<Decision>,
}
#[derive(serde::Deserialize)]
struct SendCount {
    endpoint: String,
    stream: bool,
    client: Option<u32>,
    request: Option<u32>,
    sends: u64,
}
#[derive(serde::Deserialize)]
struct Decision {
    status: u16,
    headers: std::collections::BTreeMap<String, String>,
    sends: usize,
    retryable: Option<bool>,
}
fn cases() -> Cases {
    serde_json::from_str(include_str!("../../../test-fixtures/inference-retry.json")).unwrap()
}

#[tokio::test]
async fn inference_retry_send_count() {
    let cases = cases();
    for case in cases.send_counts {
        let (server, counts, mut options) = setup(Fixture::default()).await;
        if let Some(n) = case.client {
            options.max_retries = n;
        }
        let mut client = InferenceClient::with_options(options).unwrap();
        if let Some(n) = case.request {
            client = client.with_max_retries(n);
        }
        let path = format!("/v1/{}", case.endpoint);
        Mock::given(wiremock::matchers::path(path.clone()))
            .respond_with(ResponseTemplate::new(503).insert_header("retry-after-ms", "1"))
            .expect(case.sends)
            .with_priority(1)
            .mount(&server)
            .await;
        let message = json!({"model":"vendor/model", "messages":[{"role":"user","content":"Hello"}], "max_tokens":128});
        let error = match (case.endpoint.as_str(), case.stream) {
            ("chat/completions", false) => client.create_chat_completion(body()).await.unwrap_err(),
            ("chat/completions", true) => client
                .create_chat_completion_stream(body())
                .await
                .err()
                .unwrap(),
            ("embeddings", false) => client
                .create_embedding(json!({"model":"vendor/model","input":"Hello"}))
                .await
                .unwrap_err(),
            ("responses", false) => client
                .create_response(response_request_body(false))
                .await
                .unwrap_err(),
            ("responses", true) => client
                .create_response_stream(response_request_body(true))
                .await
                .err()
                .unwrap(),
            ("messages", false) => client.create_message(message).await.unwrap_err(),
            ("messages", true) => client.create_message_stream(message).await.err().unwrap(),
            ("systemone", false) => client.system_one(&systemone_request()).await.unwrap_err(),
            _ => panic!("unsupported fixture route {}", case.endpoint),
        };
        assert!(matches!(
            error,
            InferenceError::Api(ApiError::HttpStatus { status: 503, .. })
        ));
        server.verify().await;
        let requests = server.received_requests().await.unwrap();
        let mut bodies = requests
            .iter()
            .filter(|r| r.url.path() == path)
            .map(|r| &r.body);
        let first = bodies.next().unwrap();
        assert!(
            bodies.all(|body| body == first),
            "{path} changed during retry"
        );
        assert_eq!(counts.gateway.load(Ordering::SeqCst), 1);
        assert_eq!(counts.model.load(Ordering::SeqCst), 1);
        assert_eq!(counts.signatures.load(Ordering::SeqCst), 0);
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.url.path() == "/v1/model/vendor%2Fmodel")
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn inference_retry_http_decision() {
    for case in cases().http_decisions {
        let (server, _, options) = setup(Fixture::default()).await;
        let mut response = ResponseTemplate::new(case.status);
        for (k, v) in &case.headers {
            response = response.insert_header(k.as_str(), v.as_str());
        }
        Mock::given(wiremock::matchers::path("/v1/chat/completions"))
            .respond_with(response)
            .with_priority(1)
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        let client = InferenceClient::with_options(options)
            .unwrap()
            .with_max_retries(1);
        let result = client.create_chat_completion(body()).await;
        if case.sends == 1 {
            let error = result.unwrap_err();
            assert!(matches!(
                error,
                InferenceError::Api(ApiError::HttpStatus { status, .. }) if status == case.status
            ));
            assert_eq!(Some(error.retryable()), case.retryable, "{}", case.status);
        } else {
            let value = result.unwrap();
            client
                .verify_response(value["id"].as_str().unwrap())
                .await
                .unwrap();
        }
        assert_eq!(
            chat_sends(&server).await,
            case.sends,
            "{} {:?}",
            case.status,
            case.headers
        );
    }
}

pub(super) async fn chat_sends(server: &MockServer) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/v1/chat/completions")
        .count()
}

#[tokio::test]
async fn inference_retry_transport_failure() {
    for timeout in [false, true] {
        let (server, _, options) = setup(Fixture::default()).await;
        let first = Mock::given(wiremock::matchers::path("/v1/chat/completions"));
        let first = if timeout {
            first.respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
        } else {
            first.respond_with_err(|_: &wiremock::Request| {
                std::io::Error::from(std::io::ErrorKind::ConnectionReset)
            })
        };
        first
            .with_priority(1)
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        let client = InferenceClient::with_options(options)
            .unwrap()
            .with_request_options(RequestOptions {
                max_retries: Some(1),
                timeout: timeout.then(|| Duration::from_secs(1)),
                ..Default::default()
            });
        let data = client.create_chat_completion(body()).await.unwrap();
        client
            .verify_response(data["id"].as_str().unwrap())
            .await
            .unwrap();
        assert_eq!(chat_sends(&server).await, 2);
    }
}

#[tokio::test]
async fn inference_retry_concurrent_limits() {
    let (server, _, mut options) = setup(Fixture::default()).await;
    options.max_retries = 2;
    for (tag, expected) in [("single", 1), ("retry", 3)] {
        Mock::given(wiremock::matchers::path("/v1/chat/completions"))
            .and(wiremock::matchers::header("x-test-call", tag))
            .respond_with(ResponseTemplate::new(503).insert_header("retry-after-ms", "1"))
            .expect(expected)
            .with_priority(1)
            .mount(&server)
            .await;
    }
    let client = InferenceClient::with_options(options).unwrap();
    let send = |client: InferenceClient, tag: &'static str| async move {
        let mut req = post_json(&client, "chat/completions", &body());
        req.headers_mut().insert(
            "x-test-call",
            reqwest::header::HeaderValue::from_static(tag),
        );
        assert_eq!(client.send(req).await.unwrap().status, 503);
    };
    tokio::join!(
        send(client.with_max_retries(0), "single"),
        send(client, "retry")
    );
    server.verify().await;
}

#[tokio::test]
async fn inference_retry_cancel_during_retry_after() {
    let (server, _, options) = setup(Fixture::default()).await;
    let sent = Arc::new(tokio::sync::Notify::new());
    let received = sent.clone();
    Mock::given(wiremock::matchers::path("/v1/chat/completions"))
        .respond_with(move |_: &wiremock::Request| {
            received.notify_one();
            ResponseTemplate::new(429).insert_header("retry-after", "120")
        })
        .expect(1)
        .with_priority(1)
        .mount(&server)
        .await;
    let client = InferenceClient::with_options(options)
        .unwrap()
        .with_max_retries(2);
    let mut task = tokio::spawn(async move { client.create_chat_completion(body()).await });
    tokio::time::timeout(Duration::from_secs(5), sent.notified())
        .await
        .unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(50), &mut task)
        .await
        .is_err());
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(chat_sends(&server).await, 1);
}

#[tokio::test]
async fn inference_retry_decryption_failure_does_not_replay() {
    for streaming in [false, true] {
        let wire = if streaming {
            concat!(
                "data: {\"id\":\"chat-0\",\"choices\":[]}\n\n",
                "data: {\"id\":\"chat-0\",\"choices\":[{\"delta\":{\"content\":\"invalid\"}}]}\n\n",
                "data: [DONE]\n\n",
            )
        } else {
            r#"{"id":"chat-0","choices":[{"message":{"content":"invalid"}}]}"#
        };
        let (server, counters, mut options) = setup(Fixture {
            response_body: Some(wire.as_bytes().to_vec()),
            ..Default::default()
        })
        .await;
        options.e2ee = true;
        options.e2ee_version = E2eeVersion::V3;
        let client = InferenceClient::with_options(options)
            .unwrap()
            .with_max_retries(2);
        let error = if streaming {
            let mut stream = client.create_chat_completion_stream(body()).await.unwrap();
            assert_eq!(stream.try_next().await.unwrap().unwrap()["id"], "chat-0");
            stream.try_next().await.unwrap_err()
        } else {
            client.create_chat_completion(body()).await.unwrap_err()
        };
        assert_eq!(error.code(), "e2ee.decryption_failed");
        assert_eq!(
            client.verify_response("chat-0").await.unwrap_err().code(),
            if streaming {
                "e2ee.decryption_failed"
            } else {
                "api.completion_not_found"
            }
        );
        assert_eq!(chat_sends(&server).await, 1);
        assert_eq!(counters.signatures.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
async fn inference_retry_gateway_encrypted_chat() {
    let (server, _, mut options) = setup(Fixture::default()).await;
    options.e2ee = true;
    Mock::given(wiremock::matchers::path("/v1/chat/completions"))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after-ms", "1"))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&server)
        .await;
    let client = InferenceClient::with_options(options).unwrap();
    let result = client
        .with_max_retries(1)
        .create_chat_completion(body())
        .await
        .unwrap();
    let id = result["id"].as_str().unwrap();
    assert_eq!(client.verify_response(id).await.unwrap().id, id);
    let requests: Vec<_> = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.url.path() == "/v1/chat/completions")
        .collect();
    assert_eq!(requests.len(), 2);
    assert!(requests
        .iter()
        .all(|request| !request.headers["x-client-pub-key"].is_empty()));
    assert_ne!(
        requests[0].headers["x-client-pub-key"],
        requests[1].headers["x-client-pub-key"]
    );
}

#[tokio::test]
async fn request_options_only_affect_inference() {
    let (server, _, mut options) = setup(Fixture::default()).await;
    options.max_retries = 1;
    for route in ["/v1/attestation/report", "/v1/signature/"] {
        Mock::given(move |request: &wiremock::Request| request.url.path().starts_with(route))
            .respond_with(ResponseTemplate::new(503).insert_header("retry-after", "0"))
            .with_priority(1)
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
    }
    let client = InferenceClient::with_options(options).unwrap();
    let mut request = RequestOptions {
        max_retries: Some(0),
        ..Default::default()
    };
    request.headers.insert("x-call", "one".parse().unwrap());
    let call = client.with_request_options(request);
    let data = call.create_chat_completion(body()).await.unwrap();
    call.verify_response(data["id"].as_str().unwrap())
        .await
        .unwrap();
    let requests = server.received_requests().await.unwrap();
    for sent in &requests {
        assert_eq!(
            sent.headers.contains_key("x-call"),
            sent.url.path() == "/v1/chat/completions"
        );
    }
    assert_eq!(chat_sends(&server).await, 1);
}
