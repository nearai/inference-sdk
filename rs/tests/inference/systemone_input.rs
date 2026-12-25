use super::fixture::{setup, Fixture};
use nearai_inference_sdk::{ApiError, InferenceClient, InferenceError};
use reqwest::{header, Method, Request, Url};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;

fn request(client: &InferenceClient, media: &str, body: Vec<u8>) -> Request {
    let url = Url::parse(client.base_url())
        .unwrap()
        .join("systemone")
        .unwrap();
    let mut request = Request::new(Method::POST, url);
    request
        .headers_mut()
        .insert(header::CONTENT_TYPE, media.parse().unwrap());
    *request.body_mut() = Some(body.into());
    request
}

#[tokio::test]
async fn raw_system_one_rejects_malformed_requests_before_deployment_verification() {
    let cases: Vec<Value> = serde_json::from_str(include_str!(
        "../../../test-fixtures/systemone-requests.json"
    ))
    .unwrap();
    let (server, _, options) = setup(Fixture::default()).await;
    let client = InferenceClient::with_options(options).unwrap();
    for case in cases {
        let mut req = request(
            &client,
            case["media"].as_str().unwrap(),
            case["body"].as_str().unwrap().as_bytes().to_vec(),
        );
        req.headers_mut().insert(
            header::CONTENT_ENCODING,
            case["encoding"].as_str().unwrap().parse().unwrap(),
        );
        let error = client.send(req).await.err().unwrap();
        assert!(!error.retryable());
        let InferenceError::Api(ApiError::InvalidInput {
            field,
            reason,
            expected,
            ..
        }) = error
        else {
            panic!("{} did not return invalid input", case["name"]);
        };
        assert_eq!(
            json!({"field":field,"reason":reason,"expected":expected}),
            case["details"],
            "{}",
            case["name"]
        );
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn referenced_image_cannot_share_a_part_name_with_a_text_field() {
    let (server, _, options) = setup(Fixture::default()).await;
    let client = InferenceClient::with_options(options).unwrap();
    let form = concat!(
        "--fixture\r\nContent-Disposition: form-data; name=\"picture\"\r\n\r\ntext\r\n",
        "--fixture\r\nContent-Disposition: form-data; name=\"picture\"; filename=\"photo\"\r\n",
        "Content-Type: image/png\r\n\r\nPNG\r\n",
        "--fixture\r\nContent-Disposition: form-data; name=\"request\"\r\n\r\n",
        r#"{"model":"vendor/model","assets":{"photo":{"part":"picture"}}}"#,
        "\r\n--fixture--\r\n"
    );
    let req = request(
        &client,
        "multipart/form-data; boundary=fixture",
        form.as_bytes().to_vec(),
    );
    assert_eq!(
        client.send(req).await.err().unwrap().code(),
        "api.invalid_input"
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn raw_system_one_preserves_http_errors_without_a_receipt() {
    use wiremock::{matchers::path, Mock, ResponseTemplate};

    let (server, counts, options) = setup(Fixture::default()).await;
    Mock::given(path("/v1/systemone"))
        .respond_with(
            ResponseTemplate::new(400)
                .insert_header("x-generation-id", "failed-decision")
                .set_body_string("invalid request"),
        )
        .with_priority(1)
        .expect(1)
        .mount(&server)
        .await;
    let client = InferenceClient::with_options(options).unwrap();
    let req = request(
        &client,
        "application/json",
        br#"{"model":"vendor/model"}"#.to_vec(),
    );
    let response = client.send(req).await.unwrap();
    assert_eq!(response.status, 400);
    assert_eq!(response.headers["x-generation-id"], "failed-decision");
    assert_eq!(response.bytes().await.unwrap(), b"invalid request");
    assert_eq!(
        client
            .verify_response("failed-decision")
            .await
            .unwrap_err()
            .code(),
        "api.completion_not_found"
    );
    assert_eq!(counts.signatures.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn raw_system_one_rejects_compressed_input_from_client_defaults() {
    let (server, _, mut options) = setup(Fixture::default()).await;
    options
        .headers
        .insert(header::CONTENT_ENCODING, "gzip".parse().unwrap());
    let client = InferenceClient::with_options(options).unwrap();
    let req = request(
        &client,
        "application/json",
        br#"{"model":"vendor/model"}"#.to_vec(),
    );
    assert_eq!(
        client.send(req).await.err().unwrap().code(),
        "api.invalid_input"
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn native_system_one_receipt_covers_exact_json_or_inlined_images_and_header_id() {
    let wire = " { \"id\":\"unrelated\", \"future_response\":true }\n";
    let (server, counters, options) = setup(Fixture {
        response_encoding: Some("gzip"),
        systemone_body: Some(wire.into()),
        ..Fixture::default()
    })
    .await;
    let client = InferenceClient::with_options(options).unwrap();
    let plain = b"\xef\xbb\xbf \n{ \"model\":\"vendor/model\", \"future\":9007199254740993 } \n";
    for format in ["json", "png", "jpeg"] {
        let req = if format == "json" {
            request(&client, "application/json; charset=utf-8", plain.to_vec())
        } else {
            let mut form = concat!(
                "--fixture\r\nContent-Disposition: form-data; name=\"metadata\"\r\n\r\nunused\r\n",
                "--fixture\r\nContent-Disposition: form-data; name=\"metadata\"; filename=\"notes.txt\"\r\n",
                "Content-Type: text/plain\r\n\r\nunused attachment\r\n",
                "--fixture\r\nContent-Disposition: form-data; name=\"request\"\r\n\r\n",
                r#"{"model":"vendor/model","state":{"n":9007199254740993},"assets":{"photo":{"part":"picture"}}}"#,
                "\r\n--fixture\r\nContent-Disposition: form-data; name=\"picture\"; filename=\"photo\"\r\n",
                "Content-Type: image/"
            ).as_bytes().to_vec();
            form.extend_from_slice(format.as_bytes());
            form.extend_from_slice(b"\r\n\r\n\0\x01\xff\r\n--fixture--\r\n");
            request(&client, "multipart/form-data; boundary=\"fixture\"", form)
        };
        let response = client.send(req).await.unwrap();
        let id = response.headers["x-generation-id"]
            .to_str()
            .unwrap()
            .to_owned();
        assert!(!response.headers.contains_key(header::CONTENT_ENCODING));
        assert_eq!(response.bytes().await.unwrap(), wire.as_bytes());
        assert_eq!(client.verify_response(&id).await.unwrap().id, id);
        let requests = server.received_requests().await.unwrap();
        let sent = requests
            .iter()
            .rev()
            .find(|r| r.url.path() == "/v1/systemone")
            .unwrap();
        assert_eq!(sent.headers["accept"], "application/json");
        if format == "json" {
            assert_eq!(sent.body, plain);
        } else {
            assert_eq!(sent.headers["content-type"], "application/json");
            let decoded: Value = serde_json::from_slice(&sent.body).unwrap();
            assert_eq!(
                decoded,
                json!({
                    "model":"vendor/model",
                    "state":{"n":9007199254740993_u64},
                    "assets":{"photo":{"type":"image","format":format,"data_base64":"AAH/"}}
                })
            );
        }
    }
    assert_eq!(counters.signatures.load(Ordering::SeqCst), 3);
    assert_eq!(counters.systemone.load(Ordering::SeqCst), 3);
}
