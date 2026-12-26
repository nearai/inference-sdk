use nearai_inference_sdk::*;
use serde::Deserialize;
use serde_json::{json, Value};
use wiremock::{matchers::path, Mock, MockServer, ResponseTemplate};

#[derive(Deserialize)]
struct Batch {
    name: String,
    path: String,
    algorithm: SigningAlgo,
    body: Value,
    header: Option<String>,
    expected: Option<String>,
}

#[tokio::test]
async fn batch_receipt() {
    let cases: Vec<Batch> = serde_json::from_str(include_str!(
        "../../../test-fixtures/inference-batches.json"
    ))
    .unwrap();
    for case in cases {
        let server = MockServer::start().await;
        let mut response = ResponseTemplate::new(200).set_body_json(case.body);
        if let Some(id) = case.header {
            response = response.insert_header("inference-id", id);
        }
        Mock::given(path(format!("/v1/{}", case.path)))
            .respond_with(response)
            .expect(1)
            .mount(&server)
            .await;
        let receipt = ResponseReceipt::new();
        let options = EmbeddingOptions {
            connection: CloudApiOptions {
                base_url: format!("{}/v1/", server.uri()),
                ..Default::default()
            },
            signing_algo: Some(case.algorithm),
            receipt: Some(&receipt),
            ..Default::default()
        };
        let result = if case.path == "embeddings" {
            create_embedding(json!({"model":"vendor/model","input":"hello"}), options).await
        } else {
            generate_image(
                json!({"model":"vendor/model","prompt":"a sailboat"}),
                options,
            )
            .await
        };
        if let Some(id) = case.expected {
            assert_eq!(result.unwrap()["id"], id, "{}", case.name);
            assert_eq!(receipt.id().unwrap(), id);
        } else {
            assert_eq!(
                result.unwrap_err().code(),
                "api.invalid_response",
                "{}",
                case.name
            );
            assert!(matches!(receipt.id(), Err(ApiError::CompletionNotFound)));
        }
    }
}
