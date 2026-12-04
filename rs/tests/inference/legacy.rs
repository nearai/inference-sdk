use super::fixture::{setup, systemone_request, Fixture};
use nearai_inference_sdk::InferenceClient;
use serde_json::json;

#[tokio::test]
#[allow(deprecated)]
async fn systemone_create_preserves_the_original_response_and_receipt_id() {
    let fixture = Fixture {
        systemone_body: Some(
            json!({
                "id": "body-id", "future": true, "model": "vendor/model", "answers": {},
                "usage": {"input_tokens": 1, "output_tokens": 1}
            })
            .to_string(),
        ),
        systemone_id: Some("receipt-id".into()),
        ..Default::default()
    };
    let (_server, _fixture, options) = setup(fixture).await;
    let client = InferenceClient::with_options(options).unwrap();
    let result = client.systemone_create(&systemone_request()).await.unwrap();
    assert_eq!(result.decision_id, "receipt-id");
    assert_eq!(result.data.id.as_deref(), Some("body-id"));
    assert_eq!(result.data.extra["future"], true);
}
