use super::fixture::{setup, Fixture};
use nearai_inference_sdk::InferenceClient;
use serde_json::json;

#[tokio::test]
#[allow(deprecated)]
async fn systemone_create_preserves_body_and_receipt_ids() {
    let fixture = Fixture {
        systemone_body: Some(
            json!({
                "id": "body-id", "future": true, "model": "vendor/model",
                "answers": {"q": {"type": "noul", "noul": 0.8, "future": "kept"}},
                "usage": {"input_tokens": 1, "output_tokens": 1}
            })
            .to_string(),
        ),
        systemone_id: Some("receipt-id".into()),
        ..Default::default()
    };
    let (_server, _fixture, options) = setup(fixture).await;
    let client = InferenceClient::with_options(options).unwrap();
    use nearai_inference_sdk::{SystemOneContent, SystemOneQuestion, SystemOneRequest};
    use std::collections::BTreeMap;
    let request = SystemOneRequest {
        model: "vendor/model".into(),
        state: "hello".into(),
        assets: None,
        questions: BTreeMap::from([(
            "q".into(),
            SystemOneQuestion::Noul {
                instructions: "OK?".into(),
                criteria: Some(BTreeMap::from([(
                    "true".into(),
                    SystemOneContent::Text("yes".into()),
                )])),
            },
        )]),
    };
    let result: nearai_inference_sdk::SystemOneResult =
        client.systemone_create(&request).await.unwrap();
    assert_eq!(result.data.extra["future"], true);
    let nearai_inference_sdk::SystemOneAnswer::Noul { noul, extra } = &result.data.answers["q"]
    else {
        panic!("expected a noul answer");
    };
    assert_eq!(*noul, 0.8);
    assert_eq!(extra["future"], "kept");
    assert_eq!(result.data.usage.input_tokens, 1u64);
    assert_eq!(result.decision_id, "receipt-id");
    client.verify_response(&result.decision_id).await.unwrap();
    assert_eq!(result.data.id.as_deref(), Some("body-id"));
}
