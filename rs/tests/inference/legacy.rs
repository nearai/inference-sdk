use super::fixture::{setup, Fixture};
use nearai_inference_sdk::InferenceClient;

#[tokio::test]
#[allow(deprecated)]
async fn systemone_create_preserves_body_and_receipt_ids() {
    let fixture = Fixture {
        systemone_body: Some(include_str!("../../../test-fixtures/systemone-legacy.json").into()),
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
    assert_eq!(extra["future"], true);
    assert_eq!(result.data.usage.input_tokens, 1u64);
    assert_eq!(result.decision_id, "receipt-id");
    client.verify_response(&result.decision_id).await.unwrap();
    assert_eq!(result.data.id.as_deref(), Some("body-id"));
}

#[tokio::test]
#[allow(deprecated)]
async fn legacy_systemone_image_receipt() {
    use nearai_inference_sdk::{CompletionSignatureKind, SystemOneAnswer};
    use serde_json::{json, Value};
    use std::sync::atomic::Ordering;

    for confidence in [None, Some(Value::Null), Some(json!(0.82))] {
        let mut vector: Value = serde_json::from_str(include_str!(
            "../../../test-fixtures/systemone-legacy-box.json"
        ))
        .unwrap();
        let mut request = vector["request"].take();
        request["model"] = json!("vendor/model");
        let mut response = vector["response"].take();
        if let Some(value) = &confidence {
            response["answers"]["region"]["confidence"] = value.clone();
        }
        let (_server, f, options) = setup(Fixture {
            systemone_body: Some(response.to_string()),
            ..Default::default()
        })
        .await;
        *f.metadata.lock().unwrap() =
            Some(json!({"metadata":{"providerType":"proxy","attestationSupported":false}}));
        let client = InferenceClient::with_options(options).unwrap();
        let mut result = client.systemone_create(&request).await.unwrap();
        let SystemOneAnswer::Box {
            bounds,
            confidence: decoded,
            ..
        } = result.data.answers.get_mut("region").unwrap()
        else {
            panic!("missing Box answer")
        };
        assert_eq!(bounds.top, 0.31);
        assert_eq!(bounds.extra["future"], "preserved");
        assert_eq!(*decoded, confidence.and_then(|value| value.as_f64()));
        bounds.top = 0.0;
        let receipt = client.verify_response(&result.decision_id).await.unwrap();
        assert_eq!(receipt.signature_kind(), CompletionSignatureKind::Gateway);
        let receipts = f.receipts.lock().unwrap();
        let (sent, _, _) = receipts.values().next().unwrap();
        assert_eq!(serde_json::from_slice::<Value>(sent).unwrap(), request);
        assert_eq!(f.systemone.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
#[allow(deprecated)]
async fn legacy_systemone_failed_requests() {
    use serde_json::json;
    use std::sync::atomic::Ordering;
    for failure in ["status", "missing_id", "invalid_json", "stream"] {
        let (_server, f, options) = setup(Fixture {
            systemone_status: (failure == "status").then_some(429),
            systemone_id: (failure == "missing_id").then(String::new),
            systemone_body: (failure == "invalid_json").then(|| "{".into()),
            ..Default::default()
        })
        .await;
        let client = InferenceClient::with_options(options).unwrap();
        let mut request = json!({"model":"vendor/model", "state":"hello", "questions":{"q":{"type":"noul","instructions":"OK?"}}});
        if failure == "stream" {
            request["stream"] = json!(true);
        }
        assert!(
            client.systemone_create(&request).await.is_err(),
            "{failure}"
        );
        if failure == "stream" {
            assert_eq!(f.gateway.load(Ordering::SeqCst), 0);
        }
        assert_eq!(
            f.systemone.load(Ordering::SeqCst),
            usize::from(failure != "stream")
        );
        assert_eq!(f.signatures.load(Ordering::SeqCst), 0);
    }
}
