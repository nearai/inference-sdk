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
            extra,
        } = result.data.answers.get_mut("region").unwrap()
        else {
            panic!("missing Box answer")
        };
        assert_eq!(
            serde_json::to_value(&*bounds).unwrap(),
            response["answers"]["region"]["box"]
        );
        assert_eq!(extra["future"], response["answers"]["region"]["future"]);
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
    let invalid: serde_json::Map<String, serde_json::Value> = serde_json::from_str(include_str!(
        "../../../test-fixtures/systemone-legacy-invalid-responses.json"
    ))
    .unwrap();
    let mut cases = vec![
        ("status", None),
        ("missing_id", None),
        ("invalid_json", Some("{".into())),
    ];
    for (name, body) in &invalid {
        cases.push((name.as_str(), Some(body.to_string())));
    }
    for (failure, systemone_body) in cases {
        let (_server, f, options) = setup(Fixture {
            systemone_status: (failure == "status").then_some(429),
            systemone_id: (failure == "missing_id").then(String::new),
            systemone_body,
            ..Default::default()
        })
        .await;
        let client = InferenceClient::with_options(options).unwrap();
        let request = json!({"model":"vendor/model", "state":"hello", "questions":{"q":{"type":"noul","instructions":"OK?"}}});
        let err = client.systemone_create(&request).await.unwrap_err();
        assert_eq!(
            err.code(),
            if failure == "status" {
                "api.http_status"
            } else {
                "api.invalid_response"
            },
            "{failure}"
        );
        assert_eq!(f.systemone.load(Ordering::SeqCst), 1);
        assert_eq!(f.signatures.load(Ordering::SeqCst), 0);
    }
}

#[tokio::test]
#[allow(deprecated)]
async fn legacy_systemone_invalid_request_before_deployment_verification() {
    use serde_json::{json, Value};
    let cases: Vec<Value> = serde_json::from_str(include_str!(
        "../../../test-fixtures/systemone-legacy-invalid-requests.json"
    ))
    .unwrap();
    for case in cases {
        let (server, _, mut options) = setup(Fixture::default()).await;
        options.e2ee = case["e2ee"] == true;
        options.ohttp = case["ohttp"] == true;
        let client = InferenceClient::with_options(options).unwrap();
        let mut request = case["fields"].clone();
        request["state"] = json!("hello");
        request["questions"] = json!({"q":{"type":"noul","instructions":"OK?"}});
        let error = client.systemone_create(&request).await.unwrap_err();
        assert_eq!(error.code(), "api.invalid_input", "{}", case["name"]);
        assert!(server.received_requests().await.unwrap().is_empty());
    }
}

#[tokio::test]
#[allow(deprecated)]
async fn legacy_client_verifiers_still_apply_to_gateway_and_model_reports() {
    use crate::support::FixtureGpuVerifier;
    use std::sync::Arc;

    let (_server, _, mut options) = setup(Fixture {
        nvidia: true,
        ..Default::default()
    })
    .await;
    options.gateway_verification.tdx_quote = options.gateway_verification.cpu.intel.take();
    options.model_verification.tdx_quote = options.model_verification.cpu.intel.take();
    options.model_verification.gpu_evidence = Some(Arc::new(FixtureGpuVerifier));
    let verified = InferenceClient::with_options(options)
        .unwrap()
        .verify("vendor/model")
        .await
        .unwrap();
    assert_eq!(
        verified.models[0].gpu_evidence,
        nearai_inference_sdk::GpuEvidenceStatus::Verified
    );
}

#[tokio::test]
#[allow(deprecated)]
async fn nested_policies_keep_the_legacy_model_check_in_order() {
    use async_trait::async_trait;
    use nearai_inference_sdk::{
        DeploymentPolicy, GatewayDeploymentPolicy, GatewayVerificationPolicy, MeasuredDeployment,
        ModelVerificationPolicy, VerificationError,
    };
    use std::sync::{Arc, Mutex};
    #[derive(Default)]
    struct Checks(Mutex<Vec<&'static str>>);
    #[async_trait]
    impl GatewayDeploymentPolicy for Checks {
        async fn verify(&self, _: &MeasuredDeployment) -> Result<(), VerificationError> {
            self.0.lock().unwrap().push("gateway");
            Ok(())
        }
    }
    struct ModelCheck(&'static str, Arc<Checks>);
    #[async_trait]
    impl DeploymentPolicy for ModelCheck {
        async fn verify(
            &self,
            model: &str,
            _: &MeasuredDeployment,
        ) -> Result<(), VerificationError> {
            assert_eq!(model, "vendor/model");
            self.1 .0.lock().unwrap().push(self.0);
            Ok(())
        }
    }
    let (_server, _, mut options) = setup(Fixture::default()).await;
    let calls = Arc::new(Checks::default());
    options.gateway_verification.policy = Some(GatewayVerificationPolicy {
        deployment: Some(calls.clone()),
        ..Default::default()
    });
    options.deployment_policy = Some(Arc::new(ModelCheck("legacy", calls.clone())));
    options.model_verification.policy = Some(ModelVerificationPolicy {
        deployment: Some(Arc::new(ModelCheck("model", calls.clone()))),
        ..Default::default()
    });
    let client = InferenceClient::with_options(options).unwrap();
    client.verify_deployment("vendor/model").await.unwrap();
    client.verify("vendor/model").await.unwrap();
    assert_eq!(*calls.0.lock().unwrap(), ["gateway", "legacy", "model"]);
}
