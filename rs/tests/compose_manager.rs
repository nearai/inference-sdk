mod support;

use async_trait::async_trait;
use nearai_inference_sdk::{
    verify_model_attestation, ComposeManagerAttestation, CpuVerifiers, DeploymentProvenanceStatus,
    DeploymentVerifier, IntelCpuVerifier, MeasuredDeployment, ModelAttestationVerifiers,
    ModelClientBinding, TcbStatus, TdxQuoteVerificationResult, VerificationError,
};
use serde_json::{json, Value};
use support::{model_attestation, model_quote, NONCE};

const FIXTURE: &str = include_str!("../../test-fixtures/compose-manager/deployment.json");

fn manager_report() -> ComposeManagerAttestation {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    serde_json::from_value(json!({
        "actions": fixture["actions"], "actions_hash": fixture["actions_hash"],
        "nonce": NONCE, "quote": "bb", "event_log": [{"imr": 3, "digest": "00".repeat(48)}],
    }))
    .unwrap()
}

struct QuoteVerifier;

#[async_trait]
impl IntelCpuVerifier for QuoteVerifier {
    async fn verify(
        &self,
        intel_quote: &str,
    ) -> Result<TdxQuoteVerificationResult, VerificationError> {
        let mut quote = model_quote(TcbStatus::UpToDate);
        if intel_quote == "bb" {
            let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
            quote.report_data = hex::decode(format!(
                "{}{NONCE}",
                fixture["actions_hash"].as_str().unwrap()
            ))
            .unwrap();
        }
        Ok(quote)
    }
}

struct ManagerDeploymentVerifier;

#[async_trait]
impl DeploymentVerifier for ManagerDeploymentVerifier {
    async fn verify(&self, deployment: &MeasuredDeployment) -> Result<(), VerificationError> {
        let manager = deployment.compose_manager.as_ref().unwrap();
        assert_eq!(manager.actions, manager_report().actions);
        assert_eq!(deployment.app_compose, support::APP_COMPOSE);
        Ok(())
    }
}

#[tokio::test]
async fn authenticates_the_shared_canonical_log_in_model_verification() {
    let mut attestation = model_attestation(None);
    attestation.compose_manager_attestation = Some(manager_report());
    let verified = verify_model_attestation(
        &attestation,
        &ModelClientBinding {
            key_mode: None,
            model_name: None,
            signing_algo: None,
            nonce: NONCE.to_owned(),
        },
        None,
        ModelAttestationVerifiers {
            cpu: CpuVerifiers {
                intel: Some(&QuoteVerifier),
                ..Default::default()
            },
            deployment: Some(&ManagerDeploymentVerifier),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let manager = verified.evidence.deployment.compose_manager.unwrap();
    assert_eq!(manager.actions, manager_report().actions);
    assert_eq!(manager.tcb_status, TcbStatus::UpToDate);
    assert_eq!(
        verified.evidence.deployment_provenance,
        DeploymentProvenanceStatus::Verified
    );
}

#[tokio::test]
async fn rejects_changed_actions_and_replayed_manager_evidence() {
    let mut changed = manager_report();
    changed.actions[0].file = Some("other.yaml".to_owned());
    let mut replayed = manager_report();
    replayed.nonce = "ff".repeat(32);
    for (report, code) in [
        (changed, "binding.compose_manager_actions_mismatch"),
        (replayed, "binding.nonce_mismatch"),
    ] {
        let mut attestation = model_attestation(None);
        attestation.compose_manager_attestation = Some(report);
        let error = verify_model_attestation(
            &attestation,
            &ModelClientBinding {
                key_mode: None,
                model_name: None,
                signing_algo: None,
                nonce: NONCE.to_owned(),
            },
            None,
            ModelAttestationVerifiers {
                cpu: CpuVerifiers {
                    intel: Some(&QuoteVerifier),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), code);
    }
}

#[tokio::test]
async fn direct_decoder_never_promotes_nested_manager_evidence() {
    use wiremock::{matchers::method, Mock, MockServer, Request, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET")).respond_with(|request:&Request| {
        let nonce=request.url.query_pairs().find(|(key,_)|key=="nonce").unwrap().1.into_owned();
        let fixture:Value=serde_json::from_str(FIXTURE).unwrap();
        let mut report=json!({"model_name":"test","request_nonce":nonce,"signing_algo":"ed25519","signing_address":"aa".repeat(32),"intel_quote":"bb","event_log":[],"info":{"tcb_info":{"app_compose":"{}"}}});
        let mut nested=report.clone();nested["compose_manager_attestation"]=json!({"actions":fixture["actions"],"actions_hash":fixture["actions_hash"],"nonce":nonce,"quote":"cc","event_log":[]});report["all_attestations"]=json!([nested]);
        ResponseTemplate::new(200).set_body_json(report)
    }).mount(&server).await;
    let client = nearai_inference_sdk::DirectAttestationClient::new(&server.uri(), None).unwrap();
    let result = client.fetch_model_attestations(None, None).await.unwrap();
    assert!(result
        .serving_attestation
        .attestation
        .compose_manager_attestation
        .is_none());
    assert!(result.attestations[0]
        .attestation
        .compose_manager_attestation
        .is_none());
}

#[tokio::test]
async fn direct_discards_malformed_nested_manager_evidence_before_decoding() {
    use wiremock::{matchers::method, Mock, MockServer, Request, ResponseTemplate};
    for nested_manager in [
        json!({"actions": [{"action": "future", "timestamp": "now", "version": 2}]}),
        json!("future format"),
        json!({}),
    ] {
        for envelope in ["absent", "valid", "invalid"] {
            let server = MockServer::start().await;
            let nested_manager = nested_manager.clone();
            Mock::given(method("GET"))
                .respond_with(move |request: &Request| {
                    let nonce = request.url.query_pairs().find(|(key, _)| key == "nonce").unwrap().1.into_owned();
                    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
                    let mut report = json!({"model_name":"test","request_nonce":nonce,"signing_algo":"ed25519","signing_address":"aa".repeat(32),"intel_quote":"bb","event_log":[],"info":{"tcb_info":{"app_compose":"{}"}}});
                    let mut nested = report.clone();
                    nested["compose_manager_attestation"] = nested_manager.clone();
                    let mut other = nested.clone();
                    other["signing_address"] = json!("dd".repeat(32));
                    report["all_attestations"] = json!([nested, other]);
                    if envelope == "valid" {
                        report["compose_manager_attestation"] = json!({"actions":fixture["actions"],"actions_hash":fixture["actions_hash"],"nonce":nonce,"quote":"cc","event_log":[]});
                    } else if envelope == "invalid" {
                        report["compose_manager_attestation"] = nested_manager.clone();
                    }
                    ResponseTemplate::new(200).set_body_json(report)
                })
                .mount(&server)
                .await;
            let client =
                nearai_inference_sdk::DirectAttestationClient::new(&server.uri(), None).unwrap();
            let result = client.fetch_model_attestations(None, None).await;
            if envelope == "invalid" {
                assert!(matches!(
                    result,
                    Err(nearai_inference_sdk::ApiError::InvalidResponse { .. })
                ));
                continue;
            }
            let result = result.unwrap();
            assert_eq!(result.attestations.len(), 2);
            assert!(result.attestations[1]
                .attestation
                .compose_manager_attestation
                .is_none());
            let manager = &result
                .serving_attestation
                .attestation
                .compose_manager_attestation;
            assert_eq!(
                manager,
                &result.attestations[0]
                    .attestation
                    .compose_manager_attestation
            );
            if envelope == "valid" {
                assert_eq!(manager.as_ref().unwrap().actions, manager_report().actions);
            } else {
                assert!(manager.is_none());
            }
        }
    }
}
