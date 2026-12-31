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
        "nonce": NONCE, "quote": "bb", "event_log": support::boot_events(),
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
