mod support;

use async_trait::async_trait;
use nearai_inference_sdk::{
    verify_model_attestation, AttestationEventLog, ComposeManagerActionValue,
    ComposeManagerAttestation, DeploymentVerifier, IntelCpuVerifier, MeasuredDeployment,
    ModelAttestationVerifiers, ModelClientBinding, TcbStatus, TdxQuoteVerificationResult,
    VerificationError,
};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use support::{model_attestation, model_quote, runtime_events, NONCE};

const FIXTURE: &str = include_str!("../../test-fixtures/compose-manager/deployment.json");

struct Evidence {
    manager: ComposeManagerAttestation,
    manager_quote: TdxQuoteVerificationResult,
    model_quote: TdxQuoteVerificationResult,
    model_log: AttestationEventLog,
    policy_calls: AtomicUsize,
}

impl Evidence {
    fn new() -> Self {
        let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
        let manager: ComposeManagerAttestation = serde_json::from_value(json!({
            "actions": fixture["actions"], "actions_hash": fixture["actions_hash"],
            "nonce": NONCE, "quote": "bb", "event_log": support::boot_events(),
        }))
        .unwrap();
        let model_quote = model_quote(TcbStatus::UpToDate);
        let mut manager_quote = model_quote.clone();
        manager_quote.report_data =
            hex::decode(format!("{}{NONCE}", manager.actions_hash)).unwrap();
        Self {
            model_log: manager.event_log.clone(),
            manager,
            manager_quote,
            model_quote,
            policy_calls: AtomicUsize::new(0),
        }
    }

    #[allow(deprecated)]
    async fn verify(self) -> Result<MeasuredDeployment, VerificationError> {
        let mut attestation = model_attestation(None);
        attestation.evidence.event_log = self.model_log.clone();
        attestation.compose_manager_attestation = Some(self.manager.clone());
        let mut verifiers = ModelAttestationVerifiers::default();
        verifiers.cpu.intel = Some(&self);
        verifiers.deployment = Some(&self);
        let result = verify_model_attestation(
            &attestation,
            &ModelClientBinding {
                key_mode: None,
                model_name: None,
                signing_algo: None,
                nonce: NONCE.to_owned(),
            },
            None,
            verifiers,
        )
        .await;
        assert_eq!(
            self.policy_calls.load(Ordering::Relaxed),
            usize::from(result.is_ok())
        );
        result.map(|verified| verified.evidence.deployment)
    }
}

#[async_trait]
impl IntelCpuVerifier for Evidence {
    async fn verify(&self, quote: &str) -> Result<TdxQuoteVerificationResult, VerificationError> {
        match quote {
            "fixture" => Ok(self.model_quote.clone()),
            "bb" => Ok(self.manager_quote.clone()),
            _ => panic!("unexpected quote"),
        }
    }
}

#[async_trait]
impl DeploymentVerifier for Evidence {
    async fn verify(&self, deployment: &MeasuredDeployment) -> Result<(), VerificationError> {
        self.policy_calls.fetch_add(1, Ordering::Relaxed);
        assert_eq!(
            deployment.compose_manager.as_ref().unwrap().actions,
            self.manager.actions
        );
        Ok(())
    }
}

fn boot_log(
    quote: &mut TdxQuoteVerificationResult,
    events: &[(&str, &str)],
) -> AttestationEventLog {
    let mut boot = events.to_vec();
    boot.push(("system-ready", ""));
    let (entries, replay) = runtime_events(&boot);
    quote.rt_mr3 = replay;
    AttestationEventLog::Entries(entries)
}

#[tokio::test]
async fn authenticates_actions_and_compares_boot_fields_by_value() {
    let mut evidence = Evidence::new();
    let events = |instance| {
        [
            ("app-id", "ab"),
            ("mr-kms", "bc"),
            ("os-image-hash", "cd"),
            ("instance-id", instance),
        ]
    };
    evidence.model_log = boot_log(&mut evidence.model_quote, &events("01"));
    evidence.manager.event_log = boot_log(&mut evidence.manager_quote, &events("02"));
    let AttestationEventLog::Entries(entries) = &mut evidence.manager.event_log else {
        unreachable!()
    };
    for event in &mut entries[..3] {
        let value = event["event_payload"].as_str().unwrap().to_uppercase();
        event["event_payload"] = format!("0x{value}").into();
    }
    let expected = evidence.manager.actions.clone();
    let deployment = evidence.verify().await.unwrap();
    let manager = deployment.compose_manager.unwrap();
    assert_eq!(manager.actions, expected);
    assert_eq!(manager.tcb_status, TcbStatus::UpToDate);
    assert_eq!(
        manager.runtime_measurements.instance_id.as_deref(),
        Some("02")
    );
    assert_eq!(deployment.app_compose, support::APP_COMPOSE);
}

#[tokio::test]
async fn rejects_invalid_manager_evidence_before_deployment_policy() {
    for (case, code) in [
        ("changed action", "binding.compose_manager_actions_mismatch"),
        ("shadowed file", "binding.compose_manager_actions_mismatch"),
        ("changed hash", "binding.compose_manager_actions_mismatch"),
        ("unbound hash", "binding.compose_manager_actions_mismatch"),
        ("short hash", "input.invalid"),
        ("short nonce", "input.invalid"),
        ("replayed nonce", "binding.nonce_mismatch"),
        ("invalid report data", "binding.report_data_invalid"),
        ("unmatched report data", "binding.report_data_mismatch"),
        ("unsupported version", "measurement.mrconfigid_invalid"),
        (
            "configuration",
            "measurement.app_compose_mrconfigid_mismatch",
        ),
        (
            "compose event",
            "measurement.app_compose_mrconfigid_mismatch",
        ),
        ("replay before configuration", "measurement.rtmr3_mismatch"),
        ("debug", "policy.debug_enabled"),
    ] {
        let mut evidence = Evidence::new();
        let manager = &mut evidence.manager;
        let quote = &mut evidence.manager_quote;
        match case {
            "changed action" => manager.actions[0].file = Some("other.yaml".into()),
            "shadowed file" => {
                let action = &mut manager.actions[0];
                let signed_file = action.file.replace("other.yaml".into()).unwrap();
                action.extra.insert(
                    "file".into(),
                    ComposeManagerActionValue::String(signed_file),
                );
            }
            "changed hash" => manager.actions_hash = "00".repeat(32),
            "unbound hash" => quote.report_data[0] ^= 1,
            "short hash" => manager.actions_hash = "aa".into(),
            "short nonce" => manager.nonce = "aa".into(),
            "replayed nonce" => manager.nonce = "ff".repeat(32),
            "invalid report data" => manager.reported_quote_data = Some("zz".into()),
            "unmatched report data" => manager.reported_quote_data = Some("00".repeat(64)),
            "unsupported version" => quote.mr_config_id[0] = 2,
            "configuration" => quote.mr_config_id[1] ^= 1,
            "compose event" => {
                manager.event_log = boot_log(quote, &[("compose-hash", &"00".repeat(32))])
            }
            "replay before configuration" => {
                quote.rt_mr3[0] ^= 1;
                quote.mr_config_id[1] ^= 1;
            }
            "debug" => quote.debug_enabled = true,
            _ => unreachable!(),
        }
        let error = evidence.verify().await.unwrap_err();
        assert_eq!(error.code(), code, "{case}");
        if let VerificationError::InvalidInput { field, reason } = error {
            assert_eq!(reason, "wrong_length");
            assert_eq!(
                field,
                if case == "short hash" {
                    "compose_manager_attestation.actions_hash"
                } else {
                    "compose_manager_attestation.nonce"
                }
            );
        }
    }
}

#[tokio::test]
async fn requires_matching_boot_registers_and_distinguishes_empty_from_absent_events() {
    let mismatch = "binding.compose_manager_boot_mismatch";
    for register in ["mr_td", "rt_mr0", "rt_mr1", "rt_mr2"] {
        let mut evidence = Evidence::new();
        let boot = &mut evidence.manager_quote.boot_measurements;
        match register {
            "mr_td" => boot.mr_td[0] ^= 1,
            "rt_mr0" => boot.rt_mr0[0] ^= 1,
            "rt_mr1" => boot.rt_mr1[0] ^= 1,
            "rt_mr2" => boot.rt_mr2[0] ^= 1,
            _ => unreachable!(),
        }
        assert_eq!(
            evidence.verify().await.unwrap_err().code(),
            mismatch,
            "{register}"
        );
    }
    for name in ["app-id", "mr-kms", "os-image-hash"] {
        for (model, manager) in [(Some("ab"), Some("cd")), (None, Some("")), (Some(""), None)] {
            let mut evidence = Evidence::new();
            if let Some(value) = model {
                evidence.model_log = boot_log(&mut evidence.model_quote, &[(name, value)]);
            }
            if let Some(value) = manager {
                evidence.manager.event_log =
                    boot_log(&mut evidence.manager_quote, &[(name, value)]);
            }
            assert_eq!(
                evidence.verify().await.unwrap_err().code(),
                mismatch,
                "{name} {model:?} {manager:?}"
            );
        }
    }
}

#[test]
fn signed_action_fields_may_be_omitted_but_cannot_be_null() {
    let manager = serde_json::to_value(Evidence::new().manager).unwrap();
    for field in ["file", "services", "tag"] {
        let mut wire = manager.clone();
        wire["actions"][0][field] = Value::Null;
        assert!(
            serde_json::from_value::<ComposeManagerAttestation>(wire).is_err(),
            "{field}"
        );
    }
}
