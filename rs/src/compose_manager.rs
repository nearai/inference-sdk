//! Quote-authenticated deployment actions. These are not successful/current-state claims.

use crate::attestation::verify_tdx_quote_policy;
use crate::bindings::{
    verify_app_compose_binding, verify_report_data_claim, verify_reported_nonce,
};
use crate::event_log::verify_and_replay_rtmr3;
use crate::util::{decode_hex, require_hex_length, sha256};
use crate::{
    AttestationEventLog, AttestationPolicy, IntelCpuVerifier, RuntimeMeasurements, TcbStatus,
    VerificationError,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Values in Compose Manager's canonical action log; unknown fields remain signed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ComposeManagerActionValue {
    String(String),
    Strings(Vec<String>),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ComposeManagerAction {
    pub action: String,
    pub timestamp: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services: Option<Vec<String>>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, ComposeManagerActionValue>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
pub struct ComposeManagerAttestation {
    pub actions: Vec<ComposeManagerAction>,
    pub actions_hash: String,
    pub nonce: String,
    #[serde(rename = "quote")]
    pub intel_quote: String,
    pub event_log: AttestationEventLog,
    #[serde(rename = "report_data")]
    pub reported_quote_data: Option<String>,
}

/// Actions authenticated under the same measured configuration as a model report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedComposeManagerAttestation {
    pub actions: Vec<ComposeManagerAction>,
    pub tcb_status: TcbStatus,
    pub advisory_ids: Vec<String>,
    pub runtime_measurements: RuntimeMeasurements,
}

pub(crate) async fn verify_compose_manager_attestation(
    attestation: &ComposeManagerAttestation,
    app_compose: &str,
    model: &crate::model_hardware::ModelHardware,
    nonce: &str,
    policy: Option<&AttestationPolicy>,
    verifier: Option<&dyn IntelCpuVerifier>,
) -> Result<VerifiedComposeManagerAttestation, VerificationError> {
    verify_reported_nonce(&attestation.nonce, nonce, "compose_manager_attestation")?;
    let quote = verify_tdx_quote_policy(&attestation.intel_quote, policy, verifier).await?;
    verify_report_data_claim(
        attestation.reported_quote_data.as_deref(),
        &quote.report_data,
    )?;
    crate::bindings::verify_quote_report_data_nonce(&quote.report_data, nonce)?;
    let mut actions = serde_json::to_value(&attestation.actions)
        .map_err(|_| VerificationError::ComposeManagerActionsMismatch)?;
    actions.sort_all_objects();
    let canonical = serde_json::to_vec(&actions)
        .map_err(|_| VerificationError::ComposeManagerActionsMismatch)?;
    let hash = sha256(&canonical);
    let reported_hash = require_hex_length(&attestation.actions_hash, 32)
        .map_err(|_| VerificationError::ComposeManagerActionsMismatch)?;
    if hash.as_slice() != reported_hash || quote.report_data[..32] != hash {
        return Err(VerificationError::ComposeManagerActionsMismatch);
    }
    let runtime_measurements = verify_and_replay_rtmr3(&attestation.event_log, &quote.rt_mr3)?;
    verify_app_compose_binding(
        app_compose,
        &quote.mr_config_id,
        runtime_measurements.compose_hash.as_deref(),
    )?;
    if let Some(boot) = model.boot_measurements {
        let measured = &model.measurements;
        let bytes = |value: &Option<String>| value.as_deref().map(decode_hex);
        if boot != quote.boot_measurements
            || bytes(&measured.os_image_hash) != bytes(&runtime_measurements.os_image_hash)
            || bytes(&measured.app_id) != bytes(&runtime_measurements.app_id)
            || bytes(&measured.mr_kms) != bytes(&runtime_measurements.mr_kms)
        {
            return Err(crate::errors::protocol(
                "binding.compose_manager_boot_mismatch",
                "Compose Manager and model boot measurements differ",
            ));
        }
    }
    Ok(VerifiedComposeManagerAttestation {
        actions: attestation.actions.clone(),
        tcb_status: quote.tcb_status,
        advisory_ids: quote.advisory_ids,
        runtime_measurements,
    })
}
