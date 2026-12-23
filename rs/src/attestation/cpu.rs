use super::bindings::{
    validate_signing_identity, verify_app_compose_binding, verify_report_data_claim,
    verify_reported_nonce,
};
use super::event_log::verify_and_replay_rtmr3;
use crate::VerificationError;
use crate::{
    AttestationEvidence, AttestationPolicy, DefaultIntelCpuVerifier, IntelCpuVerifier,
    MeasuredDeployment, SigningIdentity, TcbStatus, TdxQuoteVerificationResult,
};

const DEFAULT_ACCEPTED_TCB_STATUSES: [TcbStatus; 3] = [
    TcbStatus::UpToDate,
    TcbStatus::OutOfDate,
    TcbStatus::TdRelaunchAdvised,
];

pub(super) struct VerifiedDstackQuote<'a> {
    pub attestation: &'a AttestationEvidence,
    pub quote: TdxQuoteVerificationResult,
    pub signer: SigningIdentity,
}

pub(super) async fn verify_dstack_quote<'a>(
    attestation: &'a AttestationEvidence,
    nonce: &str,
    policy: Option<&AttestationPolicy>,
    tdx_quote_verifier: Option<&dyn IntelCpuVerifier>,
    reported_quote_data: Option<&str>,
) -> Result<VerifiedDstackQuote<'a>, VerificationError> {
    verify_reported_nonce(&attestation.nonce, nonce, "attestation_nonce")?;
    let signer = validate_signing_identity(&attestation.signer)?;
    let quote =
        verify_tdx_quote_policy(&attestation.intel_quote, policy, tdx_quote_verifier).await?;
    verify_report_data_claim(reported_quote_data, &quote.report_data)?;
    Ok(VerifiedDstackQuote {
        attestation,
        quote,
        signer,
    })
}

pub(super) async fn verify_tdx_quote_policy(
    intel_quote: &str,
    policy: Option<&AttestationPolicy>,
    tdx_quote_verifier: Option<&dyn IntelCpuVerifier>,
) -> Result<TdxQuoteVerificationResult, VerificationError> {
    let quote = match tdx_quote_verifier {
        Some(verifier) => verifier.verify(intel_quote).await,
        None => DefaultIntelCpuVerifier::default().verify(intel_quote).await,
    }?;
    for (name, length) in [
        ("mr_config_id", quote.mr_config_id.len()),
        ("rt_mr3", quote.rt_mr3.len()),
    ] {
        if length != 48 {
            return Err(VerificationError::QuoteInvalidResult {
                reason: format!("quote.{name} must be 48 bytes, got {length}"),
            });
        }
    }
    if quote.debug_enabled {
        return Err(VerificationError::DebugEnabled);
    }
    let accepted = policy
        .and_then(|policy| policy.accepted_tcb_statuses.as_deref())
        .unwrap_or(&DEFAULT_ACCEPTED_TCB_STATUSES);
    if !accepted.contains(&quote.tcb_status) {
        return Err(VerificationError::TcbStatusNotAllowed {
            actual: quote.tcb_status,
            accepted: accepted.to_vec(),
            advisory_ids: quote.advisory_ids.clone(),
        });
    }
    if quote.report_data.len() != 64 {
        return Err(VerificationError::ReportDataInvalid {
            reason: "quote_report_data",
        });
    }
    Ok(quote)
}

pub(super) fn verify_dstack_deployment(
    verified: &VerifiedDstackQuote<'_>,
) -> Result<MeasuredDeployment, VerificationError> {
    let runtime_measurements =
        verify_and_replay_rtmr3(&verified.attestation.event_log, &verified.quote.rt_mr3)?;
    verify_app_compose_binding(
        &verified.attestation.app_compose,
        &verified.quote.mr_config_id,
        runtime_measurements.compose_hash.as_deref(),
    )?;
    Ok(MeasuredDeployment {
        compose_manager: None,
        app_compose: verified.attestation.app_compose.clone(),
        runtime_measurements,
    })
}
