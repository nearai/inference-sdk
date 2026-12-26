use super::bindings::{
    verify_report_data_binding, verify_report_data_binding_with_tls_fingerprint,
};
use super::cpu::{verify_dstack_deployment, verify_dstack_quote};
use super::offline::{invalid_collateral, LocalQuoteVerifier};
use super::verifiers::check_legacy_deployment;
use crate::VerificationError;
use crate::{
    GatewayAttestation, GatewayAttestationVerifiers, GatewayClientBinding,
    VerifiedAttestationEvidence, VerifiedGatewayAttestation,
};

/// Verify NEAR AI Cloud Gateway evidence.
///
/// An attestation with a reported SPKI fingerprint uses the TLS-bound
/// report-data layout. One without it uses the signer-and-nonce layout.
pub async fn verify_gateway_attestation<'a>(
    attestation: &GatewayAttestation,
    client_binding: &GatewayClientBinding,
    options: impl Into<crate::GatewayAttestationOptions<'a>>,
    verifiers: GatewayAttestationVerifiers<'_>,
) -> Result<VerifiedGatewayAttestation, VerificationError> {
    let crate::AttestationOptions { policy, collateral } = options.into();
    let local = collateral.map(|c| LocalQuoteVerifier(&c.cpu));
    let verifiers = verifiers.resolved();
    let intel = verifiers.cpu.intel;
    if local.is_some() && (intel.is_some() || verifiers.cpu.amd.is_some()) {
        return Err(invalid_collateral("collateral"));
    }
    let tdx_quote = local
        .as_ref()
        .map(|v| v as &dyn crate::IntelCpuVerifier)
        .or(intel);
    let verified_quote = verify_dstack_quote(
        &attestation.evidence,
        &client_binding.nonce,
        policy.and_then(|policy| policy.accepted_tcb_statuses.as_deref()),
        tdx_quote,
        Some(&attestation.reported_quote_data),
    )
    .await?;
    let tls_binding = if let Some(profile) = verified_quote.signer.signing_algo.pq_profile() {
        super::pq_gateway::verify_binding(
            profile,
            attestation,
            client_binding,
            &verified_quote.quote.report_data,
        )?
    } else if let Some(reported_spki_fingerprint) = attestation.spki_fingerprint.as_deref() {
        let peer_spki_fingerprint = client_binding
            .spki_fingerprint
            .as_deref()
            .ok_or(VerificationError::SpkiFingerprintRequired)?;
        let spki_fingerprint = verify_report_data_binding_with_tls_fingerprint(
            &verified_quote.quote.report_data,
            &client_binding.nonce,
            &verified_quote.signer.signing_address,
            reported_spki_fingerprint,
            peer_spki_fingerprint,
        )?;
        crate::GatewayTlsBinding::Attested { spki_fingerprint }
    } else {
        verify_report_data_binding(
            &verified_quote.quote.report_data,
            &client_binding.nonce,
            &verified_quote.signer.signing_address,
        )?;
        crate::GatewayTlsBinding::None
    };
    let deployment = verify_dstack_deployment(&verified_quote)?;
    check_legacy_deployment(&deployment, verifiers.legacy_deployment).await?;
    let evidence = VerifiedAttestationEvidence {
        boot_measurements: Some(verified_quote.quote.boot_measurements),
        signer: verified_quote.signer,
        tcb_status: verified_quote.quote.tcb_status,
        advisory_ids: verified_quote.quote.advisory_ids,
        deployment,
    };
    Ok(VerifiedGatewayAttestation {
        report: std::sync::Arc::new(attestation.clone()),
        evidence,
        tls_binding,
    })
}
