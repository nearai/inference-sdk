use crate::attestation::{verify_dstack_deployment, verify_dstack_quote};
use crate::bindings::{
    verify_report_data_binding, verify_report_data_binding_with_tls_fingerprint,
};
use crate::deployment_verifier::run_deployment_verifier;
use crate::errors::VerificationError;
use crate::types::{
    AttestationPolicy, AttestationVerifiers, GatewayAttestation, GatewayClientBinding,
    VerifiedAttestationEvidence, VerifiedGatewayAttestation,
};

/// Verify NEAR AI Cloud Gateway evidence.
///
/// Verify the selected signer's report-data format and any TLS binding.
pub async fn verify_gateway_attestation<'a>(
    attestation: &GatewayAttestation,
    client_binding: &GatewayClientBinding,
    options: impl Into<crate::AttestationOptions<'a, AttestationPolicy, crate::GatewayCollateral>>,
    verifiers: AttestationVerifiers<'_>,
) -> Result<VerifiedGatewayAttestation, VerificationError> {
    let crate::AttestationOptions { policy, collateral } = options.into();
    let local = collateral.map(|c| crate::local_model::LocalQuoteVerifier(&c.cpu));
    #[allow(deprecated)]
    let intel = verifiers.cpu.intel.or(verifiers.tdx_quote);
    if local.is_some() && (intel.is_some() || verifiers.cpu.amd.is_some()) {
        return Err(crate::local_model::invalid(
            "collateral",
            "conflicting CPU verifier",
        ));
    }
    let tdx_quote = local
        .as_ref()
        .map(|v| v as &dyn crate::IntelCpuVerifier)
        .or(intel);
    let verified_quote = verify_dstack_quote(
        &attestation.evidence,
        &client_binding.nonce,
        policy,
        tdx_quote,
        Some(&attestation.reported_quote_data),
    )
    .await?;
    let tls_binding = if let Some(profile) = verified_quote.signer.signing_algo.pq_profile() {
        crate::pq::gateway::verify_binding(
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
        crate::types::GatewayTlsBinding::Attested { spki_fingerprint }
    } else {
        verify_report_data_binding(
            &verified_quote.quote.report_data,
            &client_binding.nonce,
            &verified_quote.signer.signing_address,
        )?;
        crate::types::GatewayTlsBinding::None
    };
    let deployment = verify_dstack_deployment(&verified_quote)?;
    let deployment_provenance = run_deployment_verifier(&deployment, verifiers.deployment).await?;
    let evidence = VerifiedAttestationEvidence {
        boot_measurements: Some(verified_quote.quote.boot_measurements),
        signer: verified_quote.signer,
        tcb_status: verified_quote.quote.tcb_status,
        advisory_ids: verified_quote.quote.advisory_ids,
        deployment,
        deployment_provenance,
    };
    Ok(VerifiedGatewayAttestation {
        report: std::sync::Arc::new(attestation.clone()),
        evidence,
        tls_binding,
    })
}
