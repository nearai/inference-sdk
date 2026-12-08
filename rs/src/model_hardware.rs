use crate::attestation::verify_tdx_quote_policy;
use crate::dstack::{CheckFailure, Collateral, Evidence, Prepared, SnpPolicy};
use crate::errors::{protocol, VerificationError};
use crate::types::{AttestationPolicy, RuntimeMeasurements, TcbStatus, TdxQuoteVerifier};

pub(crate) struct ModelHardware {
    pub report_data: Vec<u8>,
    pub measurements: RuntimeMeasurements,
    pub tcb_status: TcbStatus,
    pub advisory_ids: Vec<String>,
}

pub(crate) async fn verify_model_hardware(
    model: &crate::ModelAttestation,
    tdx_policy: Option<&AttestationPolicy>,
    snp_policy: Option<&SnpPolicy>,
    verifier: Option<&dyn TdxQuoteVerifier>,
) -> Result<ModelHardware, VerificationError> {
    let app_compose = &model.evidence.app_compose;
    let Some(encoded) = &model.dstack_attestation else {
        let quote =
            verify_tdx_quote_policy(&model.evidence.intel_quote, tdx_policy, verifier).await?;
        let verified = crate::attestation::VerifiedDstackQuote {
            attestation: &model.evidence,
            signer: model.evidence.signer.clone(),
            quote,
        };
        let measurements =
            crate::attestation::verify_dstack_deployment(&verified)?.runtime_measurements;
        return Ok(ModelHardware {
            report_data: verified.quote.report_data,
            tcb_status: verified.quote.tcb_status,
            advisory_ids: verified.quote.advisory_ids,
            measurements,
        });
    };
    let proof = Evidence::decode(encoded).map_err(invalid_evidence)?;
    let (measurements, tcb_status, advisory_ids) =
        match proof.prepare().map_err(invalid_evidence)? {
            Prepared::Tdx { quote } => {
                let verified = verify_tdx_quote_policy(&quote, tdx_policy, verifier).await?;
                (
                    proof
                        .verify_tdx(
                            &verified.report_data,
                            &verified.rt_mr3,
                            &verified.mr_config_id,
                            app_compose,
                        )
                        .map_err(invalid_evidence)?,
                    verified.tcb_status,
                    verified.advisory_ids,
                )
            }
            Prepared::SevSnp {
                crl_path,
                vcek_path,
                chain_path,
            } => {
                let snp = snp_policy.ok_or_else(|| {
                    protocol(
                        "policy.snp_policy_required",
                        "AMD SEV-SNP verification requires a reference policy",
                    )
                })?;
                if let Some(accepted) = tdx_policy.and_then(|p| p.accepted_tcb_statuses.as_ref()) {
                    if !accepted.contains(&TcbStatus::UpToDate) {
                        return Err(VerificationError::TcbStatusNotAllowed {
                            actual: TcbStatus::UpToDate,
                            accepted: accepted.clone(),
                            advisory_ids: vec![],
                        });
                    }
                }
                let client = reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(std::time::Duration::from_secs(15))
                    .build()
                    .map_err(|_| VerificationError::QuoteCollateralUnavailable)?;
                let crl = collateral(&client, &crl_path).await?;
                let vcek = match vcek_path {
                    Some(path) => Some(collateral(&client, &path).await?),
                    None => None,
                };
                let chain = match chain_path {
                    Some(path) => Some(collateral(&client, &path).await?),
                    None => None,
                };
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|e| invalid_evidence(e.into()))?
                    .as_secs();
                (
                    proof
                        .verify_snp(
                            Collateral {
                                crl: &crl,
                                chain: chain.as_deref(),
                                vcek: vcek.as_deref(),
                            },
                            snp,
                            app_compose,
                            now,
                        )
                        .map_err(invalid_evidence)?,
                    TcbStatus::UpToDate,
                    vec![],
                )
            }
        };
    Ok(ModelHardware {
        report_data: proof.report_data().to_vec(),
        measurements: RuntimeMeasurements {
            os_image_hash: measurements.os_image_hash,
            compose_hash: measurements.compose_hash,
        },
        tcb_status,
        advisory_ids,
    })
}

fn invalid_evidence(error: anyhow::Error) -> VerificationError {
    match error
        .downcast_ref::<CheckFailure>()
        .map(|e| (e.code, e.reason))
    {
        Some(("binding.report_data_invalid", _)) => VerificationError::ReportDataInvalid {
            reason: "quote_report_data",
        },
        Some(("binding.report_data_mismatch", binding)) => {
            VerificationError::ReportDataMismatch { binding }
        }
        Some(("measurement.rtmr3_mismatch", reason)) => VerificationError::Rtmr3Mismatch { reason },
        Some(("measurement.mrconfigid_invalid", reason)) => {
            VerificationError::MrConfigIdInvalid { reason }
        }
        Some(("measurement.app_compose_mrconfigid_mismatch", _)) => {
            VerificationError::AppComposeMrConfigIdMismatch
        }
        _ => protocol("quote.verification_failed", format!("{error:#}")),
    }
}

async fn collateral(
    client: &reqwest::Client,
    path: &str,
) -> Result<bytes::Bytes, VerificationError> {
    client
        .get(format!("{}{path}", stogas_sev_snp::kds::ORIGIN))
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|_| VerificationError::QuoteCollateralUnavailable)?
        .bytes()
        .await
        .map_err(|_| VerificationError::QuoteCollateralUnavailable)
}
