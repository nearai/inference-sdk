use crate::attestation::verify_tdx_quote_policy;
use crate::dstack::{CheckFailure, Evidence, HardwareClaims, Prepared};
use crate::errors::{protocol, VerificationError};
use crate::snp::Collateral;
use crate::snp_collateral;
use crate::types::{AttestationPolicy, RuntimeMeasurements, TcbStatus, TdxQuoteVerifier};

pub(crate) struct ModelHardware {
    pub report_data: Vec<u8>,
    pub measurements: RuntimeMeasurements,
    pub tcb_status: TcbStatus,
    pub advisory_ids: Vec<String>,
}

fn prepare_model(
    model: &crate::ModelAttestation,
) -> Result<Option<(Evidence, Prepared)>, VerificationError> {
    let Some(encoded) = &model.dstack_attestation else {
        return Ok(None);
    };
    let proof = Evidence::decode(encoded).map_err(invalid_evidence)?;
    let prepared = proof.prepare().map_err(invalid_evidence)?;
    Ok(Some((proof, prepared)))
}

/// Read the unverified TDX quote for Intel collateral lookup.
pub fn model_intel_quote(model: &crate::ModelAttestation) -> Result<String, VerificationError> {
    match prepare_model(model)? {
        None => Ok(model.evidence.intel_quote.clone()),
        Some((_, Prepared::Tdx { quote })) => Ok(quote),
        Some((_, Prepared::SevSnp(_))) => Err(crate::local_model::invalid(
            "collateral.cpu",
            "invalid_collateral",
        )),
    }
}

pub(crate) async fn verify_model_hardware(
    model: &crate::ModelAttestation,
    policy: Option<&AttestationPolicy>,
    verifier: Option<&dyn TdxQuoteVerifier>,
    offline: bool,
) -> Result<ModelHardware, VerificationError> {
    let app_compose = &model.evidence.app_compose;
    let Some((proof, prepared)) = prepare_model(model)? else {
        let quote = verify_tdx_quote_policy(&model.evidence.intel_quote, policy, verifier).await?;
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
    let (claims, tcb_status, advisory_ids) = match prepared {
        Prepared::Tdx { quote } => {
            let verified = verify_tdx_quote_policy(&quote, policy, verifier).await?;
            (
                HardwareClaims::Tdx {
                    report_data: verified.report_data,
                    rtmr3: verified.rt_mr3,
                    mr_config_id: verified.mr_config_id,
                },
                verified.tcb_status,
                verified.advisory_ids,
            )
        }
        Prepared::SevSnp(paths) => {
            if offline {
                return Err(crate::local_model::invalid(
                    "collateral.cpu",
                    "Intel collateral cannot verify SNP evidence",
                ));
            }
            if let Some(accepted) = policy.and_then(|p| p.accepted_tcb_statuses.as_ref()) {
                if !accepted.contains(&TcbStatus::UpToDate) {
                    return Err(VerificationError::TcbStatusNotAllowed {
                        actual: TcbStatus::UpToDate,
                        accepted: accepted.clone(),
                        advisory_ids: vec![],
                    });
                }
            }
            let (crl, vcek, chain) = snp_collateral::fetch(paths).await?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|e| invalid_evidence(e.into()))?
                .as_secs();
            let claims = proof
                .verify_snp_report(
                    Collateral {
                        crl: &crl.value,
                        chain: chain.as_ref().map(|e| e.value.as_ref()),
                        vcek: vcek.as_ref().map(|e| e.value.as_ref()),
                    },
                    now,
                )
                .inspect_err(|error| snp_collateral::evict_expired_crl(&crl, error))
                .map_err(invalid_evidence)?;
            snp_collateral::cache_verified([Some(crl), vcek, chain].into_iter().flatten());
            (claims, TcbStatus::UpToDate, vec![])
        }
    };
    let measurements = proof
        .verify_deployment(&claims, app_compose)
        .map_err(invalid_evidence)?;
    Ok(ModelHardware {
        report_data: claims.report_data().to_vec(),
        measurements: RuntimeMeasurements {
            snp_launch_measurement: measurements.snp_launch_measurement,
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
