use crate::attestation::verify_tdx_quote_policy;
use crate::dstack::{CheckFailure, Evidence, HardwareClaims, Prepared};
use crate::errors::{protocol, VerificationError};
use crate::snp::{Collateral, CollateralPaths};
use crate::types::{AttestationPolicy, RuntimeMeasurements, TcbStatus, TdxQuoteVerifier};

const AMD_KDS_API_URL: &str = "https://kdsintf.amd.com";

pub(crate) struct ModelHardware {
    pub report_data: Vec<u8>,
    pub measurements: RuntimeMeasurements,
    pub tcb_status: TcbStatus,
    pub advisory_ids: Vec<String>,
}

pub(crate) async fn verify_model_hardware(
    model: &crate::ModelAttestation,
    policy: Option<&AttestationPolicy>,
    verifier: Option<&dyn TdxQuoteVerifier>,
) -> Result<ModelHardware, VerificationError> {
    let app_compose = &model.evidence.app_compose;
    let Some(encoded) = &model.dstack_attestation else {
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
    let proof = Evidence::decode(encoded).map_err(invalid_evidence)?;
    let (claims, tcb_status, advisory_ids) = match proof.prepare().map_err(invalid_evidence)? {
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
        Prepared::SevSnp(CollateralPaths {
            crl_path,
            vcek_path,
            chain_path,
        }) => {
            if let Some(accepted) = policy.and_then(|p| p.accepted_tcb_statuses.as_ref()) {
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
            let optional = async |path: Option<&str>| match path {
                Some(path) => fetch_snp_collateral(&client, path).await.map(Some),
                None => Ok(None),
            };
            let (crl, vcek, chain) = futures_util::try_join!(
                fetch_snp_collateral(&client, &crl_path),
                optional(vcek_path.as_deref()),
                optional(chain_path.as_deref()),
            )?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|e| invalid_evidence(e.into()))?
                .as_secs();
            (
                proof
                    .verify_snp_report(
                        Collateral {
                            crl: &crl,
                            chain: chain.as_deref(),
                            vcek: vcek.as_deref(),
                        },
                        now,
                    )
                    .map_err(invalid_evidence)?,
                TcbStatus::UpToDate,
                vec![],
            )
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

async fn fetch_snp_collateral(
    client: &reqwest::Client,
    path: &str,
) -> Result<bytes::Bytes, VerificationError> {
    let response = client
        .get(format!("{AMD_KDS_API_URL}{path}"))
        .send()
        .await
        .map_err(|_| VerificationError::QuoteCollateralUnavailable)?;
    if !response.status().is_success() {
        return Err(VerificationError::QuoteCollateralUnavailable);
    }
    response
        .bytes()
        .await
        .map_err(|_| VerificationError::QuoteCollateralUnavailable)
}
