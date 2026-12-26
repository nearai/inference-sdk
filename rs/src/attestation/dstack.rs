use super::cpu::{verify_dstack_deployment, verify_tdx_quote_policy, VerifiedDstackQuote};
use crate::hardware::dstack::{CheckFailure, Evidence, HardwareClaims, Prepared};
use crate::utils::errors::{protocol, VerificationError};
use crate::{AmdCpuVerifier, CpuVerifiers, IntelCpuVerifier, RuntimeMeasurements, TcbStatus};
use crate::{AmdSnpCollateralParams, DefaultAmdCpuVerifier};

pub(super) struct ModelHardware {
    pub boot_measurements: Option<crate::TdxBootMeasurements>,
    pub report_data: Vec<u8>,
    pub measurements: RuntimeMeasurements,
    pub tcb_status: TcbStatus,
    pub advisory_ids: Vec<String>,
}

pub(super) fn prepare_model(
    model: &crate::ModelAttestation,
) -> Result<Option<(Evidence, Prepared)>, VerificationError> {
    let Some(encoded) = &model.dstack_attestation else {
        return Ok(None);
    };
    let proof = Evidence::decode(encoded).map_err(invalid_evidence)?;
    let prepared = proof.prepare().map_err(invalid_evidence)?;
    Ok(Some((proof, prepared)))
}

pub enum CpuCollateralParams {
    Intel(crate::IntelCollateralParams),
    Amd(AmdSnpCollateralParams),
}

pub struct ModelCollateralParams {
    pub cpu: CpuCollateralParams,
    pub compose_manager: Option<crate::IntelCollateralParams>,
}

/// Read the model CPU lookup parameters without parsing the manager quote.
pub fn parse_model_cpu_collateral_params(
    model: &crate::ModelAttestation,
) -> anyhow::Result<CpuCollateralParams> {
    Ok(match prepare_model(model)? {
        Some((_, Prepared::SevSnp(evidence))) => {
            CpuCollateralParams::Amd(evidence.collateral_paths().map_err(invalid_evidence)?)
        }
        Some((_, Prepared::Tdx { quote })) => {
            CpuCollateralParams::Intel(crate::parse_intel_collateral_params(&quote)?)
        }
        None => CpuCollateralParams::Intel(crate::parse_intel_collateral_params(
            &model.evidence.intel_quote,
        )?),
    })
}

/// Read unverified CPU and manager lookup parameters without fetching collateral.
pub fn parse_model_collateral_params(
    model: &crate::ModelAttestation,
) -> anyhow::Result<ModelCollateralParams> {
    let cpu = parse_model_cpu_collateral_params(model)?;
    let compose_manager = model
        .compose_manager_attestation
        .as_ref()
        .map(|manager| crate::parse_intel_collateral_params(&manager.intel_quote))
        .transpose()?;
    Ok(ModelCollateralParams {
        cpu,
        compose_manager,
    })
}

/// Read the unverified TDX quote for Intel collateral lookup.
pub fn model_intel_quote(model: &crate::ModelAttestation) -> Result<String, VerificationError> {
    match prepare_model(model)? {
        None => Ok(model.evidence.intel_quote.clone()),
        Some((_, Prepared::Tdx { quote })) => Ok(quote),
        Some((_, Prepared::SevSnp(_))) => Err(super::offline::invalid_collateral("collateral.cpu")),
    }
}

pub(super) async fn verify_model_hardware(
    model: &crate::ModelAttestation,
    accepted_tcb_statuses: Option<&[TcbStatus]>,
    cpu: CpuVerifiers<&dyn IntelCpuVerifier, &dyn AmdCpuVerifier>,
) -> Result<ModelHardware, VerificationError> {
    let app_compose = &model.evidence.app_compose;
    let Some((proof, prepared)) = prepare_model(model)? else {
        let quote = verify_tdx_quote_policy(
            &model.evidence.intel_quote,
            accepted_tcb_statuses,
            cpu.intel,
        )
        .await?;
        let verified = VerifiedDstackQuote {
            attestation: &model.evidence,
            signer: model.evidence.signer.clone(),
            quote,
        };
        let measurements = verify_dstack_deployment(&verified)?.runtime_measurements;
        return Ok(ModelHardware {
            boot_measurements: Some(verified.quote.boot_measurements),
            report_data: verified.quote.report_data,
            tcb_status: verified.quote.tcb_status,
            advisory_ids: verified.quote.advisory_ids,
            measurements,
        });
    };
    let (claims, tcb_status, advisory_ids, boot_measurements) = match prepared {
        Prepared::Tdx { quote } => {
            let verified =
                verify_tdx_quote_policy(&quote, accepted_tcb_statuses, cpu.intel).await?;
            (
                HardwareClaims::Tdx {
                    report_data: verified.report_data,
                    rtmr3: verified.rt_mr3,
                    mr_config_id: verified.mr_config_id,
                },
                verified.tcb_status,
                verified.advisory_ids,
                Some(verified.boot_measurements),
            )
        }
        Prepared::SevSnp(evidence) => {
            if let Some(accepted) = accepted_tcb_statuses {
                if !accepted.contains(&TcbStatus::UpToDate) {
                    return Err(VerificationError::TcbStatusNotAllowed {
                        actual: TcbStatus::UpToDate,
                        accepted: accepted.to_vec(),
                        advisory_ids: vec![],
                    });
                }
            }
            let claims = match cpu.amd {
                Some(verifier) => verifier.verify(&evidence).await,
                None => DefaultAmdCpuVerifier::default().verify(&evidence).await,
            }?;
            (
                HardwareClaims::SevSnp(claims),
                TcbStatus::UpToDate,
                vec![],
                None,
            )
        }
    };
    let measurements = proof
        .verify_deployment(&claims, app_compose)
        .map_err(invalid_evidence)?;
    Ok(ModelHardware {
        boot_measurements,
        report_data: claims.report_data().to_vec(),
        measurements: RuntimeMeasurements {
            snp_launch_measurement: measurements.snp_launch_measurement,
            os_image_hash: measurements.os_image_hash,
            compose_hash: measurements.compose_hash,
            app_id: measurements.app_id,
            mr_kms: measurements.mr_kms,
            instance_id: measurements.instance_id,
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
