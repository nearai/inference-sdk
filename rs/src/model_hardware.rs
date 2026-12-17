use crate::attestation::verify_tdx_quote_policy;
use crate::dstack::{CheckFailure, Evidence, HardwareClaims, Prepared};
use crate::errors::{protocol, VerificationError};
use crate::snp::{Collateral, CollateralPaths};
use crate::snp_collateral;
use crate::types::{AttestationPolicy, RuntimeMeasurements, TcbStatus, TdxQuoteVerifier};
use crate::CpuCollateral;

pub(crate) struct ModelHardware {
    pub boot_measurements: Option<crate::TdxBootMeasurements>,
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

pub enum CpuCollateralParams {
    Intel(crate::IntelCollateralParams),
    Amd(CollateralPaths),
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
        Some((_, Prepared::SevSnp(paths))) => CpuCollateralParams::Amd(paths),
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
        Some((_, Prepared::SevSnp(_))) => Err(crate::local_model::invalid(
            "collateral.cpu",
            "invalid_collateral",
        )),
    }
}

async fn verify_snp_report(
    proof: &Evidence,
    paths: CollateralPaths,
    cpu: Option<&CpuCollateral>,
    now: impl FnOnce() -> std::time::SystemTime,
) -> Result<HardwareClaims, VerificationError> {
    let verify = |data| {
        let now = now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
        proof.verify_snp_report(data, now)
    };
    if let Some(cpu) = cpu {
        let CpuCollateral::Amd(data) = cpu else {
            return Err(crate::local_model::invalid(
                "collateral.cpu",
                "expected AMD SNP collateral",
            ));
        };
        let detached = paths.vcek_path.is_some();
        if data.crl.is_empty()
            || (detached
                && (data.vcek.as_ref().is_none_or(Vec::is_empty)
                    || data.chain.as_ref().is_none_or(Vec::is_empty)))
            || (!detached && (data.vcek.is_some() || data.chain.is_some()))
        {
            return Err(crate::local_model::invalid(
                "collateral.cpu",
                "invalid AMD SNP collateral",
            ));
        }
        return verify(Collateral {
            crl: &data.crl,
            chain: data.chain.as_deref(),
            vcek: data.vcek.as_deref(),
        })
        .map_err(invalid_evidence);
    }
    let (crl, vcek, chain) = snp_collateral::fetch(paths).await?;
    let claims = verify(Collateral {
        crl: &crl.value,
        chain: chain.as_ref().map(|e| e.value.as_ref()),
        vcek: vcek.as_ref().map(|e| e.value.as_ref()),
    })
    .inspect_err(|error| snp_collateral::evict_expired_crl(&crl, error))
    .map_err(invalid_evidence)?;
    snp_collateral::cache_verified([Some(crl), vcek, chain].into_iter().flatten());
    Ok(claims)
}

pub(crate) async fn verify_model_hardware(
    model: &crate::ModelAttestation,
    policy: Option<&AttestationPolicy>,
    verifier: Option<&dyn TdxQuoteVerifier>,
    cpu: Option<&CpuCollateral>,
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
            boot_measurements: Some(verified.quote.boot_measurements),
            report_data: verified.quote.report_data,
            tcb_status: verified.quote.tcb_status,
            advisory_ids: verified.quote.advisory_ids,
            measurements,
        });
    };
    let (claims, tcb_status, advisory_ids, boot_measurements) = match prepared {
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
                Some(verified.boot_measurements),
            )
        }
        Prepared::SevSnp(paths) => {
            if let Some(accepted) = policy.and_then(|p| p.accepted_tcb_statuses.as_ref()) {
                if !accepted.contains(&TcbStatus::UpToDate) {
                    return Err(VerificationError::TcbStatusNotAllowed {
                        actual: TcbStatus::UpToDate,
                        accepted: accepted.clone(),
                        advisory_ids: vec![],
                    });
                }
            }
            let claims = verify_snp_report(&proof, paths, cpu, std::time::SystemTime::now).await?;
            (claims, TcbStatus::UpToDate, vec![], None)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AmdSnpCollateral;
    use std::time::{Duration, UNIX_EPOCH};

    #[tokio::test]
    async fn supplied_snp_collateral_verifies_both_certificate_sources_without_kds() {
        let detached = include_bytes!("dstack/fixtures/turin.scale").as_slice();
        let embedded = include_bytes!("../../test-fixtures/turin-with-chain.scale").as_slice();
        let crl = include_bytes!("dstack/fixtures/turin.crl").to_vec();
        let chain = include_bytes!("snp/turin-ask.der").to_vec();
        let vcek = include_bytes!("dstack/fixtures/turin-vcek.pem").to_vec();
        let supplied = AmdSnpCollateral {
            crl: crl.clone(),
            chain: Some(chain.clone()),
            vcek: Some(vcek),
        };
        let crl_only = AmdSnpCollateral {
            crl,
            chain: None,
            vcek: None,
        };
        const VALID: u64 = 1797292800;
        const EXPIRED: u64 = 1799456400;
        for (raw, data, timestamp, expected) in [
            (detached, supplied.clone(), VALID, None),
            (embedded, crl_only.clone(), VALID, None),
            (
                detached,
                AmdSnpCollateral {
                    crl: vec![],
                    ..supplied.clone()
                },
                VALID,
                Some("input.invalid"),
            ),
            (
                detached,
                AmdSnpCollateral {
                    vcek: None,
                    ..supplied.clone()
                },
                VALID,
                Some("input.invalid"),
            ),
            (
                detached,
                AmdSnpCollateral {
                    chain: None,
                    ..supplied.clone()
                },
                VALID,
                Some("input.invalid"),
            ),
            (embedded, supplied.clone(), VALID, Some("input.invalid")),
            (
                detached,
                AmdSnpCollateral {
                    vcek: Some(chain),
                    ..supplied
                },
                VALID,
                Some("quote.verification_failed"),
            ),
            (
                embedded,
                crl_only,
                EXPIRED,
                Some("quote.verification_failed"),
            ),
        ] {
            let proof = Evidence::decode(&hex::encode(raw)).unwrap();
            let Prepared::SevSnp(paths) = proof.prepare().unwrap() else {
                panic!("expected SNP")
            };
            let cpu = CpuCollateral::Amd(data);
            let result = verify_snp_report(&proof, paths, Some(&cpu), || {
                UNIX_EPOCH + Duration::from_secs(timestamp)
            })
            .await;
            match expected {
                Some(code) => assert_eq!(result.err().unwrap().code(), code),
                None => assert_eq!(result.unwrap().report_data(), &detached[0x54..0x94]),
            }
        }
    }
}
