use super::bindings::{
    model_key_mismatch, validate_signing_identity, verify_ephemeral_model_binding,
    verify_report_data_binding, verify_report_data_claim, verify_reported_nonce,
};
use super::dstack::verify_model_hardware;
use super::manager::verify_compose_manager_attestation;
use super::offline::{invalid_collateral, LocalGpuVerifier, LocalQuoteVerifier};
use super::verifiers::check_legacy_deployment;
use crate::hardware::nvidia;
use crate::VerificationError;
use crate::{
    AttestationPolicy, DefaultNvidiaGpuVerifier, GpuEvidenceRequirement, GpuEvidenceStatus,
    ModelAttestation, ModelAttestationVerifiers, ModelClientBinding, NvidiaGpuVerifier,
    VerifiedAttestationEvidence, VerifiedModelAttestation,
};

/// Verify model evidence returned through NEAR AI Cloud. A successful model
/// verification establishes the model signing identity and deployment
/// measurements, but not a client-to-model TLS connection: the client talks to
/// the Cloud Gateway rather than the upstream model CVM.
pub async fn verify_model_attestation<'a>(
    attestation: &ModelAttestation,
    client_binding: &ModelClientBinding,
    options: impl Into<crate::ModelAttestationOptions<'a>>,
    verifiers: ModelAttestationVerifiers<'_>,
) -> Result<VerifiedModelAttestation, VerificationError> {
    let crate::AttestationOptions { policy, collateral } = options.into();
    let verifiers = verifiers.resolved();
    let manager_report = attestation.compose_manager_attestation.as_ref();
    let local_cpu;
    let local_gpu;
    let local_manager;
    let default_intel;
    let (cpu, gpu, manager_verifier) = if let Some(c) = collateral {
        if verifiers.cpu.intel.is_some()
            || verifiers.cpu.amd.is_some()
            || verifiers.nvidia.is_some()
        {
            return Err(invalid_collateral("collateral"));
        }
        if c.compose_manager.is_some() && manager_report.is_none() {
            return Err(invalid_collateral(
                "attestation.compose_manager_attestation",
            ));
        }
        local_cpu = LocalQuoteVerifier(&c.cpu);
        local_gpu = LocalGpuVerifier(c.gpu.as_ref());
        local_manager = c.compose_manager.as_ref().map(LocalQuoteVerifier);
        (
            crate::CpuVerifiers {
                intel: Some(&local_cpu as &dyn crate::IntelCpuVerifier),
                amd: Some(&local_cpu as &dyn crate::AmdCpuVerifier),
            },
            Some(&local_gpu as &dyn NvidiaGpuVerifier),
            local_manager
                .as_ref()
                .map(|v| v as &dyn crate::IntelCpuVerifier),
        )
    } else {
        let mut cpu = verifiers.cpu;
        if cpu.intel.is_none() && manager_report.is_some() {
            // Share one verifier across the model and its independent Manager quote.
            default_intel = crate::DefaultIntelCpuVerifier::default();
            cpu.intel = Some(&default_intel);
        }
        (cpu, verifiers.nvidia, cpu.intel)
    };
    let common_policy = policy.map(|policy| AttestationPolicy {
        accepted_tcb_statuses: policy.accepted_tcb_statuses.clone(),
    });
    let model = &attestation.evidence;
    verify_reported_nonce(&model.nonce, &client_binding.nonce, "attestation_nonce")?;
    let signer = validate_signing_identity(&model.signer)?;
    let hardware = verify_model_hardware(attestation, common_policy.as_ref(), cpu).await?;
    let (verified_key, model_key_id) =
        verify_model_binding(attestation, client_binding, &signer, &hardware.report_data)?;
    let manager = if let Some((manager, verifier)) = manager_report.zip(manager_verifier) {
        Some(
            verify_compose_manager_attestation(
                manager,
                &model.app_compose,
                &hardware,
                &client_binding.nonce,
                common_policy.as_ref(),
                Some(verifier),
            )
            .await?,
        )
    } else {
        None
    };
    let deployment = crate::MeasuredDeployment {
        compose_manager: manager,
        app_compose: model.app_compose.clone(),
        runtime_measurements: hardware.measurements,
    };
    check_legacy_deployment(&deployment, verifiers.legacy_deployment).await?;
    let evidence = VerifiedAttestationEvidence {
        signer,
        boot_measurements: hardware.boot_measurements,
        tcb_status: hardware.tcb_status,
        advisory_ids: hardware.advisory_ids,
        deployment,
    };
    let gpu_evidence = verify_gpu_evidence(
        attestation.nvidia_payload.as_deref(),
        &client_binding.nonce,
        policy
            .map(|policy| policy.gpu_evidence)
            .unwrap_or(GpuEvidenceRequirement::IfPresent),
        gpu,
    )
    .await?;
    Ok(VerifiedModelAttestation {
        report: std::sync::Arc::new(attestation.clone()),
        signing_public_key: verified_key,
        model_key_id,
        evidence,
        gpu_evidence,
    })
}

fn verify_model_binding(
    attestation: &ModelAttestation,
    client_binding: &ModelClientBinding,
    signer: &crate::SigningIdentity,
    report_data: &[u8],
) -> Result<(Option<String>, Option<String>), VerificationError> {
    verify_report_data_claim(attestation.reported_quote_data.as_deref(), report_data)?;
    let verified_key = verify_signing_public_key(attestation)?;
    if client_binding.key_mode == Some(crate::ModelKeyMode::Ephemeral) {
        let name = client_binding
            .model_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(model_key_mismatch)?;
        let algo = client_binding
            .signing_algo
            .unwrap_or(crate::SigningAlgo::Ed25519);
        if attestation.key_mode.as_deref() != Some("ephemeral")
            || attestation.model_name.as_deref() != Some(name)
            || signer.signing_algo != algo
        {
            return Err(model_key_mismatch());
        }
        if let Some(profile) = algo.pq_profile() {
            let pin = super::pq_model::verify_model_keys(
                profile,
                attestation,
                name,
                &client_binding.nonce,
                report_data,
            )?;
            return Ok((verified_key, Some(pin)));
        }
        verify_ephemeral_model_binding(
            report_data,
            &client_binding.nonce,
            verified_key.as_deref().ok_or_else(model_key_mismatch)?,
            name,
            algo,
        )?;
    } else {
        if attestation.key_mode.is_some()
            || signer.signing_algo.pq_profile().is_some()
            || client_binding
                .signing_algo
                .and_then(crate::SigningAlgo::pq_profile)
                .is_some()
        {
            return Err(model_key_mismatch());
        }
        verify_report_data_binding(report_data, &client_binding.nonce, &signer.signing_address)?;
    }
    Ok((verified_key, None))
}

async fn verify_gpu_evidence(
    payload: Option<&str>,
    nonce: &str,
    requirement: GpuEvidenceRequirement,
    verifier: Option<&dyn NvidiaGpuVerifier>,
) -> Result<GpuEvidenceStatus, VerificationError> {
    let Some(payload) = payload else {
        return match requirement {
            GpuEvidenceRequirement::IfPresent => Ok(GpuEvidenceStatus::NotProvided),
            GpuEvidenceRequirement::Required => Err(VerificationError::GpuEvidenceRequired),
        };
    };
    nvidia::verify_payload_nonce(payload, nonce)?;
    match verifier {
        Some(verifier) => verifier.verify(payload).await?,
        None => DefaultNvidiaGpuVerifier::default().verify(payload).await?,
    }
    Ok(GpuEvidenceStatus::Verified)
}

fn verify_signing_public_key(
    attestation: &ModelAttestation,
) -> Result<Option<String>, VerificationError> {
    use crate::{utils::decode_hex, SigningAlgo};
    use sha3::Digest;
    let Some(key) = &attestation.signing_public_key else {
        return Ok(None);
    };
    let mut key = crate::utils::input_hex(key, "attestation.signing_public_key")?;
    let signer = &attestation.evidence.signer;
    let address = decode_hex(&signer.signing_address).map_err(|_| model_key_mismatch())?;
    let matches = match signer.signing_algo {
        SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => sha2::Sha512::digest(&key)[..] == address,
        SigningAlgo::Ed25519 => key.len() == 32 && key == address,
        SigningAlgo::Ecdsa => {
            if key.len() == 65 && key[0] == 4 {
                key.remove(0);
            }
            let mut encoded = vec![4];
            encoded.extend_from_slice(&key);
            key.len() == 64
                && k256::PublicKey::from_sec1_bytes(&encoded).is_ok()
                && sha3::Keccak256::digest(&key)[12..] == address
        }
    };
    if !matches {
        return Err(model_key_mismatch());
    }
    Ok(Some(hex::encode(key)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GpuCollateral;

    #[tokio::test]
    async fn required_gpu_evidence_accepts_matching_collateral_and_rejects_swaps() {
        let nonce = "11".repeat(32);
        let payload = |id| serde_json::json!({"nonce": nonce, "evidence": id}).to_string();
        let (attestation_jwt, trusted_jwks) = nvidia::tests::signed_verdict();
        let collateral = GpuCollateral::Nvidia {
            request_payload: payload("a"),
            attestation_jwt,
            trusted_jwks,
        };
        let verifier = LocalGpuVerifier(Some(&collateral));
        let verified = verify_gpu_evidence(
            Some(&payload("a")),
            &nonce,
            GpuEvidenceRequirement::Required,
            Some(&verifier),
        )
        .await
        .unwrap();
        assert_eq!(verified, GpuEvidenceStatus::Verified);
        assert_eq!(
            verifier.verify(&payload("b")).await.unwrap_err().code(),
            "input.invalid"
        );
    }
}
