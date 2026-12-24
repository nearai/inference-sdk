use crate::bindings::{verify_report_data_binding, verify_reported_nonce};
use crate::deployment_verifier::run_deployment_verifier;
use crate::errors::VerificationError;
use crate::nvidia::DefaultNvidiaGpuVerifier;
use crate::types::{
    AttestationPolicy, GpuEvidenceRequirement, GpuEvidenceStatus, ModelAttestation,
    ModelAttestationPolicy, ModelAttestationVerifiers, ModelClientBinding, NvidiaGpuVerifier,
    VerifiedAttestationEvidence, VerifiedModelAttestation,
};
use serde_json::Value;

/// Verify model evidence returned through NEAR AI Cloud. A successful model
/// verification establishes the model signing identity and deployment
/// measurements, but not a client-to-model TLS connection: the client talks to
/// the Cloud Gateway rather than the upstream model CVM.
pub async fn verify_model_attestation<'a>(
    attestation: &ModelAttestation,
    client_binding: &ModelClientBinding,
    options: impl Into<crate::AttestationOptions<'a, ModelAttestationPolicy, crate::ModelCollateral>>,
    verifiers: ModelAttestationVerifiers<'_>,
) -> Result<VerifiedModelAttestation, VerificationError> {
    use crate::local_model::{invalid, LocalGpuVerifier, LocalQuoteVerifier};
    let crate::AttestationOptions { policy, collateral } = options.into();
    let Some(c) = collateral else {
        return verify_model_with_binding(
            attestation,
            client_binding,
            policy,
            verifiers,
            None,
            None,
        )
        .await;
    };
    let verifiers = verifiers.resolved();
    if verifiers.cpu.intel.is_some()
        || verifiers.cpu.amd.is_some()
        || verifiers.gpu.nvidia.is_some()
    {
        return Err(invalid("collateral", "conflicting CPU or GPU verifier"));
    }
    if c.compose_manager.is_some() && attestation.compose_manager_attestation.is_none() {
        return Err(invalid(
            "attestation.compose_manager_attestation",
            "missing Compose Manager report",
        ));
    }
    let cpu = LocalQuoteVerifier(&c.cpu);
    verify_model(
        attestation,
        client_binding,
        policy,
        ModelAttestationVerifiers {
            cpu: crate::CpuVerifiers {
                intel: Some(&cpu),
                amd: Some(&cpu),
            },
            gpu: crate::GpuVerifiers {
                nvidia: Some(&LocalGpuVerifier {
                    collateral: c.gpu.as_ref(),
                    nonce: &client_binding.nonce,
                }),
            },
            deployment: verifiers.deployment,
            ..Default::default()
        },
        None,
        None,
        Some(c),
    )
    .await
    .map(|(verified, _)| verified)
}

pub(crate) async fn verify_model_with_tls(
    attestation: &ModelAttestation,
    client_binding: &ModelClientBinding,
    policy: Option<&ModelAttestationPolicy>,
    verifiers: ModelAttestationVerifiers<'_>,
    fingerprint: Option<&str>,
) -> Result<VerifiedModelAttestation, VerificationError> {
    verify_model_with_binding(
        attestation,
        client_binding,
        policy,
        verifiers,
        fingerprint,
        None,
    )
    .await
}

pub(crate) async fn verify_model_with_binding(
    attestation: &ModelAttestation,
    client_binding: &ModelClientBinding,
    policy: Option<&ModelAttestationPolicy>,
    verifiers: ModelAttestationVerifiers<'_>,
    fingerprint: Option<&str>,
    ephemeral_model: Option<(&str, crate::SigningAlgo)>,
) -> Result<VerifiedModelAttestation, VerificationError> {
    verify_model(
        attestation,
        client_binding,
        policy,
        verifiers.resolved(),
        fingerprint,
        ephemeral_model,
        None,
    )
    .await
    .map(|(verified, _)| verified)
}

pub(crate) async fn verify_model(
    attestation: &ModelAttestation,
    client_binding: &ModelClientBinding,
    policy: Option<&ModelAttestationPolicy>,
    verifiers: ModelAttestationVerifiers<'_>,
    fingerprint: Option<&str>,
    ephemeral_model: Option<(&str, crate::SigningAlgo)>,
    local: Option<&crate::ModelCollateral>,
) -> Result<
    (
        VerifiedModelAttestation,
        Option<crate::pq::e2ee_v4::ModelKeys>,
    ),
    VerificationError,
> {
    let expected = if client_binding.key_mode == Some(crate::ModelKeyMode::Ephemeral) {
        Some((
            client_binding
                .model_name
                .as_deref()
                .ok_or(VerificationError::ReportDataMismatch {
                    binding: "ephemeral_model",
                })?,
            client_binding
                .signing_algo
                .ok_or(VerificationError::ReportDataMismatch {
                    binding: "ephemeral_model",
                })?,
        ))
    } else {
        ephemeral_model
    };
    if let Some((model, _)) = expected {
        if attestation.key_mode.as_deref() != Some("ephemeral")
            || attestation.model_name.as_deref() != Some(model)
        {
            return Err(VerificationError::ReportDataMismatch {
                binding: "ephemeral_model",
            });
        }
    } else if attestation.key_mode.is_some() {
        return Err(VerificationError::ReportDataMismatch {
            binding: "model_key_mode",
        });
    }
    let common_policy = policy.map(|policy| AttestationPolicy {
        accepted_tcb_statuses: policy.accepted_tcb_statuses.clone(),
    });
    let model = &attestation.evidence;
    verify_reported_nonce(&model.nonce, &client_binding.nonce, "attestation_nonce")?;
    let signer = crate::bindings::validate_signing_identity(&model.signer)?;
    let hardware = crate::model_hardware::verify_model_hardware(
        attestation,
        common_policy.as_ref(),
        verifiers.cpu,
    )
    .await?;
    crate::bindings::verify_report_data_claim(
        attestation.reported_quote_data.as_deref(),
        &hardware.report_data,
    )?;
    let mut model_keys = None;
    let verified_key = if let Some((model, algo)) = expected {
        if signer.signing_algo != algo {
            return Err(VerificationError::ReportDataMismatch {
                binding: "ephemeral_model",
            });
        }
        let key = verify_signing_public_key(attestation)?.ok_or(
            VerificationError::ReportDataMismatch {
                binding: "ephemeral_model",
            },
        )?;
        if let Some(profile) = algo.pq_profile() {
            let keys = profile.verify_model_keys(
                attestation,
                model,
                &client_binding.nonce,
                fingerprint,
                &hardware.report_data,
            )?;
            model_keys = Some(keys);
        } else {
            crate::bindings::verify_ephemeral_model_binding_with_tls(
                &hardware.report_data,
                &client_binding.nonce,
                &key,
                model,
                algo,
                fingerprint,
            )?;
        }
        Some(key)
    } else {
        if signer.signing_algo.pq_profile().is_some()
            || client_binding
                .signing_algo
                .is_some_and(|algo| algo.pq_profile().is_some())
        {
            return Err(VerificationError::ReportDataMismatch {
                binding: "ephemeral_model",
            });
        }
        if let Some(fingerprint) = fingerprint {
            crate::bindings::verify_report_data_binding_with_tls_fingerprint(
                &hardware.report_data,
                &client_binding.nonce,
                &signer.signing_address,
                fingerprint,
                fingerprint,
            )?;
        } else {
            verify_report_data_binding(
                &hardware.report_data,
                &client_binding.nonce,
                &signer.signing_address,
            )?;
        }
        verify_signing_public_key(attestation)?
    };
    let local_manager = local
        .and_then(|c| c.compose_manager.as_ref())
        .map(crate::local_model::LocalQuoteVerifier);
    let manager = if let Some(manager) = attestation
        .compose_manager_attestation
        .as_ref()
        .filter(|_| local.is_none() || local_manager.is_some())
    {
        let verifier = local_manager
            .as_ref()
            .map(|v| v as &dyn crate::IntelCpuVerifier)
            .or(verifiers.cpu.intel);
        Some(
            crate::compose_manager::verify_compose_manager_attestation(
                manager,
                &attestation.evidence.app_compose,
                &hardware,
                &client_binding.nonce,
                common_policy.as_ref(),
                verifier,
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
    let deployment_provenance = run_deployment_verifier(&deployment, verifiers.deployment).await?;
    let evidence = VerifiedAttestationEvidence {
        signer,
        boot_measurements: hardware.boot_measurements,
        tcb_status: hardware.tcb_status,
        advisory_ids: hardware.advisory_ids,
        deployment,
        deployment_provenance,
    };
    let gpu_evidence = verify_gpu_evidence(
        attestation.nvidia_payload.as_deref(),
        &client_binding.nonce,
        policy
            .map(|policy| policy.gpu_evidence)
            .unwrap_or(GpuEvidenceRequirement::IfPresent),
        verifiers.gpu.nvidia,
    )
    .await?;
    let verified = VerifiedModelAttestation {
        model_key_id: model_keys.as_ref().map(|keys| keys.pin()),
        report: std::sync::Arc::new(attestation.clone()),
        signing_public_key: verified_key,
        evidence,
        gpu_evidence,
    };

    Ok((verified, model_keys))
}

pub(crate) async fn verify_gpu_evidence(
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
    let parsed: Value =
        serde_json::from_str(payload).map_err(|_| VerificationError::GpuPayloadInvalid {
            reason: "invalid_json",
        })?;
    let reported_nonce = parsed
        .as_object()
        .and_then(|object| object.get("nonce"))
        .and_then(Value::as_str)
        .ok_or(VerificationError::GpuPayloadInvalid {
            reason: "nonce_missing",
        })?;
    verify_reported_nonce(reported_nonce, nonce, "nvidia_payload")?;

    match verifier {
        Some(verifier) => verifier.verify(payload).await?,
        None => DefaultNvidiaGpuVerifier::default().verify(payload).await?,
    }
    Ok(GpuEvidenceStatus::Verified)
}

fn verify_signing_public_key(
    attestation: &ModelAttestation,
) -> Result<Option<String>, VerificationError> {
    use crate::{errors::protocol, util::decode_hex, SigningAlgo};
    use sha3::Digest;
    let Some(key) = &attestation.signing_public_key else {
        return Ok(None);
    };
    let invalid = || {
        protocol(
            "binding.model_public_key_mismatch",
            "model key does not match the attested signer",
        )
    };
    let mut key = decode_hex(key).map_err(|_| invalid())?;
    let signer = &attestation.evidence.signer;
    let address = decode_hex(&signer.signing_address).map_err(|_| invalid())?;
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
        return Err(invalid());
    }
    Ok(Some(hex::encode(key)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{local_model::LocalGpuVerifier, GpuCollateral};

    #[tokio::test]
    async fn required_gpu_evidence_accepts_matching_collateral_and_rejects_swaps() {
        let nonce = "11".repeat(32);
        let payload = |id| serde_json::json!({"nonce": nonce, "evidence": id}).to_string();
        let (attestation_jwt, trusted_jwks) = crate::nvidia::tests::signed_verdict();
        let collateral = GpuCollateral::Nvidia {
            request_payload: payload("a"),
            attestation_jwt,
            trusted_jwks,
        };
        let verifier = LocalGpuVerifier {
            collateral: Some(&collateral),
            nonce: &nonce,
        };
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
