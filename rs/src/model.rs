use crate::attestation::{verify_dstack_deployment, verify_dstack_quote};
use crate::bindings::{verify_report_data_binding, verify_reported_nonce};
use crate::deployment_verifier::run_deployment_verifier;
use crate::errors::VerificationError;
use crate::nvidia::NrasGpuEvidenceVerifier;
use crate::types::{
    AttestationPolicy, GpuEvidenceRequirement, GpuEvidenceStatus, GpuEvidenceVerifier,
    ModelAttestation, ModelAttestationPolicy, ModelAttestationVerifiers, ModelClientBinding,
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
    if verifiers.tdx_quote.is_some() || verifiers.gpu_evidence.is_some() {
        return Err(invalid("collateral", "conflicting quote or GPU verifier"));
    }
    if c.compose_manager.is_some() && attestation.compose_manager_attestation.is_none() {
        return Err(invalid(
            "attestation.compose_manager_attestation",
            "missing Compose Manager report",
        ));
    }
    let manager = c.compose_manager.as_ref().map(LocalQuoteVerifier);
    let mut result = verify_model(
        attestation,
        client_binding,
        policy,
        ModelAttestationVerifiers {
            tdx_quote: Some(&LocalQuoteVerifier(&c.cpu)),
            gpu_evidence: Some(&LocalGpuVerifier {
                collateral: c.gpu.as_ref(),
                nonce: &client_binding.nonce,
            }),
            deployment: verifiers.deployment,
        },
        None,
        None,
        manager.as_ref().map(|v| v as &dyn crate::TdxQuoteVerifier),
    )
    .await?;
    if result.gpu_evidence == GpuEvidenceStatus::Verified {
        result.gpu_evidence = GpuEvidenceStatus::NonceOnly;
    }
    Ok(result)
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
    let default = crate::DefaultTdxQuoteVerifier::default();
    let manager = verifiers.tdx_quote.unwrap_or(&default);
    verify_model(
        attestation,
        client_binding,
        policy,
        verifiers,
        fingerprint,
        ephemeral_model,
        Some(manager),
    )
    .await
}

async fn verify_model(
    attestation: &ModelAttestation,
    client_binding: &ModelClientBinding,
    policy: Option<&ModelAttestationPolicy>,
    verifiers: ModelAttestationVerifiers<'_>,
    fingerprint: Option<&str>,
    ephemeral_model: Option<(&str, crate::SigningAlgo)>,
    manager_verifier: Option<&dyn crate::TdxQuoteVerifier>,
) -> Result<VerifiedModelAttestation, VerificationError> {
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
    let verified_quote = verify_dstack_quote(
        &attestation.evidence,
        &client_binding.nonce,
        common_policy.as_ref(),
        verifiers.tdx_quote,
        attestation.reported_quote_data.as_deref(),
    )
    .await?;
    let verified_key = if let Some((model, algo)) = expected {
        if verified_quote.signer.signing_algo != algo {
            return Err(VerificationError::ReportDataMismatch {
                binding: "ephemeral_model",
            });
        }
        let key = verify_signing_public_key(attestation)?.ok_or(
            VerificationError::ReportDataMismatch {
                binding: "ephemeral_model",
            },
        )?;
        crate::bindings::verify_ephemeral_model_binding(
            &verified_quote.quote.report_data,
            &client_binding.nonce,
            &key,
            model,
            algo,
        )?;
        Some(key)
    } else {
        if let Some(fingerprint) = fingerprint {
            crate::bindings::verify_report_data_binding_with_tls_fingerprint(
                &verified_quote.quote.report_data,
                &client_binding.nonce,
                &verified_quote.signer.signing_address,
                fingerprint,
                fingerprint,
            )?;
        } else {
            verify_report_data_binding(
                &verified_quote.quote.report_data,
                &client_binding.nonce,
                &verified_quote.signer.signing_address,
            )?;
        }
        verify_signing_public_key(attestation)?
    };
    let manager = if let (Some(manager), Some(verifier)) =
        (&attestation.compose_manager_attestation, manager_verifier)
    {
        Some(
            crate::compose_manager::verify_compose_manager_attestation(
                manager,
                &attestation.evidence.app_compose,
                &client_binding.nonce,
                common_policy.as_ref(),
                Some(verifier),
            )
            .await?,
        )
    } else {
        None
    };
    let mut deployment = verify_dstack_deployment(&verified_quote)?;
    deployment.compose_manager = manager;
    let deployment_provenance = run_deployment_verifier(&deployment, verifiers.deployment).await?;
    let evidence = VerifiedAttestationEvidence {
        signer: verified_quote.signer,
        tcb_status: verified_quote.quote.tcb_status,
        advisory_ids: verified_quote.quote.advisory_ids,
        deployment,
        deployment_provenance,
    };
    let gpu_evidence = verify_gpu_evidence(
        attestation.nvidia_payload.as_deref(),
        &client_binding.nonce,
        policy
            .map(|policy| policy.gpu_evidence)
            .unwrap_or(GpuEvidenceRequirement::IfPresent),
        verifiers.gpu_evidence,
    )
    .await?;
    Ok(VerifiedModelAttestation {
        report: std::sync::Arc::new(attestation.clone()),
        signing_public_key: verified_key,
        evidence,
        gpu_evidence,
    })
}

async fn verify_gpu_evidence(
    payload: Option<&str>,
    nonce: &str,
    requirement: GpuEvidenceRequirement,
    verifier: Option<&dyn GpuEvidenceVerifier>,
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
        None => NrasGpuEvidenceVerifier::default().verify(payload).await?,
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
