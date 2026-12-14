//! Caller-owned materials for network-free attestation verification.
use crate::{
    AttestationPolicy, AttestationVerifiers, GatewayAttestation, GatewayClientBinding,
    GpuEvidenceVerifier, IntelTdxCollateral, ModelAttestation, ModelAttestationPolicy,
    ModelAttestationVerifiers, ModelClientBinding, TdxQuoteVerificationResult, TdxQuoteVerifier,
    VerificationError, VerifiedGatewayAttestation, VerifiedModelAttestation,
};
use async_trait::async_trait;

#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum CpuVerificationMaterials {
    Intel(IntelTdxCollateral),
}

#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum GpuVerificationMaterials {
    Nvidia {
        /// Exact request body sent to NRAS for this JWT.
        request_payload: String,
        attestation_jwt: String,
        /// Public JWKS obtained from a trusted NVIDIA key source.
        trusted_jwks: serde_json::Value,
    },
}

#[derive(Clone, Debug)]
pub struct GatewayVerificationMaterials {
    pub cpu: CpuVerificationMaterials,
}

#[derive(Clone, Debug)]
pub struct ModelVerificationMaterials {
    pub cpu: CpuVerificationMaterials,
    pub gpu: Option<GpuVerificationMaterials>,
    /// Verify the independent manager quote only when its materials are supplied.
    pub compose_manager: Option<CpuVerificationMaterials>,
}

fn invalid(field: &str, reason: &str) -> VerificationError {
    VerificationError::InvalidInput {
        field: field.into(),
        reason: reason.into(),
    }
}

struct LocalQuoteVerifier<'a>(&'a CpuVerificationMaterials);

#[async_trait]
impl TdxQuoteVerifier for LocalQuoteVerifier<'_> {
    async fn verify(&self, quote: &str) -> Result<TdxQuoteVerificationResult, VerificationError> {
        let CpuVerificationMaterials::Intel(raw) = self.0;
        let (bytes, parsed) = crate::quote::parse_quote(quote)?;
        let collateral = raw
            .dcap(&parsed)
            .map_err(|e| invalid("materials.collateral", &e.to_string()))?;
        crate::quote::verify_with_collateral(&bytes, &collateral)
    }
}

struct LocalGpuVerifier<'a> {
    materials: Option<&'a GpuVerificationMaterials>,
    nonce: &'a str,
}

#[async_trait]
impl GpuEvidenceVerifier for LocalGpuVerifier<'_> {
    async fn verify(&self, payload: &str) -> Result<(), VerificationError> {
        let Some(GpuVerificationMaterials::Nvidia {
            request_payload,
            attestation_jwt,
            trusted_jwks,
        }) = self.materials
        else {
            return Err(invalid(
                "materials.gpu",
                "missing NVIDIA verification materials",
            ));
        };
        if request_payload != payload {
            return Err(invalid(
                "materials.gpu",
                "mismatched NVIDIA request payload",
            ));
        }
        let jwks = serde_json::from_value(trusted_jwks.clone()).map_err(|_| {
            VerificationError::NrasResponseInvalid {
                reason: "invalid_jwks",
            }
        })?;
        crate::nvidia::verify_nras_jwt(
            attestation_jwt,
            &jwks,
            &crate::util::require_hex_length(self.nonce, 32)
                .map_err(|_| invalid("nonce", "expected 32 bytes"))?,
        )
    }
}

/// Verify one model report with caller-supplied materials and no network access.
pub async fn verify_model_attestation_local(
    attestation: &ModelAttestation,
    client_binding: &ModelClientBinding,
    materials: &ModelVerificationMaterials,
    policy: Option<&ModelAttestationPolicy>,
) -> Result<VerifiedModelAttestation, VerificationError> {
    if materials.compose_manager.is_some() && attestation.compose_manager_attestation.is_none() {
        return Err(invalid(
            "materials.compose_manager",
            "missing Compose Manager report",
        ));
    }
    let manager = materials.compose_manager.as_ref().map(LocalQuoteVerifier);
    let mut result = crate::model::verify_model(
        attestation,
        client_binding,
        policy,
        ModelAttestationVerifiers {
            tdx_quote: Some(&LocalQuoteVerifier(&materials.cpu)),
            gpu_evidence: Some(&LocalGpuVerifier {
                materials: materials.gpu.as_ref(),
                nonce: &client_binding.nonce,
            }),
            deployment: None,
        },
        None,
        None,
        manager
            .as_ref()
            .map(|verifier| verifier as &dyn TdxQuoteVerifier),
    )
    .await?;
    if result.gpu_evidence == crate::GpuEvidenceStatus::Verified {
        result.gpu_evidence = crate::GpuEvidenceStatus::NonceOnly;
    }
    Ok(result)
}

/// Verify Gateway evidence with caller-supplied CPU materials without HTTP requests.
pub async fn verify_gateway_attestation_local(
    attestation: &GatewayAttestation,
    client_binding: &GatewayClientBinding,
    materials: &GatewayVerificationMaterials,
    policy: Option<&AttestationPolicy>,
) -> Result<VerifiedGatewayAttestation, VerificationError> {
    crate::verify_gateway_attestation(
        attestation,
        client_binding,
        policy,
        AttestationVerifiers {
            tdx_quote: Some(&LocalQuoteVerifier(&materials.cpu)),
            deployment: None,
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejects_swapped_gpu_materials_with_the_same_nonce() {
        let nonce = "11".repeat(32);
        let payload = |id| serde_json::json!({"nonce": nonce, "evidence": id}).to_string();
        let (attestation_jwt, trusted_jwks) = crate::nvidia::tests::signed_verdict();
        let materials = GpuVerificationMaterials::Nvidia {
            request_payload: payload("a"),
            attestation_jwt,
            trusted_jwks,
        };
        let verifier = LocalGpuVerifier {
            materials: Some(&materials),
            nonce: &nonce,
        };
        verifier.verify(&payload("a")).await.unwrap();
        assert_eq!(
            verifier.verify(&payload("b")).await.unwrap_err().code(),
            "input.invalid"
        );
    }
}
