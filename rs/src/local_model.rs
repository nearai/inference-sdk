//! Caller-owned materials for network-free model verification.
use crate::{
    GpuEvidenceVerifier, IntelTdxCollateral, ModelAttestation, ModelAttestationPolicy,
    ModelAttestationVerifiers, ModelClientBinding, TdxQuoteVerificationResult, TdxQuoteVerifier,
    VerificationError, VerifiedModelAttestation,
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
        attestation_jwt: String,
        /// Public JWKS obtained from a trusted NVIDIA key source.
        trusted_jwks: serde_json::Value,
    },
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

#[async_trait]
impl TdxQuoteVerifier for CpuVerificationMaterials {
    async fn verify(&self, quote: &str) -> Result<TdxQuoteVerificationResult, VerificationError> {
        let Self::Intel(raw) = self;
        let collateral = raw
            .dcap()
            .map_err(|e| invalid("materials.collateral", &e.to_string()))?;
        let bytes = crate::util::decode_hex(quote).map_err(|_| {
            VerificationError::QuoteVerificationFailed {
                reason: "invalid_encoding",
            }
        })?;
        crate::quote::verify_with_collateral(&bytes, &collateral)
    }
}

struct LocalGpuVerifier<'a> {
    materials: Option<&'a GpuVerificationMaterials>,
    nonce: &'a str,
}

#[async_trait]
impl GpuEvidenceVerifier for LocalGpuVerifier<'_> {
    async fn verify(&self, _payload: &str) -> Result<(), VerificationError> {
        let Some(GpuVerificationMaterials::Nvidia {
            attestation_jwt,
            trusted_jwks,
        }) = self.materials
        else {
            return Err(invalid(
                "materials.gpu",
                "missing NVIDIA verification materials",
            ));
        };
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
    crate::model::verify_model(
        attestation,
        client_binding,
        policy,
        ModelAttestationVerifiers {
            tdx_quote: Some(&materials.cpu),
            gpu_evidence: Some(&LocalGpuVerifier {
                materials: materials.gpu.as_ref(),
                nonce: &client_binding.nonce,
            }),
            deployment: None,
        },
        None,
        None,
        materials
            .compose_manager
            .as_ref()
            .map(|cpu| cpu as &dyn TdxQuoteVerifier),
    )
    .await
}
