//! Caller-owned collateral for network-free attestation verification.
use crate::{
    GpuEvidenceVerifier, IntelTdxCollateral, TdxQuoteVerificationResult, TdxQuoteVerifier,
    VerificationError,
};
use async_trait::async_trait;

/// Supply collateral for offline checks or pass the existing optional policy directly.
pub struct AttestationOptions<'a, P, C> {
    pub policy: Option<&'a P>,
    pub collateral: Option<&'a C>,
}

impl<'a, P, C> From<Option<&'a P>> for AttestationOptions<'a, P, C> {
    fn from(policy: Option<&'a P>) -> Self {
        Self {
            policy,
            collateral: None,
        }
    }
}

#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum CpuCollateral {
    Intel(IntelTdxCollateral),
    Amd(AmdSnpCollateral),
}

/// Raw KDS response bodies. Supply VCEK and chain only for reports without certificates.
#[derive(Clone, Debug)]
pub struct AmdSnpCollateral {
    pub crl: Vec<u8>,
    pub vcek: Option<Vec<u8>>,
    pub chain: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum GpuCollateral {
    Nvidia {
        /// Exact request body sent to NRAS for this JWT.
        request_payload: String,
        attestation_jwt: String,
        /// Public JWKS obtained from a trusted NVIDIA key source.
        trusted_jwks: serde_json::Value,
    },
}

#[derive(Clone, Debug)]
pub struct GatewayCollateral {
    pub cpu: CpuCollateral,
}

#[derive(Clone, Debug)]
pub struct ModelCollateral {
    pub cpu: CpuCollateral,
    pub gpu: Option<GpuCollateral>,
    /// Verify the independent manager quote only when its collateral is supplied.
    pub compose_manager: Option<CpuCollateral>,
}

pub(crate) fn invalid(field: &str, reason: &str) -> VerificationError {
    VerificationError::InvalidInput {
        field: field.into(),
        reason: reason.into(),
    }
}

pub(crate) struct LocalQuoteVerifier<'a>(pub(crate) &'a CpuCollateral);

#[async_trait]
impl TdxQuoteVerifier for LocalQuoteVerifier<'_> {
    async fn verify(&self, quote: &str) -> Result<TdxQuoteVerificationResult, VerificationError> {
        let CpuCollateral::Intel(raw) = self.0 else {
            return Err(invalid("collateral.cpu", "expected Intel TDX collateral"));
        };
        let (bytes, parsed) = crate::quote::parse_quote(quote)?;
        let collateral = raw
            .dcap(&parsed)
            .map_err(|e| invalid("collateral.cpu.collateral", &e.to_string()))?;
        crate::quote::verify_with_collateral(&bytes, &collateral)
    }
}

pub(crate) struct LocalGpuVerifier<'a> {
    pub(crate) collateral: Option<&'a GpuCollateral>,
    pub(crate) nonce: &'a str,
}

#[async_trait]
impl GpuEvidenceVerifier for LocalGpuVerifier<'_> {
    async fn verify(&self, payload: &str) -> Result<(), VerificationError> {
        let Some(GpuCollateral::Nvidia {
            request_payload,
            attestation_jwt,
            trusted_jwks,
        }) = self.collateral
        else {
            return Err(invalid(
                "collateral.gpu",
                "missing NVIDIA verification collateral",
            ));
        };
        if request_payload != payload {
            return Err(invalid(
                "collateral.gpu",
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
