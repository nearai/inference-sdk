//! Collect vendor materials without authenticating the deployment.
use super::bindings::verify_reported_nonce;
use super::dstack::prepare_model;
use crate::hardware::{dstack::Prepared, intel, nvidia};
use crate::{
    CpuCollateral, DefaultAmdCpuVerifier, DefaultNvidiaGpuVerifier, GatewayAttestation,
    GatewayClientBinding, GatewayCollateral, ModelAttestation, ModelClientBinding, ModelCollateral,
    VerificationError, DEFAULT_AMD_KDS_URL, DEFAULT_INTEL_PCCS_URL, DEFAULT_NVIDIA_JWKS_URL,
    DEFAULT_NVIDIA_NRAS_URL,
};

/// Optional vendor overrides. Cloud credentials are never needed to fetch these materials.
#[derive(Clone, Debug, Default)]
pub struct HardwareSources {
    /// Base URL for Intel PCS or a compatible proxy.
    pub pccs_url: Option<String>,
    /// Base URL for AMD KDS or a compatible proxy.
    pub kds_url: Option<String>,
    /// Complete URL for the NVIDIA attestation request.
    pub nras_url: Option<String>,
    /// Complete URL of an independently trusted NVIDIA key source.
    pub jwks_url: Option<String>,
}

impl HardwareSources {
    async fn intel(&self, encoded: &str) -> Result<CpuCollateral, VerificationError> {
        let url = self.pccs_url.as_deref().unwrap_or(DEFAULT_INTEL_PCCS_URL);
        crate::utils::validate_verifier_url(url, "pccs_url", false)?;
        let (_, quote) = intel::parse_quote(encoded)?;
        let (raw, _) = intel::download_collateral(url, &quote).await?;
        Ok(CpuCollateral::Intel(raw))
    }
}

/// Fetch Intel TDX materials for a Gateway report using only `sources.pccs_url`.
/// Authenticate the report separately with [`crate::verify_gateway_attestation`].
pub async fn fetch_gateway_collateral(
    attestation: &GatewayAttestation,
    binding: &GatewayClientBinding,
    sources: &HardwareSources,
) -> Result<GatewayCollateral, VerificationError> {
    verify_reported_nonce(
        &attestation.evidence.nonce,
        &binding.nonce,
        "attestation_nonce",
    )?;
    Ok(GatewayCollateral {
        cpu: sources.intel(&attestation.evidence.intel_quote).await?,
    })
}

/// Fetch the hardware materials for one model, including its Manager and GPU if present.
/// Authenticate the report separately with [`crate::verify_model_attestation`].
pub async fn fetch_model_collateral(
    attestation: &ModelAttestation,
    binding: &ModelClientBinding,
    sources: &HardwareSources,
) -> Result<ModelCollateral, VerificationError> {
    let manager = attestation.compose_manager_attestation.as_ref();
    let payload = attestation.nvidia_payload.as_deref();
    // Validate all challenges before any vendor sees a request.
    verify_reported_nonce(
        &attestation.evidence.nonce,
        &binding.nonce,
        "attestation_nonce",
    )?;
    if let Some(report) = manager {
        verify_reported_nonce(&report.nonce, &binding.nonce, "compose_manager_attestation")?;
    }
    if let Some(payload) = payload {
        nvidia::verify_payload_nonce(payload, &binding.nonce)?;
    }
    let prepared = prepare_model(attestation)?;
    let cpu = async {
        match prepared {
            Some((_, Prepared::SevSnp(report))) => {
                let url = sources.kds_url.as_deref().unwrap_or(DEFAULT_AMD_KDS_URL);
                let raw = DefaultAmdCpuVerifier::new(url).collateral(&report).await?;
                Ok(CpuCollateral::Amd(raw))
            }
            Some((_, Prepared::Tdx { quote })) => sources.intel(&quote).await,
            None => sources.intel(&attestation.evidence.intel_quote).await,
        }
    };
    let compose_manager = async {
        match manager {
            Some(report) => sources.intel(&report.intel_quote).await.map(Some),
            None => Ok(None),
        }
    };
    let gpu = async {
        let Some(payload) = payload else {
            return Ok(None);
        };
        let nras = sources
            .nras_url
            .as_deref()
            .unwrap_or(DEFAULT_NVIDIA_NRAS_URL);
        let jwks = sources
            .jwks_url
            .as_deref()
            .unwrap_or(DEFAULT_NVIDIA_JWKS_URL);
        DefaultNvidiaGpuVerifier::new(nras)
            .with_jwks_url(jwks)
            .collateral(payload)
            .await
            .map(Some)
    };
    let (cpu, compose_manager, gpu) = futures_util::try_join!(cpu, compose_manager, gpu)?;
    Ok(ModelCollateral {
        cpu,
        compose_manager,
        gpu,
    })
}
