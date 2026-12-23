//! Hardware verifier contracts and vendor implementations.
pub(crate) mod amd;
mod certificate;
pub(crate) mod dstack;
pub(crate) mod intel;
pub(crate) mod nvidia;
pub(crate) mod snp;
mod verified_cache;

pub use amd::{DefaultAmdCpuVerifier, DEFAULT_AMD_KDS_URL};
pub use intel::{
    parse_intel_collateral_params, verify_tdx_quote, DefaultIntelCpuVerifier,
    IntelCollateralParams, IntelPcsResponse, IntelTdxCollateral, DEFAULT_INTEL_PCCS_URL,
};
pub use nvidia::{DefaultNvidiaGpuVerifier, DEFAULT_NVIDIA_JWKS_URL, DEFAULT_NVIDIA_NRAS_URL};
pub use snp::{
    Claims as SnpReportVerificationResult, CollateralPaths as AmdSnpCollateralParams,
    SnpReportEvidence,
};

use crate::VerificationError;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// CPU TCB status. On AMD, `UpToDate` means the verifier's firmware baseline was met.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TcbStatus {
    #[serde(rename = "UpToDate")]
    UpToDate,
    #[serde(rename = "SWHardeningNeeded")]
    SwHardeningNeeded,
    #[serde(rename = "ConfigurationNeeded")]
    ConfigurationNeeded,
    #[serde(rename = "ConfigurationAndSWHardeningNeeded")]
    ConfigurationAndSwHardeningNeeded,
    #[serde(rename = "OutOfDate")]
    OutOfDate,
    #[serde(rename = "OutOfDateConfigurationNeeded")]
    OutOfDateConfigurationNeeded,
    #[serde(rename = "TDRelaunchAdvised")]
    TdRelaunchAdvised,
    #[serde(rename = "TDRelaunchAdvisedConfigurationNeeded")]
    TdRelaunchAdvisedConfigurationNeeded,
    #[serde(rename = "Revoked")]
    Revoked,
    #[serde(rename = "Unknown")]
    Unknown,
}

/// TDX measurements of the initial trust domain and its boot sequence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TdxBootMeasurements {
    pub mr_td: [u8; 48],
    pub rt_mr0: [u8; 48],
    pub rt_mr1: [u8; 48],
    pub rt_mr2: [u8; 48],
}

/// Facts returned by a TDX quote verifier before SDK policy and binding checks.
#[derive(Clone, Debug)]
pub struct TdxQuoteVerificationResult {
    pub boot_measurements: TdxBootMeasurements,
    pub tcb_status: TcbStatus,
    pub advisory_ids: Vec<String>,
    pub debug_enabled: bool,
    pub report_data: Vec<u8>,
    pub mr_config_id: Vec<u8>,
    pub rt_mr3: Vec<u8>,
}

/// A caller-supplied Intel TDX quote verifier. The SDK's default verifier uses
/// Intel DCAP through PCCS, but tests and specialized deployments can supply
/// their own implementation.
#[async_trait]
pub trait IntelCpuVerifier: Send + Sync {
    async fn verify(
        &self,
        intel_quote: &str,
    ) -> Result<TdxQuoteVerificationResult, VerificationError>;
}

/// Verify an AMD SEV-SNP report, including its signature, certificate chain,
/// revocation status, guest policy and firmware baseline. Success counts as
/// [`TcbStatus::UpToDate`]. Return only authenticated report fields. The SDK
/// checks dstack deployment measurements and client bindings separately.
#[async_trait]
pub trait AmdCpuVerifier: Send + Sync {
    async fn verify(
        &self,
        evidence: &crate::SnpReportEvidence,
    ) -> Result<crate::SnpReportVerificationResult, VerificationError>;
}

/// A caller-supplied NVIDIA evidence verifier. The default implementation
/// delegates to NRAS over HTTPS.
#[async_trait]
pub trait NvidiaGpuVerifier: Send + Sync {
    async fn verify(&self, payload: &str) -> Result<(), VerificationError>;
}
