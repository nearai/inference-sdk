use crate::{
    AmdCpuVerifier, IntelCpuVerifier, MeasuredDeployment, NvidiaGpuVerifier, TcbStatus,
    VerificationError,
};
use async_trait::async_trait;
use std::sync::Arc;

/// A caller-owned deployment verifier that receives authenticated CPU measurements.
#[async_trait]
pub trait DeploymentVerifier: Send + Sync {
    async fn verify(&self, deployment: &MeasuredDeployment) -> Result<(), VerificationError>;
}

/// TCB policy for a Gateway attestation.
#[derive(Clone, Debug, Default)]
pub struct GatewayAttestationPolicy {
    /// Defaults to `UpToDate`, `OutOfDate`, and `TDRelaunchAdvised` when omitted.
    pub accepted_tcb_statuses: Option<Vec<TcbStatus>>,
}

#[deprecated(note = "use GatewayAttestationPolicy")]
pub type AttestationPolicy = GatewayAttestationPolicy;

/// Model-specific policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum GpuEvidenceRequirement {
    /// Verify a supplied payload; accept a report that does not provide one.
    #[default]
    IfPresent,
    /// Reject reports that do not provide GPU evidence.
    Required,
}

#[derive(Clone, Debug, Default)]
pub struct ModelAttestationPolicy {
    pub accepted_tcb_statuses: Option<Vec<TcbStatus>>,
    pub gpu_evidence: GpuEvidenceRequirement,
}

/// CPU verifiers by hardware vendor. Standalone calls borrow verifier instances
/// and inference clients share them through `Arc`. Unset slots use SDK defaults.
#[derive(Clone, Copy)]
pub struct CpuVerifiers<I = Arc<dyn IntelCpuVerifier>, A = Arc<dyn AmdCpuVerifier>> {
    pub intel: Option<I>,
    pub amd: Option<A>,
}

impl<I, A> Default for CpuVerifiers<I, A> {
    fn default() -> Self {
        Self {
            intel: None,
            amd: None,
        }
    }
}

/// GPU verifiers by hardware vendor. Unset slots use SDK defaults.
#[derive(Clone, Copy)]
pub struct GpuVerifiers<N = Arc<dyn NvidiaGpuVerifier>> {
    pub nvidia: Option<N>,
}

impl<N> Default for GpuVerifiers<N> {
    fn default() -> Self {
        Self { nvidia: None }
    }
}

/// Optional verifier implementations used by a Gateway verification call.
/// Gateway reports currently use Intel TDX.
#[derive(Clone, Copy, Default)]
pub struct GatewayAttestationVerifiers<'a> {
    pub cpu: CpuVerifiers<&'a dyn IntelCpuVerifier, &'a dyn AmdCpuVerifier>,
    #[deprecated(
        note = "use GatewayVerificationPolicy.deployment in verify_deployment or check the returned deployment"
    )]
    pub deployment: Option<&'a dyn DeploymentVerifier>,
    #[deprecated(note = "use cpu.intel")]
    pub tdx_quote: Option<&'a dyn IntelCpuVerifier>,
}

#[deprecated(note = "use GatewayAttestationVerifiers")]
pub type AttestationVerifiers<'a> = GatewayAttestationVerifiers<'a>;

/// Optional verifier implementations used by a model verification call.
#[derive(Clone, Copy, Default)]
pub struct ModelAttestationVerifiers<'a> {
    pub cpu: CpuVerifiers<&'a dyn IntelCpuVerifier, &'a dyn AmdCpuVerifier>,
    pub gpu: GpuVerifiers<&'a dyn NvidiaGpuVerifier>,
    #[deprecated(
        note = "use ModelVerificationPolicy.deployment in verify_deployment or check the returned deployment"
    )]
    pub deployment: Option<&'a dyn DeploymentVerifier>,
    #[deprecated(note = "use cpu.intel")]
    pub tdx_quote: Option<&'a dyn IntelCpuVerifier>,
    #[deprecated(note = "use gpu.nvidia")]
    pub gpu_evidence: Option<&'a dyn NvidiaGpuVerifier>,
}

/// Normalize legacy fields once, keeping single-report callbacks distinct from deployment policy.
pub(super) struct ResolvedVerifiers<'a> {
    pub cpu: CpuVerifiers<&'a dyn IntelCpuVerifier, &'a dyn AmdCpuVerifier>,
    pub nvidia: Option<&'a dyn NvidiaGpuVerifier>,
    pub legacy_deployment: Option<&'a dyn DeploymentVerifier>,
}

impl<'a> GatewayAttestationVerifiers<'a> {
    #[allow(deprecated)]
    pub(super) fn resolved(mut self) -> ResolvedVerifiers<'a> {
        self.cpu.intel = self.cpu.intel.or(self.tdx_quote);
        ResolvedVerifiers {
            cpu: self.cpu,
            nvidia: None,
            legacy_deployment: self.deployment,
        }
    }
}

impl<'a> ModelAttestationVerifiers<'a> {
    #[allow(deprecated)]
    pub(super) fn resolved(mut self) -> ResolvedVerifiers<'a> {
        self.cpu.intel = self.cpu.intel.or(self.tdx_quote);
        ResolvedVerifiers {
            cpu: self.cpu,
            nvidia: self.gpu.nvidia.or(self.gpu_evidence),
            legacy_deployment: self.deployment,
        }
    }
}

pub(super) async fn check_legacy_deployment(
    deployment: &MeasuredDeployment,
    verifier: Option<&dyn DeploymentVerifier>,
) -> Result<(), VerificationError> {
    if let Some(verifier) = verifier {
        verifier
            .verify(deployment)
            .await
            .map_err(VerificationError::deployment_rejected)?;
    }
    Ok(())
}
