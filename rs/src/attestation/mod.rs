//! Bind hardware evidence to the requested deployment, identity and nonce.
mod bindings;
mod collateral;
mod cpu;
mod dstack;
mod event_log;
mod evidence;
mod gateway;
mod manager;
mod model;
mod offline;
mod ohttp;
mod pq_gateway;
mod pq_model;
mod verifiers;

pub use collateral::{fetch_gateway_collateral, fetch_model_collateral, HardwareSources};
pub use dstack::{
    model_intel_quote, parse_model_collateral_params, parse_model_cpu_collateral_params,
    CpuCollateralParams, ModelCollateralParams,
};
pub use evidence::*;
pub use gateway::verify_gateway_attestation;
pub use manager::{
    ComposeManagerAction, ComposeManagerActionValue, ComposeManagerAttestation,
    VerifiedComposeManagerAttestation,
};
pub use model::verify_model_attestation;
pub use offline::{
    AmdSnpCollateral, CpuCollateral, GatewayCollateral, GpuCollateral, ModelCollateral,
};
pub use ohttp::{verify_ohttp_key_config, OhttpAttestation};
pub use verifiers::*;

/// Verification inputs for one Gateway report.
pub type GatewayAttestationOptions<'a> =
    AttestationOptions<'a, GatewayAttestationPolicy, GatewayCollateral>;

/// Verification inputs for one model report.
pub type ModelAttestationOptions<'a> =
    AttestationOptions<'a, ModelAttestationPolicy, ModelCollateral>;

/// Supply collateral for offline checks or pass the existing optional policy directly.
pub struct AttestationOptions<'a, P, C> {
    pub policy: Option<&'a P>,
    pub collateral: Option<&'a C>,
}

impl<'a, P, C> AttestationOptions<'a, P, C> {
    /// Use only the supplied materials for hardware verification.
    pub fn offline(collateral: &'a C) -> Self {
        Self {
            policy: None,
            collateral: Some(collateral),
        }
    }

    /// Apply a policy in addition to the standard binding checks.
    pub fn with_policy(mut self, policy: &'a P) -> Self {
        self.policy = Some(policy);
        self
    }
}

impl<P, C> Default for AttestationOptions<'_, P, C> {
    fn default() -> Self {
        None.into()
    }
}

impl<'a, P, C> From<Option<&'a P>> for AttestationOptions<'a, P, C> {
    fn from(policy: Option<&'a P>) -> Self {
        Self {
            policy,
            collateral: None,
        }
    }
}
