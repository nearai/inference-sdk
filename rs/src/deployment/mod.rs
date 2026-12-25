//! Verified deployment evidence and selection of the model route.
mod models;
mod session;
mod verify;
use crate::{cloud_api::CloudApiClient, utils::errors::protocol, *};
pub(crate) use models::select_model_index;
use rand::Rng;
pub(crate) use session::{create_session, renew_gateway, Session};
use std::sync::Arc;
pub use verify::{verify_deployment, VerifyDeploymentOptions};

#[derive(Clone, Debug)]
pub struct AttestationVerificationResult {
    /// Model key selected from the verified reports for this deployment.
    pub model_key: Option<ModelKey>,
    /// Authenticated Gateway key configuration when OHTTP was requested.
    pub ohttp_key_config: Option<Vec<u8>>,
    pub golden_measurements: Option<GoldenMeasurementsResult>,
    pub gateway: VerifiedGatewayAttestation,
    pub models: Vec<VerifiedModelAttestation>,
    pub verified_at: u64,
}

/// Authenticated reports available to the caller when a later deployment check fails.
#[derive(Clone, Debug)]
pub struct DeploymentEvidence {
    pub gateway: VerifiedGatewayAttestation,
    pub models: Vec<VerifiedModelAttestation>,
    pub verified_at: u64,
}

impl DeploymentEvidence {
    pub(super) fn failure(self, error: impl Into<InferenceError>) -> InferenceError {
        InferenceError::DeploymentVerification {
            source: Box::new(error.into()),
            partial: Arc::new(self),
        }
    }
}

impl Session {
    pub(crate) async fn check_golden(
        &self,
        verifier: &dyn GoldenMeasurementsVerifier,
        options: GoldenVerificationOptions,
    ) -> Result<GoldenMeasurementsResult, VerificationError> {
        verify_golden_measurements_with_options(
            &self.gateway,
            self.visible_models(),
            Some(verifier),
            options,
        )
        .await
    }

    pub(crate) fn failure(&self, error: VerificationError) -> InferenceError {
        DeploymentEvidence {
            gateway: self.gateway.clone(),
            models: self.visible_models().to_vec(),
            verified_at: self.verified_at,
        }
        .failure(error)
    }
}
