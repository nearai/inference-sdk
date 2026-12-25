use crate::{client::Sessions, *};
use reqwest::header::HeaderMap;
use std::{sync::Arc, time::Duration};

/// Settings for a single deployment check without an inference request.
#[derive(Clone)]
pub struct VerifyDeploymentOptions {
    /// Optional authentication for model metadata and reports.
    pub api_key: Option<String>,
    pub base_url: String,
    pub headers: HeaderMap,
    pub max_retries: u32,
    /// Request and verify process-scoped model keys independently of inference encryption.
    pub model_key_mode: Option<ModelKeyMode>,
    /// Verify the Gateway's OHTTP key configuration.
    pub ohttp: bool,
    pub signing_algo: SigningAlgo,
    pub gateway_verification: GatewayVerificationOptions,
    pub model_verification: ModelVerificationOptions,
    pub golden_measurements: Option<Arc<dyn GoldenMeasurementsVerifier>>,
    pub force_refresh: bool,
}

impl Default for VerifyDeploymentOptions {
    fn default() -> Self {
        Self {
            api_key: None,
            base_url: DEFAULT_NEAR_AI_CLOUD_BASE_URL.into(),
            headers: HeaderMap::new(),
            max_retries: 0,
            model_key_mode: None,
            ohttp: false,
            signing_algo: SigningAlgo::Ed25519,
            gateway_verification: GatewayVerificationOptions::default(),
            model_verification: ModelVerificationOptions::default(),
            golden_measurements: None,
            force_refresh: false,
        }
    }
}

impl VerifyDeploymentOptions {
    pub fn new(api_key: impl Into<Option<String>>) -> Self {
        Self {
            api_key: api_key.into(),
            ..Self::default()
        }
    }

    #[allow(deprecated)]
    pub(crate) fn into_session_options(self) -> InferenceClientOptions {
        InferenceClientOptions {
            api_key: self.api_key,
            base_url: self.base_url,
            headers: self.headers,
            max_retries: self.max_retries,
            e2ee: false,
            e2ee_version: E2eeVersion::default(),
            model_key_mode: self.model_key_mode,
            ohttp: self.ohttp,
            signing_algo: self.signing_algo,
            gateway_verification: self.gateway_verification,
            model_verification: self.model_verification,
            golden_measurements: self.golden_measurements,
            attestation_cache_ttl: Duration::from_secs(3600),
            response_cache_ttl: Duration::from_secs(3600),
            deployment_policy: None,
        }
    }
}

/// Verify the Gateway and required model reports without sending a prompt.
/// Inspect [`InferenceError::partial_result`] for evidence authenticated before a later check failed.
pub async fn verify_deployment(
    model: &str,
    options: VerifyDeploymentOptions,
) -> Result<AttestationVerificationResult, InferenceError> {
    let check = VerifyOptions {
        force_refresh: options.force_refresh,
    };
    let config = options.into_session_options().resolve_for_deployment()?;
    Sessions::new(Arc::new(config))
        .verify_deployment(model, check)
        .await
}
