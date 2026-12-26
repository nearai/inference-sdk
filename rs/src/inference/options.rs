use super::*;
#[derive(Clone)]
pub struct GatewayVerificationOptions {
    pub include_spki_fingerprint: bool,
    pub policy: Option<GatewayVerificationPolicy>,
    pub cpu: CpuVerifiers,
    #[deprecated(note = "use cpu.intel")]
    pub tdx_quote: Option<Arc<dyn IntelCpuVerifier>>,
    #[deprecated(note = "use policy.deployment")]
    pub deployment: Option<Arc<dyn DeploymentVerifier>>,
}
impl Default for GatewayVerificationOptions {
    #[allow(deprecated)]
    fn default() -> Self {
        Self {
            include_spki_fingerprint: true,
            policy: None,
            cpu: CpuVerifiers::default(),
            tdx_quote: None,
            deployment: None,
        }
    }
}
#[derive(Clone, Default)]
pub struct ModelVerificationOptions {
    pub policy: Option<ModelVerificationPolicy>,
    pub cpu: CpuVerifiers,
    pub gpu: GpuVerifiers,
    #[deprecated(note = "use cpu.intel")]
    pub tdx_quote: Option<Arc<dyn IntelCpuVerifier>>,
    #[deprecated(note = "use gpu.nvidia")]
    pub gpu_evidence: Option<Arc<dyn NvidiaGpuVerifier>>,
    #[deprecated(note = "use policy.deployment")]
    pub deployment: Option<Arc<dyn DeploymentVerifier>>,
}

impl CpuVerifiers {
    fn as_refs(&self) -> CpuVerifiers<&dyn IntelCpuVerifier, &dyn AmdCpuVerifier> {
        CpuVerifiers {
            intel: self.intel.as_deref(),
            amd: self.amd.as_deref(),
        }
    }
}

impl GatewayVerificationOptions {
    #[allow(deprecated)]
    pub(crate) fn verifiers(&self) -> GatewayAttestationVerifiers<'_> {
        GatewayAttestationVerifiers {
            cpu: self.cpu.as_refs(),
            tdx_quote: None,
            deployment: self.deployment.as_deref(),
        }
    }
}

impl ModelVerificationOptions {
    #[allow(deprecated)]
    pub(crate) fn verifiers(&self) -> ModelAttestationVerifiers<'_> {
        ModelAttestationVerifiers {
            cpu: self.cpu.as_refs(),
            gpu: GpuVerifiers {
                nvidia: self.gpu.nvidia.as_deref(),
            },
            deployment: self.deployment.as_deref(),
            tdx_quote: None,
            gpu_evidence: None,
        }
    }
}

#[async_trait::async_trait]
pub trait DeploymentPolicy: Send + Sync {
    async fn verify(
        &self,
        model: &str,
        deployment: &MeasuredDeployment,
    ) -> Result<(), VerificationError>;
}
#[derive(Clone)]
pub struct InferenceClientOptions {
    /// Check the Gateway and all classical model reports or the selected ML-DSA model.
    pub golden_measurements: Option<Arc<dyn GoldenMeasurementsVerifier>>,
    pub api_key: Option<String>,
    pub base_url: String,
    pub headers: HeaderMap,
    /// Maximum extra attempts per Cloud API request. Defaults to zero.
    pub max_retries: u32,
    pub e2ee: bool,
    pub e2ee_version: E2eeVersion,
    /// Select process-scoped model keys for model E2EE v4 through the Gateway.
    pub model_key_mode: Option<crate::ModelKeyMode>,
    pub ohttp: bool,
    pub signing_algo: SigningAlgo,
    pub attestation_cache_ttl: Duration,
    pub response_cache_ttl: Duration,
    pub gateway_verification: GatewayVerificationOptions,
    pub model_verification: ModelVerificationOptions,
    #[deprecated(note = "use model_verification.policy.deployment")]
    pub deployment_policy: Option<Arc<dyn DeploymentPolicy>>,
}
impl InferenceClientOptions {
    pub(crate) fn resolve(mut self) -> Result<Self, InferenceError> {
        if self.e2ee && self.signing_algo.pq_profile().is_some() {
            self.model_key_mode.get_or_insert(ModelKeyMode::Ephemeral);
        }
        validate_key_mode(self.e2ee, self.e2ee_version, self.model_key_mode)?;
        self.resolve_for_deployment()
    }

    pub(crate) fn resolve_for_deployment(mut self) -> Result<Self, InferenceError> {
        self.base_url = crate::cloud_api::parse_base_url(&self.base_url)?.to_string();
        if self.ohttp && self.signing_algo != SigningAlgo::Ed25519 {
            return Err(invalid_api_input(
                "signing_algo",
                "unsupported_value",
                Some("ed25519 when OHTTP is enabled".into()),
                Some(self.signing_algo.to_string()),
            )
            .into());
        }
        if self.signing_algo.pq_profile().is_some() {
            if self.e2ee_version != E2eeVersion::V4
                || self.model_key_mode == Some(ModelKeyMode::Standard)
            {
                return Err(input(
                    "signing_algo",
                    "ML-DSA supports only ephemeral v4 model keys",
                )
                .into());
            }
            if !self.uses_ephemeral_model_key() && self.requires_model() {
                return Err(protocol(
                    "policy.model_attestation_required",
                    "plaintext ML-DSA verifies the Gateway only",
                )
                .into());
            }
        }
        self.resolve_verifiers();
        apply_auth(&mut self.headers, self.api_key.as_deref())?;
        Ok(self)
    }

    pub(crate) fn api_client(&self) -> Result<CloudApiClient, InferenceError> {
        Ok(
            CloudApiClient::with_base_url(self.api_key.clone(), &self.base_url)?
                .with_headers(self.headers.clone())
                .with_retries(self.max_retries),
        )
    }

    pub(crate) fn uses_ephemeral_model_key(&self) -> bool {
        self.model_key_mode == Some(crate::ModelKeyMode::Ephemeral)
    }
}

pub(super) fn validate_key_mode(
    e2ee: bool,
    version: E2eeVersion,
    mode: Option<ModelKeyMode>,
) -> Result<(), ApiError> {
    if mode == Some(ModelKeyMode::Ephemeral) && (!e2ee || version != E2eeVersion::V4) {
        return Err(invalid_api_input(
            "model_key_mode",
            "unsupported_value",
            Some("ephemeral with model E2EE v4 through the Gateway".into()),
            None,
        ));
    }
    Ok(())
}

pub(super) fn apply_auth(headers: &mut HeaderMap, api_key: Option<&str>) -> Result<(), ApiError> {
    if let Some(key) = api_key {
        headers.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {key}"))
                .map_err(|_| input("api_key", "invalid header"))?,
        );
        headers.remove("api-key");
    }
    Ok(())
}

impl Default for InferenceClientOptions {
    fn default() -> Self {
        VerifyDeploymentOptions::default().into_session_options()
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct VerifyOptions {
    /// Refresh this model's attestation and the online Golden catalog when enabled.
    pub force_refresh: bool,
}

#[derive(Clone, Default)]
pub struct RequestOptions {
    pub headers: HeaderMap,
    /// Applied independently to each inference attempt.
    pub timeout: Option<Duration>,
    pub max_retries: Option<u32>,
}

#[async_trait::async_trait]
pub trait GatewayDeploymentPolicy: Send + Sync {
    async fn verify(&self, deployment: &MeasuredDeployment) -> Result<(), VerificationError>;
}

#[derive(Clone, Default)]
pub struct GatewayVerificationPolicy {
    pub accepted_tcb_statuses: Option<Vec<TcbStatus>>,
    pub deployment: Option<Arc<dyn GatewayDeploymentPolicy>>,
}

impl From<GatewayAttestationPolicy> for GatewayVerificationPolicy {
    fn from(value: GatewayAttestationPolicy) -> Self {
        Self {
            accepted_tcb_statuses: value.accepted_tcb_statuses,
            deployment: None,
        }
    }
}

#[derive(Clone, Default)]
pub struct ModelVerificationPolicy {
    pub accepted_tcb_statuses: Option<Vec<TcbStatus>>,
    pub gpu_evidence: GpuEvidenceRequirement,
    pub deployment: Option<Arc<dyn DeploymentPolicy>>,
}

impl From<ModelAttestationPolicy> for ModelVerificationPolicy {
    fn from(value: ModelAttestationPolicy) -> Self {
        Self {
            accepted_tcb_statuses: value.accepted_tcb_statuses,
            gpu_evidence: value.gpu_evidence,
            deployment: None,
        }
    }
}

impl InferenceClientOptions {
    #[allow(deprecated)]
    pub(super) fn resolve_verifiers(&mut self) {
        let gateway = &mut self.gateway_verification;
        let model = &mut self.model_verification;
        gateway.cpu.intel = gateway.cpu.intel.take().or(gateway.tdx_quote.take());
        model.cpu.intel = model.cpu.intel.take().or(model.tdx_quote.take());
        model.gpu.nvidia = model.gpu.nvidia.take().or(model.gpu_evidence.take());
        if gateway.cpu.intel.is_none() || model.cpu.intel.is_none() {
            let intel = Arc::new(DefaultIntelCpuVerifier::default());
            gateway.cpu.intel.get_or_insert_with(|| intel.clone());
            model.cpu.intel.get_or_insert(intel);
        }
        model
            .cpu
            .amd
            .get_or_insert_with(|| Arc::new(DefaultAmdCpuVerifier::default()));
        model
            .gpu
            .nvidia
            .get_or_insert_with(|| Arc::new(DefaultNvidiaGpuVerifier::default()));
    }

    #[allow(deprecated)]
    pub(crate) fn requires_model(&self) -> bool {
        let model = &self.model_verification;
        self.e2ee
            || self.uses_ephemeral_model_key()
            || self.golden_measurements.is_some()
            || model.policy.is_some()
            || model.deployment.is_some()
            || self.deployment_policy.is_some()
    }

    #[allow(deprecated)]
    pub(crate) async fn check_deployment(
        &self,
        model: &str,
        deployment: &MeasuredDeployment,
    ) -> Result<(), VerificationError> {
        if let Some(policy) = &self.deployment_policy {
            policy.verify(model, deployment).await?;
        }
        if let Some(policy) = self
            .model_verification
            .policy
            .as_ref()
            .and_then(|p| p.deployment.as_ref())
        {
            policy.verify(model, deployment).await?;
        }
        Ok(())
    }
}
