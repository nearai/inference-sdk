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
    /// Require model attestation and check every verified deployment before inference. Disabled by default.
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
#[allow(deprecated)]
impl Default for InferenceClientOptions {
    fn default() -> Self {
        Self {
            api_key: None,
            base_url: DEFAULT_NEAR_AI_CLOUD_BASE_URL.into(),
            headers: HeaderMap::new(),
            max_retries: 0,
            e2ee: false,
            e2ee_version: E2eeVersion::default(),
            model_key_mode: None,
            ohttp: false,
            signing_algo: SigningAlgo::Ed25519,
            attestation_cache_ttl: Duration::from_secs(3600),
            response_cache_ttl: Duration::from_secs(3600),
            gateway_verification: GatewayVerificationOptions::default(),
            golden_measurements: None,
            model_verification: ModelVerificationOptions::default(),
            deployment_policy: None,
        }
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

impl From<AttestationPolicy> for GatewayVerificationPolicy {
    fn from(value: AttestationPolicy) -> Self {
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
