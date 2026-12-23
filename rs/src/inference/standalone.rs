use super::*;

/// Shared settings for one inference or preflight. Only explicit verifier handles
/// can share state across independent calls.
#[derive(Clone)]
pub struct InferenceConfig {
    pub api_key: Option<String>,
    pub base_url: String,
    pub headers: HeaderMap,
    pub max_retries: u32,
    pub e2ee: bool,
    pub e2ee_version: E2eeVersion,
    pub model_key_mode: Option<ModelKeyMode>,
    pub ohttp: bool,
    pub signing_algo: SigningAlgo,
    pub gateway_verification: GatewayVerificationOptions,
    pub model_verification: ModelVerificationOptions,
    pub golden_measurements: Option<Arc<dyn GoldenMeasurementsVerifier>>,
}

impl Default for InferenceConfig {
    fn default() -> Self {
        let o = InferenceClientOptions::default();
        Self {
            api_key: o.api_key,
            base_url: o.base_url,
            headers: o.headers,
            max_retries: o.max_retries,
            e2ee: o.e2ee,
            e2ee_version: o.e2ee_version,
            model_key_mode: o.model_key_mode,
            ohttp: o.ohttp,
            signing_algo: o.signing_algo,
            gateway_verification: o.gateway_verification,
            model_verification: o.model_verification,
            golden_measurements: o.golden_measurements,
        }
    }
}

impl InferenceConfig {
    pub fn new(api_key: impl Into<Option<String>>) -> Self {
        Self {
            api_key: api_key.into(),
            ..Self::default()
        }
    }
}

impl From<InferenceConfig> for InferenceClientOptions {
    fn from(o: InferenceConfig) -> Self {
        Self {
            api_key: o.api_key,
            base_url: o.base_url,
            headers: o.headers,
            max_retries: o.max_retries,
            e2ee: o.e2ee,
            e2ee_version: o.e2ee_version,
            model_key_mode: o.model_key_mode,
            ohttp: o.ohttp,
            signing_algo: o.signing_algo,
            gateway_verification: o.gateway_verification,
            model_verification: o.model_verification,
            golden_measurements: o.golden_measurements,
            ..Self::default()
        }
    }
}

#[derive(Clone, Default)]
pub struct PreflightOptions {
    pub config: InferenceConfig,
    pub force_refresh: bool,
}

impl PreflightOptions {
    pub fn new(api_key: impl Into<Option<String>>) -> Self {
        Self {
            config: InferenceConfig::new(api_key),
            force_refresh: false,
        }
    }
}

pub async fn verify_deployment(
    model: &str,
    options: PreflightOptions,
) -> Result<AttestationVerificationResult, InferenceError> {
    let scope = InferenceOptions {
        config: options.config,
        ..Default::default()
    }
    .scope()?;
    scope
        .sessions
        .verify_deployment(
            model,
            VerifyOptions {
                force_refresh: options.force_refresh,
            },
        )
        .await
}

#[derive(Default)]
pub struct InferenceOptions<'a> {
    pub config: InferenceConfig,
    pub request: RequestOptions,
    pub receipt: Option<&'a ResponseReceipt>,
}

impl InferenceOptions<'_> {
    pub fn new(api_key: impl Into<Option<String>>) -> Self {
        Self {
            config: InferenceConfig::new(api_key),
            ..Default::default()
        }
    }

    pub fn with_receipt<'a>(self, receipt: &'a ResponseReceipt) -> InferenceOptions<'a> {
        InferenceOptions {
            config: self.config,
            request: self.request,
            receipt: Some(receipt),
        }
    }

    fn scope(self) -> Result<Inference, InferenceError> {
        Inference::create(
            self.config.into(),
            self.request,
            Receipts::standalone(self.receipt)?,
        )
    }
}

pub async fn system_one(
    request: &SystemOneParams,
    options: InferenceOptions<'_>,
) -> Result<SystemOneDecision, InferenceError> {
    options.scope()?.system_one(request, HeaderMap::new()).await
}

pub async fn create_chat_completion(
    request: CreateChatCompletionParams,
    options: InferenceOptions<'_>,
) -> Result<Value, InferenceError> {
    options
        .scope()?
        .create_json("chat/completions", request)
        .await
}

pub async fn create_chat_completion_stream(
    request: CreateChatCompletionParams,
    options: InferenceOptions<'_>,
) -> Result<ChatCompletionsStream, InferenceError> {
    options
        .scope()?
        .create_stream("chat/completions", request)
        .await
}

pub async fn create_embedding(
    request: CreateEmbeddingParams,
    options: InferenceOptions<'_>,
) -> Result<Value, InferenceError> {
    options.scope()?.create_json("embeddings", request).await
}

pub async fn create_response(
    request: CreateResponseParams,
    options: InferenceOptions<'_>,
) -> Result<Value, InferenceError> {
    options.scope()?.create_json("responses", request).await
}

pub async fn create_response_stream(
    request: CreateResponseParams,
    options: InferenceOptions<'_>,
) -> Result<ResponsesStream, InferenceError> {
    options.scope()?.create_stream("responses", request).await
}

pub async fn create_message(
    request: CreateMessageParams,
    options: InferenceOptions<'_>,
) -> Result<Value, InferenceError> {
    options.scope()?.create_json("messages", request).await
}

pub async fn create_message_stream(
    request: CreateMessageParams,
    options: InferenceOptions<'_>,
) -> Result<MessagesStream, InferenceError> {
    options.scope()?.create_stream("messages", request).await
}
