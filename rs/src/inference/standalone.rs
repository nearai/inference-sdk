use super::*;
use crate::transport::{ordinary_client, Transport};

/// Verification settings shared by deployment checks and reusable clients.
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
            gateway_verification: GatewayVerificationOptions::default(),
            golden_measurements: None,
            model_verification: ModelVerificationOptions::default(),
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
    #[allow(deprecated)]
    fn from(config: InferenceConfig) -> Self {
        Self {
            api_key: config.api_key,
            base_url: config.base_url,
            headers: config.headers,
            max_retries: config.max_retries,
            e2ee: config.e2ee,
            e2ee_version: config.e2ee_version,
            model_key_mode: config.model_key_mode,
            ohttp: config.ohttp,
            signing_algo: config.signing_algo,
            gateway_verification: config.gateway_verification,
            model_verification: config.model_verification,
            golden_measurements: config.golden_measurements,
            attestation_cache_ttl: Duration::from_secs(3600),
            response_cache_ttl: Duration::from_secs(3600),
            deployment_policy: None,
        }
    }
}

/// Settings for a single deployment check without an inference request.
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

/// Verify the Gateway and required model reports without sending a prompt.
/// Inspect [`InferenceError::partial_result`] for evidence authenticated before a later check failed.
pub async fn verify_deployment(
    model: &str,
    options: PreflightOptions,
) -> Result<AttestationVerificationResult, InferenceError> {
    let config = InferenceClientOptions::from(options.config).resolve()?;
    Sessions::new(Arc::new(config))
        .verify_deployment(
            model,
            VerifyOptions {
                force_refresh: options.force_refresh,
            },
        )
        .await
}

/// Standalone inference sends the request directly, without deployment checks.
/// Supply a trusted model key for E2EE and a configured transport for TLS pinning or OHTTP.
/// Use [`Self::with_receipt`] to retain the signed exchange for [`verify_response`].
#[derive(Clone, Default)]
pub struct InferenceOptions<'a> {
    pub connection: CloudApiOptions,
    /// Optional routing pin. Required for E2EE. Ignored by Messages.
    pub model_key: Option<E2eeModelKey>,
    pub e2ee: bool,
    pub e2ee_version: E2eeVersion,
    pub model_key_mode: Option<ModelKeyMode>,
    /// When present, inference uses this transport instead of `connection.http_client`.
    pub ohttp_client: Option<OhttpClient>,
    pub request: RequestOptions,
    pub receipt: Option<&'a ResponseReceipt>,
}

impl InferenceOptions<'_> {
    pub fn new(api_key: impl Into<Option<String>>) -> Self {
        Self {
            connection: CloudApiOptions::new(api_key),
            ..Default::default()
        }
    }

    /// Retain this call's response in a fresh [`ResponseReceipt`].
    /// The call claims the receipt once configuration validation succeeds.
    /// Use a new receipt for the next call even if this request later fails.
    pub fn with_receipt<'a>(self, receipt: &'a ResponseReceipt) -> InferenceOptions<'a> {
        InferenceOptions {
            receipt: Some(receipt),
            ..self
        }
    }

    fn scope(self) -> Result<Inference, InferenceError> {
        let mut connection = self.connection;
        let base_url = crate::cloud_api::parse_base_url(&connection.base_url)?.to_string();
        options::validate_key_mode(self.e2ee, self.e2ee_version, self.model_key_mode)?;
        if self.e2ee && self.model_key.is_none() {
            return Err(input("model_key", "E2EE requires an explicit model key").into());
        }
        let model_key = self.model_key.map(E2eeModelKey::canonical).transpose()?;
        options::apply_auth(&mut connection.headers, connection.api_key.as_deref())?;
        let transport = match (self.ohttp_client, connection.http_client) {
            (Some(ohttp), _) => Transport::Ohttp(ohttp),
            (None, Some(client)) => Transport::Http(client),
            (None, None) => Transport::Http(ordinary_client()?),
        };
        Ok(Inference {
            request: self.request,
            receipts: Receipts::standalone(self.receipt)?,
            options: Arc::new(SendOptions {
                base_url,
                headers: connection.headers,
                max_retries: connection.max_retries,
                e2ee: self.e2ee,
                e2ee_version: self.e2ee_version,
                model_key_mode: self.model_key_mode,
                ohttp: matches!(transport, Transport::Ohttp(_)),
                route: Route::Standalone {
                    transport,
                    model_key,
                },
            }),
        })
    }
}

/// Request a System One decision and check the answer types.
/// The receipt ID comes from the response's `X-Generation-Id` header.
/// System One requires E2EE and OHTTP to be disabled.
pub async fn system_one(
    request: &SystemOneParams,
    options: InferenceOptions<'_>,
) -> Result<SystemOneDecision, InferenceError> {
    options.scope()?.system_one(request, HeaderMap::new()).await
}

/// Create a single Chat Completions reply. For streamed chunks, use
/// [`create_chat_completion_stream`].
pub async fn create_chat_completion(
    request: CreateChatCompletionParams,
    options: InferenceOptions<'_>,
) -> Result<Value, InferenceError> {
    options.scope()?.create_json(Endpoint::Chat, request).await
}

/// Stream decoded Chat Completions chunks. This sets `stream` to `true`.
/// Consume the stream to completion before awaiting [`verify_response`] in the same task.
/// Dropping an unfinished stream fails any pending receipt.
pub async fn create_chat_completion_stream(
    request: CreateChatCompletionParams,
    options: InferenceOptions<'_>,
) -> Result<ChatCompletionsStream, InferenceError> {
    options
        .scope()?
        .create_stream(Endpoint::Chat, request)
        .await
}

/// Create a non-streaming embedding list. An `id` is optional.
/// Only a reply with an `id` can be verified using [`verify_response`].
pub async fn create_embedding(
    request: CreateEmbeddingParams,
    options: InferenceOptions<'_>,
) -> Result<Value, InferenceError> {
    options
        .scope()?
        .create_json(Endpoint::Embeddings, request)
        .await
}

/// Create a single Responses reply. For streamed events, use [`create_response_stream`].
pub async fn create_response(
    request: CreateResponseParams,
    options: InferenceOptions<'_>,
) -> Result<Value, InferenceError> {
    options
        .scope()?
        .create_json(Endpoint::Responses, request)
        .await
}

/// Stream Responses events. The receipt uses `response.id`, independent of output item IDs.
/// Consume the entire stream before awaiting [`verify_response`] in the same task.
/// A verified receipt can also cover a failed or incomplete generation.
pub async fn create_response_stream(
    request: CreateResponseParams,
    options: InferenceOptions<'_>,
) -> Result<ResponsesStream, InferenceError> {
    options
        .scope()?
        .create_stream(Endpoint::Responses, request)
        .await
}

/// Create a single Messages reply. For streamed events, use [`create_message_stream`].
pub async fn create_message(
    request: CreateMessageParams,
    options: InferenceOptions<'_>,
) -> Result<Value, InferenceError> {
    options
        .scope()?
        .create_json(Endpoint::Messages, request)
        .await
}

/// Stream Messages events from `message_start` through `message_stop`.
/// Consume the entire stream before awaiting [`verify_response`] in the same task.
/// An incomplete stream cannot produce a valid receipt.
pub async fn create_message_stream(
    request: CreateMessageParams,
    options: InferenceOptions<'_>,
) -> Result<MessagesStream, InferenceError> {
    options
        .scope()?
        .create_stream(Endpoint::Messages, request)
        .await
}
