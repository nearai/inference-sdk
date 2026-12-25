use super::*;
use crate::transport::{ordinary_client, Transport};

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
    pub(super) fn into_session_options(self) -> InferenceClientOptions {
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

/// Send Chat Completions directly with a trusted routing key and transport.
#[derive(Clone, Default)]
pub struct ChatCompletionOptions<'a> {
    pub connection: CloudApiOptions,
    /// Select ML-DSA for plaintext Gateway receipts. Encrypted calls infer it from the key.
    pub signing_algo: Option<SigningAlgo>,
    /// Optional routing pin. Required for E2EE.
    pub model_key: Option<ModelKey>,
    pub e2ee: bool,
    pub e2ee_version: E2eeVersion,
    pub model_key_mode: Option<ModelKeyMode>,
    /// When present, inference uses this transport instead of `connection.http_client`.
    pub ohttp_client: Option<OhttpClient>,
    pub request: RequestOptions,
    pub receipt: Option<&'a ResponseReceipt>,
}

/// Embeddings support v4 with a standard classical key or an ephemeral ML-DSA key pair.
#[derive(Clone, Default)]
pub struct EmbeddingOptions<'a> {
    pub connection: CloudApiOptions,
    /// Select ML-DSA for plaintext Gateway receipts. Encrypted calls infer it from the key.
    pub signing_algo: Option<SigningAlgo>,
    pub model_key: Option<ModelKey>,
    pub e2ee: bool,
    pub ohttp_client: Option<OhttpClient>,
    pub request: RequestOptions,
    pub receipt: Option<&'a ResponseReceipt>,
}

/// Responses support a routing pin and OHTTP.
#[derive(Clone, Default)]
pub struct ResponseOptions<'a> {
    pub connection: CloudApiOptions,
    /// Select ML-DSA for plaintext Gateway receipts. Encrypted calls infer it from the key.
    pub signing_algo: Option<SigningAlgo>,
    pub model_key: Option<ModelKey>,
    pub ohttp_client: Option<OhttpClient>,
    pub request: RequestOptions,
    pub receipt: Option<&'a ResponseReceipt>,
}

/// Messages support OHTTP without model routing.
#[derive(Clone, Default)]
pub struct MessageOptions<'a> {
    pub connection: CloudApiOptions,
    /// Select ML-DSA for plaintext Gateway receipts. Encrypted calls infer it from the key.
    pub signing_algo: Option<SigningAlgo>,
    pub ohttp_client: Option<OhttpClient>,
    pub request: RequestOptions,
    pub receipt: Option<&'a ResponseReceipt>,
}

/// System One supports a routing pin over ordinary or pinned TLS.
#[derive(Clone, Default)]
pub struct SystemOneOptions<'a> {
    pub connection: CloudApiOptions,
    pub model_key: Option<ModelKey>,
    pub request: RequestOptions,
    pub receipt: Option<&'a ResponseReceipt>,
}

macro_rules! impl_request_options {
    ($name:ident) => {
        impl $name<'_> {
            pub fn new(api_key: impl Into<Option<String>>) -> Self {
                Self {
                    connection: CloudApiOptions::new(api_key),
                    ..Default::default()
                }
            }

            /// Retain this exchange for [`verify_response`]. Use a fresh receipt for each call.
            pub fn with_receipt<'a>(self, receipt: &'a ResponseReceipt) -> $name<'a> {
                $name {
                    receipt: Some(receipt),
                    ..self
                }
            }
        }
    };
}

impl_request_options!(ChatCompletionOptions);
impl_request_options!(EmbeddingOptions);
impl_request_options!(ResponseOptions);
impl_request_options!(MessageOptions);
impl_request_options!(SystemOneOptions);

impl ChatCompletionOptions<'_> {
    fn scope(self) -> Result<Inference, InferenceError> {
        RoutingOptions {
            signing_algo: self.signing_algo,
            model_key: self.model_key,
            ohttp_client: self.ohttp_client,
            e2ee: self.e2ee,
            e2ee_version: self.e2ee_version,
            model_key_mode: self.model_key_mode,
        }
        .scope(self.connection, self.request, self.receipt)
    }
}

impl EmbeddingOptions<'_> {
    fn scope(self) -> Result<Inference, InferenceError> {
        RoutingOptions {
            signing_algo: self.signing_algo,
            model_key: self.model_key,
            ohttp_client: self.ohttp_client,
            e2ee: self.e2ee,
            e2ee_version: E2eeVersion::V4,
            ..Default::default()
        }
        .scope(self.connection, self.request, self.receipt)
    }
}

impl ResponseOptions<'_> {
    fn scope(self) -> Result<Inference, InferenceError> {
        RoutingOptions {
            signing_algo: self.signing_algo,
            model_key: self.model_key,
            ohttp_client: self.ohttp_client,
            ..Default::default()
        }
        .scope(self.connection, self.request, self.receipt)
    }
}

impl MessageOptions<'_> {
    fn scope(self) -> Result<Inference, InferenceError> {
        RoutingOptions {
            signing_algo: self.signing_algo,
            ohttp_client: self.ohttp_client,
            ..Default::default()
        }
        .scope(self.connection, self.request, self.receipt)
    }
}

impl SystemOneOptions<'_> {
    fn scope(self) -> Result<Inference, InferenceError> {
        RoutingOptions {
            model_key: self.model_key,
            ..Default::default()
        }
        .scope(self.connection, self.request, self.receipt)
    }
}

#[derive(Default)]
struct RoutingOptions {
    signing_algo: Option<SigningAlgo>,
    model_key: Option<ModelKey>,
    ohttp_client: Option<OhttpClient>,
    e2ee: bool,
    e2ee_version: E2eeVersion,
    model_key_mode: Option<ModelKeyMode>,
}

impl RoutingOptions {
    fn scope(
        self,
        mut connection: CloudApiOptions,
        request: RequestOptions,
        receipt: Option<&ResponseReceipt>,
    ) -> Result<Inference, InferenceError> {
        let base_url = crate::cloud_api::parse_base_url(&connection.base_url)?.to_string();
        let mut model_key = self.model_key;
        let signing_algo = model_key
            .as_ref()
            .map(|key| key.signing_algo)
            .or(self.signing_algo);
        if self.signing_algo.is_some() && signing_algo != self.signing_algo {
            return Err(input("signing_algo", "conflicts with selected model key").into());
        }
        if signing_algo.and_then(SigningAlgo::pq_profile).is_some()
            && (self.e2ee_version != E2eeVersion::V4
                || self.ohttp_client.is_some()
                || self.model_key_mode == Some(ModelKeyMode::Standard))
        {
            return Err(input(
                "signing_algo",
                "ML-DSA requires the Gateway without OHTTP or v3",
            )
            .into());
        }
        let model_key_mode = if let Some(key) = &mut model_key {
            key.key_mode = key.resolve_mode(self.model_key_mode)?;
            key.key_mode
        } else {
            self.model_key_mode
        };
        options::validate_key_mode(self.e2ee, self.e2ee_version, model_key_mode)?;
        if self.e2ee && model_key.is_none() {
            return Err(input("model_key", "E2EE requires an explicit model key").into());
        }
        let model_key = model_key.map(ModelKey::canonical).transpose()?;
        options::apply_auth(&mut connection.headers, connection.api_key.as_deref())?;
        let transport = match (self.ohttp_client, connection.http_client) {
            (Some(ohttp), _) => Transport::Ohttp(ohttp),
            (None, Some(client)) => Transport::Http(client),
            (None, None) => Transport::Http(ordinary_client()?),
        };
        Ok(Inference {
            request,
            receipts: Receipts::standalone(receipt)?,
            options: Arc::new(SendOptions {
                base_url,
                signing_algo,
                headers: connection.headers,
                max_retries: connection.max_retries,
                e2ee: self.e2ee,
                e2ee_version: self.e2ee_version,
                model_key_mode,
                ohttp: matches!(transport, Transport::Ohttp(_)),
                route: Route::Standalone {
                    transport: Box::new(transport),
                    model_key,
                },
            }),
        })
    }
}

/// Create a single Chat Completions reply. For streamed chunks, use
/// [`create_chat_completion_stream`].
pub async fn create_chat_completion(
    request: CreateChatCompletionParams,
    options: ChatCompletionOptions<'_>,
) -> Result<Value, InferenceError> {
    options.scope()?.create_json(Endpoint::Chat, request).await
}

/// Stream decoded Chat Completions chunks. This sets `stream` to `true`.
/// Consume the stream to completion before awaiting [`verify_response`] in the same task.
/// Dropping an unfinished stream fails any pending receipt.
pub async fn create_chat_completion_stream(
    request: CreateChatCompletionParams,
    options: ChatCompletionOptions<'_>,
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
    options: EmbeddingOptions<'_>,
) -> Result<Value, InferenceError> {
    options
        .scope()?
        .create_json(Endpoint::Embeddings, request)
        .await
}

/// Create a single Responses reply. For streamed events, use [`create_response_stream`].
pub async fn create_response(
    request: CreateResponseParams,
    options: ResponseOptions<'_>,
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
    options: ResponseOptions<'_>,
) -> Result<ResponsesStream, InferenceError> {
    options
        .scope()?
        .create_stream(Endpoint::Responses, request)
        .await
}

/// Create a single Messages reply. For streamed events, use [`create_message_stream`].
pub async fn create_message(
    request: CreateMessageParams,
    options: MessageOptions<'_>,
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
    options: MessageOptions<'_>,
) -> Result<MessagesStream, InferenceError> {
    options
        .scope()?
        .create_stream(Endpoint::Messages, request)
        .await
}

/// Request a System One decision and check the answer types.
/// The receipt ID comes from the response's `X-Generation-Id` header.
/// System One requires E2EE and OHTTP to be disabled.
pub async fn system_one(
    request: &SystemOneParams,
    options: SystemOneOptions<'_>,
) -> Result<SystemOneDecision, InferenceError> {
    options.scope()?.system_one(request, HeaderMap::new()).await
}
