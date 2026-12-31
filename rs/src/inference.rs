//! Verified Gateway Chat, shared admission checks, and exact-byte receipts.
mod model_session;

use crate::*;
use crate::{
    e2ee::{decode_request, decrypt_response_ctx, invalid_response, remove_e2ee_headers},
    errors::protocol,
};
use futures_util::{
    future::{BoxFuture, Shared, WeakShared},
    stream::BoxStream,
    FutureExt, Stream, StreamExt, TryStreamExt,
};
use model_session::{CachedModelReceipt, EvidenceCache, Selection};
use rand::Rng;
use reqwest::{
    header::{HeaderMap, HeaderValue},
    StatusCode,
};
use serde_json::Value;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex as StdMutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Mutex;

pub type CreateChatCompletionParams = Value;
pub type CreateEmbeddingParams = Value;
pub type GenerateImageParams = Value;
pub type CreateResponseParams = Value;
pub type CreateMessageParams = Value;

pub type ChatCompletionsStream = BoxStream<'static, Result<Value, InferenceError>>;
pub type ResponsesStream = BoxStream<'static, Result<Value, InferenceError>>;
pub type MessagesStream = BoxStream<'static, Result<Value, InferenceError>>;

/// Keep the authenticated JSON alongside the parsed value for raw HTTP callers.
type DecodedJson = (Value, Option<bytes::Bytes>);
type ModelValues = BoxStream<'static, Result<DecodedJson, InferenceError>>;

pub type ByteStream = BoxStream<'static, Result<bytes::Bytes, InferenceError>>;
/// Read a stream through its terminal event or EOF before verifying the receipt.
pub struct InferenceResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: ByteStream,
}
impl InferenceResponse {
    fn has_media_type(&self, expected: &str) -> bool {
        self.headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(';').next())
            .is_some_and(|s| s.trim().eq_ignore_ascii_case(expected))
    }

    pub async fn bytes(mut self) -> Result<Vec<u8>, InferenceError> {
        let mut bytes = Vec::new();
        while let Some(chunk) = self.body.next().await {
            bytes.extend_from_slice(&chunk?);
        }
        Ok(bytes)
    }
    pub async fn json(self) -> Result<Value, InferenceError> {
        serde_json::from_slice(&self.bytes().await?).map_err(|_| invalid_response().into())
    }
}
#[derive(Clone)]
pub struct GatewayVerificationOptions {
    pub include_spki_fingerprint: bool,
    pub policy: Option<AttestationPolicy>,
    pub cpu: CpuVerifiers,
    #[deprecated(note = "use cpu.intel")]
    pub tdx_quote: Option<Arc<dyn IntelCpuVerifier>>,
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
    pub policy: Option<ModelAttestationPolicy>,
    pub cpu: CpuVerifiers,
    pub gpu: GpuVerifiers,
    #[deprecated(note = "use cpu.intel")]
    pub tdx_quote: Option<Arc<dyn IntelCpuVerifier>>,
    #[deprecated(note = "use gpu.nvidia")]
    pub gpu_evidence: Option<Arc<dyn NvidiaGpuVerifier>>,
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
    fn verifiers(&self) -> AttestationVerifiers<'_> {
        AttestationVerifiers {
            cpu: self.cpu.as_refs(),
            tdx_quote: self.tdx_quote.as_deref(),
            deployment: self.deployment.as_deref(),
        }
    }
}

impl ModelVerificationOptions {
    #[allow(deprecated)]
    pub(crate) fn verifiers<'a>(
        &'a self,
        deployment: Option<&'a dyn DeploymentVerifier>,
    ) -> ModelAttestationVerifiers<'a> {
        ModelAttestationVerifiers {
            cpu: self.cpu.as_refs(),
            gpu: GpuVerifiers {
                nvidia: self.gpu.nvidia.as_deref(),
            },
            deployment,
            tdx_quote: self.tdx_quote.as_deref(),
            gpu_evidence: self.gpu_evidence.as_deref(),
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
    #[cfg(test)]
    /// Require model attestation and check every verified deployment before inference. Disabled by default.
    pub golden_measurements: Option<Arc<dyn GoldenMeasurementsVerifier>>,
    pub api_key: Option<String>,
    pub base_url: String,
    pub headers: HeaderMap,
    /// Maximum extra attempts for an inference request. Defaults to zero.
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
    pub deployment_policy: Option<Arc<dyn DeploymentPolicy>>,
}
impl InferenceClientOptions {
    fn uses_ephemeral_model_key(&self) -> bool {
        self.model_key_mode == Some(crate::ModelKeyMode::Ephemeral)
    }

    fn effective_attestation_ttl(&self) -> Duration {
        self.attestation_cache_ttl
    }
}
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
            #[cfg(test)]
            golden_measurements: None,
            model_verification: ModelVerificationOptions::default(),
            deployment_policy: None,
        }
    }
}
#[derive(Clone, Copy, Debug, Default)]
pub struct VerifyOptions {
    /// Start or join a fresh verification even when this model has an unexpired session.
    pub force_refresh: bool,
}
#[derive(Clone, Debug)]
pub struct AttestationVerificationResult {
    #[cfg(test)]
    pub golden_measurements: Option<GoldenMeasurementsResult>,
    pub gateway: VerifiedGatewayAttestation,
    pub models: Vec<VerifiedModelAttestation>,
    pub verified_at: u64,
}
#[derive(Clone, Debug)]
pub enum VerifiedCompletionAttestation {
    Gateway(VerifiedGatewayAttestation),
    /// Report used to select the request's model public key, retained for compatibility.
    #[deprecated(
        note = "Use VerifiedCompletionResult::attestations for all verified reports sharing the selected model signer."
    )]
    Model(VerifiedModelAttestation),
}
#[derive(Clone, Debug)]
pub struct VerifiedCompletionResult {
    pub id: String,
    pub signature: CompletionSignature,
    /// Gateway evidence or the deprecated single-model representative.
    /// For model receipts, use [`Self::attestations`].
    pub attestation: VerifiedCompletionAttestation,
    /// Every verified Gateway model report sharing this response's signer.
    /// Empty for Gateway-signed receipts.
    pub attestations: Vec<VerifiedModelAttestation>,
}
impl VerifiedCompletionResult {
    pub fn signature_kind(&self) -> CompletionSignatureKind {
        self.signature.kind
    }
}
#[derive(Clone)]
struct Session {
    retired_keys: Vec<String>,
    gateway: VerifiedGatewayAttestation,
    models: Vec<VerifiedModelAttestation>,
    selected_index: Option<usize>,
    verified_at: u64,
    client: reqwest::Client,
    api: AttestationClient,
    ohttp: Option<crate::OhttpClient>,
}
impl Session {
    fn selected_model(&self) -> Option<&VerifiedModelAttestation> {
        self.models.get(self.selected_index?)
    }

    fn model_key(&self) -> Option<E2eeModelKey> {
        self.selected_model().and_then(|m| {
            m.signing_public_key.as_ref().map(|key| E2eeModelKey {
                signing_algo: m.evidence.signer.signing_algo,
                public_key: key.clone(),
            })
        })
    }
}
type PendingSession<T> = WeakShared<BoxFuture<'static, Result<Arc<T>, InferenceError>>>;
type ReceiptFuture = Shared<BoxFuture<'static, Result<VerifiedCompletionResult, InferenceError>>>;
struct Record {
    finished: Instant,
    // A synchronous lock prevents cancellation between terminal verification and capture release.
    state: StdMutex<RecordState>,
}
struct RecordState {
    pq: Option<Arc<CachedModelReceipt>>,
    captured: Option<Arc<CapturedResponse>>,
    verification: Option<ReceiptFuture>,
}
struct CapturedResponse {
    request: Vec<u8>,
    response: bytes::Bytes,
    session: Arc<Session>,
    gateway_only: bool,
}
#[derive(Default)]
struct State {
    gateway: Option<(Instant, Arc<GatewaySession>)>,
    pending_gateway: Option<PendingSession<GatewaySession>>,
    model_evidence: HashMap<(String, &'static str), Arc<EvidenceCache>>,
    sessions: HashMap<String, (Instant, Arc<Session>)>,
    pending: HashMap<String, PendingSession<Session>>,
    responses: HashMap<String, Arc<Record>>,
    pending_ids: HashMap<String, std::sync::Weak<()>>,
    response_generation: u64,
}
struct Inner {
    model_profile: Option<pq::Profile>,
    options: InferenceClientOptions,
    state: Mutex<State>,
}
#[derive(Clone)]
pub struct InferenceClient {
    max_retries: u32,
    inner: Arc<Inner>,
}

#[derive(Clone, Copy)]
enum ListEndpoint {
    Embeddings,
    Images,
}

impl ListEndpoint {
    fn from_path(path: &str) -> Option<Self> {
        match path {
            "embeddings" => Some(Self::Embeddings),
            "images/generations" => Some(Self::Images),
            _ => None,
        }
    }

    fn v4_path(self) -> &'static str {
        match self {
            Self::Embeddings => "/v1/embeddings",
            Self::Images => "/v1/images/generations",
        }
    }

    fn invalid_response(self) -> ApiError {
        match self {
            Self::Embeddings => invalid_embedding_response(),
            Self::Images => invalid_image_response(),
        }
    }

    fn validate(self, value: &Value) -> Result<(), ApiError> {
        match self {
            Self::Embeddings => validate_embeddings(value),
            Self::Images => validate_images(value),
        }
    }
}

struct ResponseCapture {
    inference_id: Option<String>,
    list_endpoint: Option<ListEndpoint>,
    owner: InferenceClient,
    mode: crate::sse::SseMode,
    session: Arc<Session>,
    enc_ctx: Option<crate::e2ee::ResponseContext>,
    request_body: Vec<u8>,
    generation: u64,
}

impl ResponseCapture {
    async fn register(self, id: String, wire: bytes::Bytes) -> Result<(), InferenceError> {
        let gateway_only = self.mode != crate::sse::SseMode::Chat
            || self.owner.inner.options.signing_algo.pq_profile().is_some();

        self.owner
            .register(
                id,
                self.request_body,
                wire,
                self.session,
                gateway_only,
                self.generation,
            )
            .await
    }

    async fn remember_invalid_stream(
        &self,
        events: &crate::sse::SseStream,
        error: &InferenceError,
    ) {
        if error.code() == "api.invalid_response" {
            if let Some(id) = events.receipt_id() {
                let state = RecordState {
                    pq: None,
                    captured: None,
                    verification: Some(
                        futures_util::future::ready(Err(error.clone()))
                            .boxed()
                            .shared(),
                    ),
                };
                let _ = self
                    .owner
                    .store_response(id.to_owned(), self.generation, state)
                    .await;
            }
        }
    }

    fn records<T: crate::sse::SseOutput + Send>(
        self,
        mut source: ByteStream,
    ) -> impl Stream<Item = Result<T, InferenceError>> + Send {
        async_stream::try_stream! {
            let mut wire = Vec::new();
            let mut decoder = crate::sse::SseDecoder::default();
            let mut events = crate::sse::SseStream::new(self.mode);
            let is_v4 = self.enc_ctx.as_ref().is_some_and(|c| c.v4().is_some());
            let mut terminal = None;
            loop {
                let chunk = source.next().await.transpose()?;
                let eof = chunk.is_none();
                let bytes = chunk.as_deref().unwrap_or_default();
                wire.extend_from_slice(bytes);
                if is_v4 || !events.is_terminal() {
                    for record in decoder.push(bytes, eof) {
                        let output = events.transform::<T>(record, self.enc_ctx.as_ref());
                        if let Err(error) = &output { self.remember_invalid_stream(&events, error).await; }
                        let output = output?;
                        if !is_v4 && events.is_terminal() {
                            terminal = output;
                            break;
                        }
                        if let Some(item) = output {
                            yield item;
                        }
                    }
                }
                if eof { break; }
            }
            if is_v4 && events.is_terminal() {
                terminal = T::control(b"data: [DONE]\n\n".to_vec());
            }
            let id = events.finish(is_v4);
            if let Err(error) = &id { self.remember_invalid_stream(&events, error).await; }
            let id = id?;
            self.register(id, wire.into()).await?;
            if let Some(item) = terminal { yield item; }
        }
    }

    async fn read_json(self, mut source: ByteStream) -> Result<DecodedJson, InferenceError> {
        let mut wire = Vec::new();
        while let Some(chunk) = source.next().await {
            wire.extend_from_slice(&chunk?);
        }
        let invalid = || {
            self.list_endpoint
                .map_or_else(invalid_response, ListEndpoint::invalid_response)
        };
        let wire = bytes::Bytes::from(wire);
        let mut value: Value = serde_json::from_slice(&wire).map_err(|_| invalid())?;
        let raw = if let Some(ctx) = self.enc_ctx.as_ref() {
            decrypt_response_ctx(&mut value, ctx, false)?.filter(|_| self.list_endpoint.is_some())
        } else {
            Some(wire.clone())
        };
        if let Some(endpoint) = self.list_endpoint {
            // Only the parsed result exposes a plaintext ML-DSA header ID.
            if let (Some(id), Some(obj)) = (&self.inference_id, value.as_object_mut()) {
                obj.insert("id".into(), Value::String(id.clone()));
            }
            endpoint.validate(&value)?;
            if value.get("id").is_none() {
                return Ok((value, raw));
            }
        }
        let id = self
            .inference_id
            .as_deref()
            .or_else(|| value.get("id").and_then(Value::as_str))
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(invalid)?
            .to_owned();
        self.register(id, wire).await?;
        Ok((value, raw))
    }
}

impl InferenceClient {
    pub fn new(api_key: impl Into<Option<String>>) -> Result<Self, InferenceError> {
        Self::with_options(InferenceClientOptions {
            api_key: api_key.into(),
            ..Default::default()
        })
    }
    pub fn with_options(mut options: InferenceClientOptions) -> Result<Self, InferenceError> {
        options.base_url = crate::cloud_api::parse_base_url(&options.base_url)?.to_string();
        let profile = options.signing_algo.pq_profile();
        let model_profile = profile.filter(|_| options.e2ee);
        if profile.is_some() && (options.ohttp || options.e2ee_version != E2eeVersion::V4) {
            return Err(input(
                "signing_algo",
                "ML-DSA requires a Gateway client without OHTTP or E2EE v3",
            )
            .into());
        }
        #[cfg(test)]
        {
            options.golden_measurements = options
                .golden_measurements
                .map(|v| v.into_client_verifier());
        }
        if options.uses_ephemeral_model_key()
            && (!options.e2ee || options.e2ee_version != E2eeVersion::V4)
        {
            return Err(input(
                "model_key_mode",
                "requires model E2EE v4 through the Gateway",
            )
            .into());
        }
        if options.ohttp && options.signing_algo != SigningAlgo::Ed25519 {
            return Err(input("signing_algo", "OHTTP requires Ed25519").into());
        }
        if let Some(key) = &options.api_key {
            options.headers.insert(
                "authorization",
                HeaderValue::from_str(&format!("Bearer {key}"))
                    .map_err(|_| input("api_key", "invalid header"))?,
            );
            options.headers.remove("api-key");
        }
        Ok(Self {
            max_retries: options.max_retries,
            inner: Arc::new(Inner {
                model_profile,
                options,
                state: Mutex::new(State::default()),
            }),
        })
    }

    async fn model_gateway(
        &self,
        refresh: bool,
    ) -> Result<(Arc<GatewaySession>, bool), InferenceError> {
        let options = &self.inner.options;
        let ttl = options.effective_attestation_ttl();
        if ttl.is_zero() || !options.gateway_verification.include_spki_fingerprint {
            return verified_gateway(options)
                .await
                .map(|gateway| (Arc::new(gateway), false));
        }

        let pending = {
            let mut state = self.inner.state.lock().await;
            if let Some((created, session)) = &state.gateway {
                if !refresh
                    && created.elapsed() < ttl
                    && !session.pin_failed.load(Ordering::Acquire)
                {
                    return Ok((session.clone(), true));
                }
            }

            if let Some(pending) = state.pending_gateway.as_ref().and_then(WeakShared::upgrade) {
                pending
            } else {
                let options = options.clone();
                let pending = async move { verified_gateway(&options).await.map(Arc::new) }
                    .boxed()
                    .shared();
                state.pending_gateway = pending.downgrade();
                pending
            }
        };

        let result = pending.clone().await;
        let mut state = self.inner.state.lock().await;
        if state
            .pending_gateway
            .as_ref()
            .and_then(WeakShared::upgrade)
            .is_some_and(|active| active.ptr_eq(&pending))
        {
            state.pending_gateway = None;
            if let Ok(session) = &result {
                state.gateway = Some((Instant::now(), session.clone()));
            }
        }
        result.map(|gateway| (gateway, false))
    }

    async fn load_model_session(
        &self,
        model: &str,
        profile: pq::Profile,
        refresh: bool,
    ) -> Result<(ModelSession, bool), InferenceError> {
        if model.is_empty() {
            return Err(input("model", "missing model").into());
        }
        let options = &self.inner.options;
        let (gateway, gateway_hit) = self.model_gateway(refresh).await?;
        let cache = {
            let mut state = self.inner.state.lock().await;
            let key = (model.to_owned(), profile.name());
            if state.model_evidence.len() >= 32 && !state.model_evidence.contains_key(&key) {
                state.model_evidence.clear();
            }
            state.model_evidence.entry(key).or_default().clone()
        };
        let (selection, model_hit) = cache
            .attest(&gateway.api, model, options, refresh, |report, binding| {
                model_session::authenticate(report, binding, model, options)
            })
            .await?;

        let session = ModelSession {
            gateway,
            cache,
            selection,
            #[cfg(test)]
            golden_measurements: None,
        };

        Ok((session, gateway_hit || model_hit))
    }

    async fn model_transport(
        &self,
        model: &str,
        profile: pq::Profile,
        refresh: bool,
    ) -> Result<ModelSession, InferenceError> {
        let (session, _evidence_hit) = self.load_model_session(model, profile, refresh).await?;

        #[cfg(test)]
        if let Some(verifier) = self.inner.options.golden_measurements.as_deref() {
            let mut session = session;
            let models = std::slice::from_ref(&session.selection.model);
            let gateway = &session.gateway.gateway;
            let Some(cache) = verifier.built_in() else {
                session.golden_measurements = Some(verifier.verify(gateway, models).await?);
                return Ok(session);
            };

            let (catalog, hit) = cache.get(refresh).await?;
            let summary = match cache.verify_attestations(gateway, models, &catalog).await {
                Ok(summary) => summary,
                Err(err)
                    if (_evidence_hit || hit)
                        && crate::golden_measurements::should_refresh(&err) =>
                {
                    if _evidence_hit {
                        session = self.load_model_session(model, profile, true).await?.0;
                    }
                    let catalog = if hit {
                        cache.get(true).await?.0
                    } else {
                        catalog
                    };
                    cache
                        .verify_attestations(
                            &session.gateway.gateway,
                            std::slice::from_ref(&session.selection.model),
                            &catalog,
                        )
                        .await?
                }
                Err(err) => return Err(err.into()),
            };
            session.golden_measurements = Some(summary);
            return Ok(session);
        }

        Ok(session)
    }

    async fn model_values(
        &self,
        path: &str,
        mut payload: Value,
        profile: pq::Profile,
        request_headers: &HeaderMap,
    ) -> Result<(StatusCode, HeaderMap, ModelValues), InferenceError> {
        // Keep the configured HTTP root out of the authenticated v4 path.
        let canonical = e2ee::v4::E2EE_V4_SUPPORTED_ENDPOINTS
            .iter()
            .copied()
            .find(|route| *route != "/v1/completions" && route.strip_prefix("/v1/") == Some(path))
            .ok_or_else(|| input("path", "expected an E2EE v4 model endpoint"))?;

        let list_endpoint = ListEndpoint::from_path(path);
        if list_endpoint.is_some() {
            if payload["stream"] == true {
                return Err(input(
                    "stream",
                    "embeddings and image generation do not support streaming",
                )
                .into());
            }
            // The ML-DSA v4 envelope omits the stream flag on non-streaming routes.
            if let Some(fields) = payload.as_object_mut() {
                if fields.get("stream") == Some(&Value::Bool(false)) {
                    fields.remove("stream");
                }
            }
        }
        let generation = self.inner.state.lock().await.response_generation;
        let model = payload["model"]
            .as_str()
            .ok_or_else(|| input("model", "missing model"))?;
        let mut retries = 0;
        let (mut response, pending, gateway, evidence) = loop {
            let session = self.model_transport(model, profile, false).await?;
            let request = self.model_request(path, &payload, request_headers)?;
            let mut attempt = crate::retry::Attempt::default();
            let result = session
                .start(request, canonical, &payload, &mut attempt)
                .await;

            if !attempt.wait_for_retry(retries, self.max_retries).await {
                let (response, pending) = result?;
                break (response, pending, session.gateway, session.selection.model);
            }
            retries += 1;
        };

        let status = response.status();
        let mut headers = HeaderMap::new();
        if let Some(value) = response.headers().get("x-receipt-status") {
            headers.insert("x-receipt-status", value.clone());
        }

        let owner = self.clone();
        let streaming = payload["stream"] == true;
        let values = async_stream::try_stream! {
            let mut id = String::new();
            let mut reservation = None;
            let (value, check) = if streaming {
                let mut decoder = pending.into_stream()?;
                let mut size = 0;
                while let Some(chunk) = response
                    .chunk()
                    .await
                    .map_err(|_| transport(ApiTransportReason::ResponseBody))?
                {
                    size += chunk.len();
                    if size > 64 << 20 {
                        Err(ApiError::BodyTooLarge {
                            resource: ApiResource::Completion,
                        })?;
                    }
                    for event in decoder.push(&chunk)? {
                        let awaiting_id = id.is_empty();
                        bind_response_id(&mut id, &event)?;
                        if awaiting_id && !id.is_empty() {
                            reservation = owner.reserve_response_id(&id, generation).await?;
                        }
                        yield (event, None);
                    }
                }
                (None, decoder.finish()?)
            } else {
                let wire = cloud_api::bounded_body(response, ApiResource::Completion, 64 << 20).await?;
                let (value, raw, check) = pending.open_json(&wire)?;
                if let Some(endpoint) = list_endpoint {
                    endpoint.validate(&value)?;
                }
                bind_response_id(&mut id, &value)?;
                (Some((value, list_endpoint.map(|_| raw))), check)
            };

            if !id.is_empty() {
                let receipt = CachedModelReceipt {
                    gateway,
                    record: check.record(id.clone()),
                    model: evidence,
                };
                owner
                    .store_reserved_response(
                        id,
                        generation,
                        reservation,
                        RecordState {
                            pq: Some(Arc::new(receipt)),
                            captured: None,
                            verification: None,
                        },
                    )
                    .await?;
            }
            if let Some(value) = value {
                yield value;
            }
        };
        Ok((status, headers, Box::pin(values)))
    }

    fn model_route<'a>(&self, request: &'a reqwest::Request) -> Result<&'a str, InferenceError> {
        // Both URLs are normalized and the configured root ends with a slash.
        let relative = request.url().as_str().strip_prefix(self.base_url());
        match (request.method(), relative) {
            (&reqwest::Method::POST, Some(route)) => Ok(route),
            _ => Err(input("request", "expected a POST to the configured endpoint").into()),
        }
    }

    async fn send_model(
        &self,
        request: reqwest::Request,
        profile: pq::Profile,
    ) -> Result<InferenceResponse, InferenceError> {
        let path = self.model_route(&request)?;
        let payload = decode_request(&request)?;
        let stream = payload["stream"] == true;
        let (status, mut headers, mut values) = self
            .model_values(path, payload, profile, request.headers())
            .await?;
        headers.insert(
            "content-type",
            HeaderValue::from_static(if stream {
                "text/event-stream"
            } else {
                "application/json"
            }),
        );
        let body = async_stream::try_stream! {
            while let Some(value) = values.next().await {
                let (value, raw) = value?;
                if stream {
                    yield bytes::Bytes::from(format!("data: {value}\n\n"));
                } else {
                    yield raw.unwrap_or_else(|| value.to_string().into());
                }
            }
            if stream {
                yield bytes::Bytes::from_static(b"data: [DONE]\n\n");
            }
        };
        Ok(InferenceResponse {
            status,
            headers,
            body: Box::pin(body),
        })
    }

    /// Return a client with this retry limit, sharing verified sessions and receipts.
    pub fn with_max_retries(&self, count: u32) -> Self {
        Self {
            inner: self.inner.clone(),
            max_retries: count,
        }
    }
    pub fn base_url(&self) -> &str {
        &self.inner.options.base_url
    }
    /// Release captured responses across all clones; keep the client reusable.
    pub async fn clear_response_cache(&self) {
        let mut state = self.inner.state.lock().await;
        state.response_generation = state.response_generation.wrapping_add(1);
        state.responses.clear();
        state.pending_ids.clear();
    }
    /// Verify the required deployment attestations before sending a prompt.
    pub async fn verify(
        &self,
        model: &str,
    ) -> Result<AttestationVerificationResult, InferenceError> {
        self.verify_with_options(model, VerifyOptions::default())
            .await
    }
    /// A successful refresh replaces this model's cached session. Other requests
    /// can use the previous session until it expires.
    pub async fn verify_with_options(
        &self,
        model: &str,
        options: VerifyOptions,
    ) -> Result<AttestationVerificationResult, InferenceError> {
        if let Some(profile) = self.inner.model_profile {
            let session = self
                .model_transport(model, profile, options.force_refresh)
                .await?;
            return Ok(AttestationVerificationResult {
                #[cfg(test)]
                golden_measurements: session.golden_measurements,
                gateway: session.gateway.gateway.clone(),
                models: vec![session.selection.model],
                verified_at: verified_at(),
            });
        }
        #[cfg(not(test))]
        let session = self.session_with_options(model, options).await?;
        #[cfg(test)]
        let (session, golden_measurements) = self.preflight(model, options).await?;
        Ok(AttestationVerificationResult {
            #[cfg(test)]
            golden_measurements,
            gateway: session.gateway.clone(),
            models: session.models.clone(),
            verified_at: session.verified_at,
        })
    }
    async fn session(&self, model: &str) -> Result<Arc<Session>, InferenceError> {
        #[cfg(test)]
        if self.inner.options.golden_measurements.is_some() {
            return Ok(self.preflight(model, VerifyOptions::default()).await?.0);
        }
        self.session_with_options(model, VerifyOptions::default())
            .await
    }

    #[cfg(test)]
    async fn preflight(
        &self,
        model: &str,
        options: VerifyOptions,
    ) -> Result<(Arc<Session>, Option<GoldenMeasurementsResult>), InferenceError> {
        let Some(verifier) = self.inner.options.golden_measurements.as_deref() else {
            return Ok((self.session_with_options(model, options).await?, None));
        };
        let Some(cache) = verifier.built_in() else {
            let session = self.session_with_options(model, options).await?;
            let summary =
                verify_golden_measurements(&session.gateway, &session.models, Some(verifier))
                    .await?;
            return Ok((session, Some(summary)));
        };
        let cached = self
            .inner
            .state
            .lock()
            .await
            .sessions
            .get(model)
            .map(|(_, s)| s.clone());
        let (session, golden) = futures_util::future::join(
            self.session_with_options(model, options),
            cache.get(options.force_refresh),
        )
        .await;
        let session = session?;
        let (golden, hit) = golden?;
        let refresh = !options.force_refresh && cached.is_some_and(|s| Arc::ptr_eq(&s, &session));
        match cache
            .verify_attestations(&session.gateway, &session.models, &golden)
            .await
        {
            Ok(summary) => return Ok((session, Some(summary))),
            Err(e) if (refresh || hit) && crate::golden_measurements::should_refresh(&e) => {}
            Err(e) => return Err(e.into()),
        }
        let (session, golden) = futures_util::future::join(
            async {
                if refresh {
                    self.session_with_options(
                        model,
                        VerifyOptions {
                            force_refresh: true,
                        },
                    )
                    .await
                } else {
                    Ok(session)
                }
            },
            async {
                if hit {
                    cache.get(true).await.map(|v| v.0)
                } else {
                    Ok(golden)
                }
            },
        )
        .await;
        let session = session?;
        let summary = cache
            .verify_attestations(&session.gateway, &session.models, &golden?)
            .await?;
        Ok((session, Some(summary)))
    }
    async fn session_with_options(
        &self,
        model: &str,
        verify_options: VerifyOptions,
    ) -> Result<Arc<Session>, InferenceError> {
        let cache_key = model.to_owned();
        if model.is_empty() || matches!(model, "." | "..") {
            return Err(input("model", "expected a canonical model ID").into());
        }
        let options = &self.inner.options;
        let future = {
            let mut state = self.inner.state.lock().await;
            state
                .sessions
                .retain(|_, (time, _)| time.elapsed() < options.effective_attestation_ttl());
            if !verify_options.force_refresh {
                if let Some((_, session)) = state.sessions.get(&cache_key) {
                    return Ok(session.clone());
                }
            }
            state.pending.retain(|_, f| f.upgrade().is_some());
            if let Some(future) = state.pending.get(&cache_key).and_then(|f| f.upgrade()) {
                future
            } else {
                let owned = model.to_owned();
                let options = options.clone();
                let future = async move { create_session(&owned, options).await }
                    .boxed()
                    .shared();
                state
                    .pending
                    .insert(cache_key.clone(), future.downgrade().expect("live future"));
                future
            }
        };
        let result = future.clone().await;
        let mut state = self.inner.state.lock().await;
        if state
            .pending
            .get(&cache_key)
            .and_then(|f| f.upgrade())
            .is_some_and(|f| f.ptr_eq(&future))
        {
            state.pending.remove(&cache_key);
            if let Ok(session) = &result {
                if !options.attestation_cache_ttl.is_zero() {
                    state
                        .sessions
                        .insert(cache_key.clone(), (Instant::now(), session.clone()));
                }
            }
        }
        result
    }
    /// Send a decision request and return its answers and receipt ID.
    pub async fn system_one(
        &self,
        request: &crate::SystemOneParams,
    ) -> Result<crate::SystemOneDecision, InferenceError> {
        self.system_one_with_headers(request, HeaderMap::new())
            .await
    }
    pub async fn system_one_with_headers(
        &self,
        request: &crate::SystemOneParams,
        headers: HeaderMap,
    ) -> Result<crate::SystemOneDecision, InferenceError> {
        let body = self.system_one_body(request)?;
        if request.model.is_empty() {
            return Err(input("model", "missing model").into());
        }
        if request.questions.is_empty() {
            return Err(input("systemone.questions", "expected named questions").into());
        }
        let (data, decision_id) = self
            .send_system_one(&request.model, body, headers, |bytes| {
                let data = crate::systemone::decode_response(bytes)?;
                for (name, question) in &request.questions {
                    if !data
                        .answers
                        .get(name)
                        .is_some_and(|answer| answer.matches(question))
                    {
                        return Err(ApiError::InvalidResponse {
                            path: "systemone.answers".into(),
                            expected: "an answer of the requested type for each question".into(),
                            actual: "missing or mismatched answer".into(),
                        });
                    }
                }
                Ok(data)
            })
            .await?;
        Ok(crate::SystemOneDecision {
            model: data.model,
            answers: data.answers,
            usage: data.usage,
            decision_id,
        })
    }

    /// Send one plaintext System One decision and retain exact bytes for verify_response.
    #[allow(deprecated)]
    #[deprecated(note = "use InferenceClient::system_one instead")]
    pub async fn systemone_create<T: serde::Serialize>(
        &self,
        request: &T,
    ) -> Result<crate::SystemOneResult, InferenceError> {
        self.systemone_create_with_headers(request, HeaderMap::new())
            .await
    }
    #[allow(deprecated)]
    #[deprecated(note = "use InferenceClient::system_one_with_headers instead")]
    pub async fn systemone_create_with_headers<T: serde::Serialize>(
        &self,
        request: &T,
        headers: HeaderMap,
    ) -> Result<crate::SystemOneResult, InferenceError> {
        let body = self.system_one_body(request)?;
        let value: Value = serde_json::from_slice(&body)
            .map_err(|_| input("systemone", "expected JSON object"))?;
        if !value.is_object() || value.get("stream").is_some() {
            return Err(input("systemone", "streaming is unsupported").into());
        }
        let model = value
            .get("model")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| input("model", "missing model"))?;
        let (data, decision_id) = self
            .send_system_one(
                model,
                body,
                headers,
                crate::legacy_systemone::decode_response,
            )
            .await?;
        Ok(crate::legacy_systemone::SystemOneResult { data, decision_id })
    }

    fn system_one_body(&self, request: &impl serde::Serialize) -> Result<Vec<u8>, ApiError> {
        let options = &self.inner.options;
        if options.signing_algo.pq_profile().is_some() {
            return Err(input("systemone", "requires Ed25519 or ECDSA"));
        }
        if options.e2ee || options.ohttp {
            return Err(input("systemone", "requires a plaintext Gateway client"));
        }
        serde_json::to_vec(request).map_err(|_| input("systemone", "expected JSON request"))
    }

    async fn send_system_one<T>(
        &self,
        model: &str,
        body: Vec<u8>,
        headers: HeaderMap,
        decode: impl FnOnce(&[u8]) -> Result<T, ApiError>,
    ) -> Result<(T, String), InferenceError> {
        let generation = self.inner.state.lock().await.response_generation;
        let options = &self.inner.options;
        let mut owned = options.headers.clone();
        owned.extend(headers);
        for name in ["authorization", "api-key"] {
            owned.remove(name);
            if let Some(value) = options.headers.get(name) {
                owned.insert(name, value.clone());
            }
        }
        remove_e2ee_headers(&mut owned);
        for name in [
            "host",
            "content-length",
            "content-encoding",
            "transfer-encoding",
            "trailer",
            "content-md5",
            "digest",
            "content-digest",
            "repr-digest",
        ] {
            owned.remove(name);
        }
        owned.insert(NO_ALIASING_HEADER, HeaderValue::from_static("true"));
        owned.insert("content-type", HeaderValue::from_static("application/json"));
        owned.insert("accept", HeaderValue::from_static("application/json"));
        owned.insert("accept-encoding", HeaderValue::from_static("identity"));
        let url = crate::cloud_api::parse_base_url(self.base_url())?
            .join("systemone")
            .map_err(|_| input("base_url", "invalid URL"))?;
        let mut index = 0;
        let (mut response, session) = loop {
            let session = self.session(model).await?;
            let mut headers = owned.clone();
            if let Some(model_key) = session.model_key() {
                headers.insert(
                    "x-model-pub-key",
                    HeaderValue::from_str(&model_key.public_key)
                        .map_err(|_| input("model_key", "invalid header"))?,
                );
            }
            let mut attempt = crate::retry::Attempt::default();
            let result = session
                .client
                .post(url.clone())
                .headers(headers)
                .body(body.clone())
                .send()
                .await
                .map_err(|e| attempt.transport(e, ApiResource::SystemOne));
            if let Ok(response) = &result {
                attempt.status(response.status(), response.headers());
            }
            match attempt.delay {
                Some(delay) if index < self.max_retries => {
                    drop(result);
                    delay.sleep(index).await;
                    index += 1;
                }
                _ => break (result?, session),
            }
        };
        if !response.status().is_success() {
            return Err(ApiError::HttpStatus {
                resource: ApiResource::SystemOne,
                status: response.status().as_u16(),
            }
            .into());
        }
        let decision_id = response
            .headers()
            .get("x-generation-id")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ApiError::InvalidResponse {
                path: "systemone.x-generation-id".into(),
                expected: "nonempty receipt ID".into(),
                actual: "missing or invalid".into(),
            })?
            .to_owned();
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| ApiError::Transport {
            resource: ApiResource::SystemOne,
            reason: ApiTransportReason::ResponseBody,
        })? {
            bytes.extend_from_slice(&chunk);
        }
        let data = decode(&bytes)?;
        self.register(
            decision_id.clone(),
            body,
            bytes.into(),
            session,
            false,
            generation,
        )
        .await?;
        Ok((data, decision_id))
    }
    /// OpenAI-compatible JSON Chat request.
    #[deprecated(note = "use create_chat_completion instead")]
    pub async fn chat_completions(&self, body: Value) -> Result<Value, InferenceError> {
        self.create_json("chat/completions", body).await
    }

    pub async fn create_chat_completion(
        &self,
        body: CreateChatCompletionParams,
    ) -> Result<Value, InferenceError> {
        self.create_json("chat/completions", body).await
    }

    /// Stream decoded Chat completion chunks.
    pub async fn create_chat_completion_stream(
        &self,
        body: CreateChatCompletionParams,
    ) -> Result<ChatCompletionsStream, InferenceError> {
        self.create_stream("chat/completions", body).await
    }

    pub fn chat_request(
        &self,
        body: CreateChatCompletionParams,
    ) -> Result<reqwest::Request, InferenceError> {
        self.json_request("chat/completions", &body)
    }

    /// Create a non-streaming embedding list. Verify the receipt using the returned ID when present.
    pub async fn create_embedding(
        &self,
        body: CreateEmbeddingParams,
    ) -> Result<Value, InferenceError> {
        self.create_json("embeddings", body).await
    }

    pub fn embedding_request(
        &self,
        body: CreateEmbeddingParams,
    ) -> Result<reqwest::Request, InferenceError> {
        self.json_request("embeddings", &body)
    }

    /// Create a non-streaming image list. Verify the receipt using the returned ID when present.
    pub async fn generate_image(&self, body: GenerateImageParams) -> Result<Value, InferenceError> {
        self.create_json("images/generations", body).await
    }

    pub fn image_generation_request(
        &self,
        body: GenerateImageParams,
    ) -> Result<reqwest::Request, InferenceError> {
        self.json_request("images/generations", &body)
    }

    pub async fn create_response(
        &self,
        body: CreateResponseParams,
    ) -> Result<Value, InferenceError> {
        self.create_json("responses", body).await
    }

    /// Stream decoded Responses events.
    pub async fn create_response_stream(
        &self,
        body: CreateResponseParams,
    ) -> Result<ResponsesStream, InferenceError> {
        self.create_stream("responses", body).await
    }

    pub fn response_request(
        &self,
        body: CreateResponseParams,
    ) -> Result<reqwest::Request, InferenceError> {
        self.json_request("responses", &body)
    }

    pub async fn create_message(&self, body: CreateMessageParams) -> Result<Value, InferenceError> {
        self.create_json("messages", body).await
    }

    /// Stream decoded Messages events.
    pub async fn create_message_stream(
        &self,
        body: CreateMessageParams,
    ) -> Result<MessagesStream, InferenceError> {
        self.create_stream("messages", body).await
    }

    pub fn message_request(
        &self,
        body: CreateMessageParams,
    ) -> Result<reqwest::Request, InferenceError> {
        self.json_request("messages", &body)
    }

    async fn create_json(&self, path: &str, body: Value) -> Result<Value, InferenceError> {
        if ListEndpoint::from_path(path).is_none() && body.get("stream") == Some(&Value::Bool(true))
        {
            return Err(input("stream", "use the streaming creation method").into());
        }
        if let Some(profile) = self.inner.model_profile {
            let (_, _, mut values) = self
                .model_values(path, body, profile, &HeaderMap::new())
                .await?;
            let (value, _) = values.next().await.ok_or_else(invalid_response)??;
            return Ok(value);
        }
        let (response, capture) = self.send_creation(path, body).await?;
        if response.has_media_type("text/event-stream") {
            return Err(invalid_response().into());
        }
        let (json, _) = capture.read_json(response.body).await?;
        Ok(json)
    }

    async fn create_stream(
        &self,
        path: &str,
        mut body: Value,
    ) -> Result<BoxStream<'static, Result<Value, InferenceError>>, InferenceError> {
        body.as_object_mut()
            .ok_or_else(|| input("body", "expected a JSON object"))?
            .insert("stream".into(), Value::Bool(true));
        if let Some(profile) = self.inner.model_profile {
            let (_, _, values) = self
                .model_values(path, body, profile, &HeaderMap::new())
                .await?;
            return Ok(Box::pin(values.map_ok(|(value, _)| value)));
        }
        let (response, capture) = self.send_creation(path, body).await?;
        if !response.has_media_type("text/event-stream") {
            return Err(invalid_response().into());
        }
        Ok(Box::pin(capture.records(response.body)))
    }

    async fn send_creation(
        &self,
        path: &str,
        body: Value,
    ) -> Result<(InferenceResponse, ResponseCapture), InferenceError> {
        let (response, capture) = self.exchange(self.json_request(path, &body)?).await?;
        if !response.status.is_success() {
            let status = response.status;
            if self.inner.options.uses_ephemeral_model_key()
                && status == StatusCode::CONFLICT
                && is_stale_model_key(&response.bytes().await?)
            {
                return Err(ApiError::StaleModelKey.into());
            }

            return Err(ApiError::HttpStatus {
                resource: ApiResource::Completion,
                status: status.as_u16(),
            }
            .into());
        }
        Ok((response, capture))
    }

    fn model_request(
        &self,
        path: &str,
        payload: &Value,
        headers: &HeaderMap,
    ) -> Result<reqwest::Request, InferenceError> {
        let mut request = self.json_request(path, payload)?;
        let mut extra = headers.clone();
        for name in [
            "authorization",
            "proxy-authorization",
            "api-key",
            "x-api-key",
            "cookie",
            "host",
            "content-type",
        ] {
            extra.remove(name);
        }
        request
            .headers_mut()
            .extend(self.inner.options.headers.clone());
        request.headers_mut().extend(extra);
        Ok(request)
    }

    fn json_request(&self, path: &str, body: &Value) -> Result<reqwest::Request, InferenceError> {
        let url = crate::cloud_api::parse_base_url(self.base_url())?
            .join(path)
            .map_err(|_| input("base_url", "invalid URL"))?;
        let mut request = reqwest::Request::new(reqwest::Method::POST, url);
        *request.body_mut() = Some(body.to_string().into());
        request
            .headers_mut()
            .insert("content-type", HeaderValue::from_static("application/json"));
        Ok(request)
    }
    /// Transport adapter for supported inference endpoints. Authentication
    /// is always supplied by this client, including evidence and signature calls.
    pub async fn send(
        &self,
        request: reqwest::Request,
    ) -> Result<InferenceResponse, InferenceError> {
        if let Some(profile) = self.inner.model_profile {
            return self.send_model(request, profile).await;
        }
        let (mut response, capture) = self.exchange(request).await?;
        if response.status.is_success() {
            response.body = if response.has_media_type("text/event-stream") {
                Box::pin(capture.records(response.body))
            } else {
                Box::pin(futures_util::stream::once(async move {
                    let (value, raw) = capture.read_json(response.body).await?;
                    Ok(raw.unwrap_or_else(|| value.to_string().into()))
                }))
            };
        }
        Ok(response)
    }

    async fn exchange(
        &self,
        request: reqwest::Request,
    ) -> Result<(InferenceResponse, ResponseCapture), InferenceError> {
        let generation = self.inner.state.lock().await.response_generation;
        let mut index = 0;
        loop {
            let mut attempt = crate::retry::Attempt::default();
            let copy = if index < self.max_retries {
                request.try_clone()
            } else {
                None
            };
            let Some(copy) = copy else {
                return self.exchange_once(request, generation, &mut attempt).await;
            };
            let result = self.exchange_once(copy, generation, &mut attempt).await;
            if let Ok((response, _)) = &result {
                attempt.status(response.status, &response.headers);
            }
            let Some(delay) = attempt.delay else {
                return result;
            };
            drop(result);
            delay.sleep(index).await;
            index += 1;
        }
    }

    async fn exchange_once(
        &self,
        mut request: reqwest::Request,
        generation: u64,
        attempt: &mut crate::retry::Attempt,
    ) -> Result<(InferenceResponse, ResponseCapture), InferenceError> {
        let options = &self.inner.options;
        let pq = options.signing_algo.pq_profile().is_some();
        let mut actual = request.url().clone();
        if pq && actual.query().is_some() {
            return Err(input("request.url", "unexpected query").into());
        }
        actual.set_query(None);
        let path = actual.as_str().strip_prefix(self.base_url());
        let list_endpoint = path.and_then(ListEndpoint::from_path);
        let responses = path == Some("responses");
        let messages = path == Some("messages");
        let header_id = pq && (list_endpoint.is_some() || matches!(path, Some("rerank" | "score")));
        let gateway_only =
            responses || messages || header_id || (pq && path == Some("completions"));
        if path != Some("chat/completions") && !gateway_only && list_endpoint.is_none() {
            return Err(input(
                "request.url",
                "expected configured inference creation endpoint",
            )
            .into());
        }
        if gateway_only && options.e2ee {
            return Err(input(
                "request",
                "Responses and Messages require a Gateway client with field-level E2EE disabled",
            )
            .into());
        }
        let parsed = decode_request(&request)?;
        if list_endpoint.is_some() {
            if parsed["stream"] == true {
                return Err(input(
                    "stream",
                    "embeddings and image generation do not support streaming",
                )
                .into());
            }
            if options.e2ee
                && (options.e2ee_version != E2eeVersion::V4 || options.uses_ephemeral_model_key())
            {
                return Err(input(
                    "e2ee",
                    "embeddings and image generation require E2EE v4 with the default model key",
                )
                .into());
            }
        }
        let model = parsed["model"]
            .as_str()
            .ok_or_else(|| input("model", "missing model"))?;
        let session = self.session(model).await?;
        let mut headers = options.headers.clone();
        headers.extend(request.headers().clone());
        headers.remove("authorization");
        if let Some(value) = options.headers.get("authorization") {
            headers.insert("authorization", value.clone());
        }
        headers.remove("api-key");
        if let Some(value) = options.headers.get("api-key") {
            headers.insert("api-key", value.clone());
        }
        if messages {
            headers.remove("x-api-key");
            if let Some(value) = options.headers.get("x-api-key") {
                headers.insert("x-api-key", value.clone());
            }
            headers
                .entry("anthropic-version")
                .or_insert(HeaderValue::from_static("2023-06-01"));
        }
        headers.insert("accept-encoding", HeaderValue::from_static("identity"));
        headers.remove("host");
        headers.remove("transfer-encoding");
        headers.remove("trailer");
        *request.headers_mut() = headers;
        let enc_ctx = if options.e2ee {
            let model_key = session.model_key().ok_or_else(|| {
                protocol(
                    "policy.model_attestation_required",
                    "E2EE requires model evidence",
                )
            })?;
            let prepared = if let Some(endpoint) = list_endpoint {
                prepare_e2ee_v4_request(request, &model_key, Some(endpoint.v4_path()))?
            } else {
                prepare_e2ee_chat_request_with_version(request, &model_key, options.e2ee_version)?
            };
            request = prepared.request;
            if options.uses_ephemeral_model_key() {
                request
                    .headers_mut()
                    .insert("x-key-mode", HeaderValue::from_static("ephemeral"));
            }
            Some(prepared.ctx)
        } else {
            remove_e2ee_headers(request.headers_mut());
            if let Some(profile) = options.signing_algo.pq_profile() {
                request
                    .headers_mut()
                    .insert("x-signing-algo", HeaderValue::from_static(profile.name()));
            }
            request
                .headers_mut()
                .insert(NO_ALIASING_HEADER, HeaderValue::from_static("true"));
            if let Some(model_key) = session.model_key().filter(|_| !messages) {
                request.headers_mut().insert(
                    "x-model-pub-key",
                    HeaderValue::from_str(&model_key.public_key)
                        .map_err(|_| input("model_key", "invalid header"))?,
                );
            }
            None
        };
        let request_body = request
            .body()
            .and_then(reqwest::Body::as_bytes)
            .ok_or_else(|| input("body", "buffered body required"))?
            .to_vec();
        let mut response = if let Some(ohttp) = &session.ohttp {
            ohttp.send_attempt(request, attempt).await?
        } else {
            let response = execute_completion(&session.client, request, attempt).await?;
            let status = response.status();
            let headers = response.headers().clone();
            let body = Box::pin(
                response
                    .bytes_stream()
                    .map(|r| r.map_err(|_| transport(ApiTransportReason::ResponseBody).into())),
            );
            InferenceResponse {
                status,
                headers,
                body,
            }
        };
        if options.uses_ephemeral_model_key()
            && matches!(
                response.status,
                StatusCode::CONFLICT
                    | StatusCode::TOO_MANY_REQUESTS
                    | StatusCode::SERVICE_UNAVAILABLE
            )
        {
            let status = response.status;
            let headers = response.headers.clone();
            let body = bytes::Bytes::from(response.bytes().await?);

            if is_stale_model_key(&body) || replica_unavailable(&body) {
                let mut state = self.inner.state.lock().await;
                if let Some((expiry, cached)) = state.sessions.get(model) {
                    if Arc::ptr_eq(cached, &session) {
                        let expiry = *expiry;
                        let mut next = (*session).clone();
                        if let Some(key) = session.model_key() {
                            next.retired_keys.push(key.public_key);
                        }
                        let eligible: Vec<_> = next
                            .models
                            .iter()
                            .enumerate()
                            .filter_map(|(index, candidate)| {
                                let key = candidate.signing_public_key.as_ref()?;
                                (candidate.evidence.signer.signing_algo == options.signing_algo
                                    && !next.retired_keys.contains(key))
                                .then_some(index)
                            })
                            .collect();
                        if eligible.is_empty() {
                            state.sessions.remove(model);
                        } else {
                            next.selected_index =
                                Some(eligible[rand::thread_rng().gen_range(0..eligible.len())]);
                            state
                                .sessions
                                .insert(model.to_owned(), (expiry, Arc::new(next)));
                        }
                    }
                }
            }

            response = InferenceResponse {
                status,
                headers,
                body: Box::pin(futures_util::stream::once(async move { Ok(body) })),
            };
        }

        let mode = if responses {
            crate::sse::SseMode::Responses
        } else if messages {
            crate::sse::SseMode::Messages
        } else {
            crate::sse::SseMode::Chat
        };
        if let Some(endpoint) = list_endpoint {
            if response.status.is_success() && !response.has_media_type("application/json") {
                return Err(endpoint.invalid_response().into());
            }
        }
        let inference_id = if header_id && response.status.is_success() {
            if response.has_media_type("text/event-stream") {
                return Err(invalid_response().into());
            }
            let id = response
                .headers
                .get("inference-id")
                .and_then(|h| h.to_str().ok())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(invalid_response)?;
            Some(id.to_owned())
        } else {
            None
        };
        let capture = ResponseCapture {
            inference_id,
            list_endpoint,
            owner: self.clone(),
            mode,
            session,
            enc_ctx,
            request_body,
            generation,
        };
        if response.status.is_success() {
            if let Some(v4_ctx) = capture.enc_ctx.as_ref().and_then(|c| c.v4()) {
                let expected = if v4_ctx.streaming() {
                    "text/event-stream"
                } else {
                    "application/json"
                };
                if !response.has_media_type(expected) {
                    return Err(crate::errors::protocol(
                        "e2ee.decryption_failed",
                        "response content type does not match request stream mode",
                    )
                    .into());
                }
            }
            let headers = &mut response.headers;
            for name in [
                "content-length",
                "content-encoding",
                "etag",
                "content-md5",
                "digest",
                "content-digest",
                "repr-digest",
                "last-modified",
            ] {
                headers.remove(name);
            }
        }
        Ok((response, capture))
    }
    async fn register(
        &self,
        id: String,
        request: Vec<u8>,
        response: bytes::Bytes,
        session: Arc<Session>,
        gateway_only: bool,
        generation: u64,
    ) -> Result<(), InferenceError> {
        self.store_response(
            id,
            generation,
            RecordState {
                pq: None,
                captured: Some(Arc::new(CapturedResponse {
                    request,
                    response,
                    session,
                    gateway_only,
                })),
                verification: None,
            },
        )
        .await
    }

    // The stream owns the strong reference. Dropping the stream releases
    // its ID without requiring async work in Drop.
    async fn reserve_response_id(
        &self,
        id: &str,
        generation: u64,
    ) -> Result<Option<Arc<()>>, InferenceError> {
        let ttl = self.inner.options.response_cache_ttl;
        let mut state = self.inner.state.lock().await;
        if generation != state.response_generation || ttl.is_zero() {
            return Ok(None);
        }

        state
            .pending_ids
            .retain(|_, owner| owner.strong_count() > 0);
        if state.pending_ids.contains_key(id)
            || state
                .responses
                .get(id)
                .is_some_and(|record| record.finished.elapsed() < ttl)
        {
            return Err(ApiError::DuplicateCompletionId.into());
        }

        let owner = Arc::new(());
        state
            .pending_ids
            .insert(id.to_owned(), Arc::downgrade(&owner));
        Ok(Some(owner))
    }

    async fn store_response(
        &self,
        id: String,
        generation: u64,
        record: RecordState,
    ) -> Result<(), InferenceError> {
        self.store_reserved_response(id, generation, None, record)
            .await
    }

    async fn store_reserved_response(
        &self,
        id: String,
        generation: u64,
        reservation: Option<Arc<()>>,
        record: RecordState,
    ) -> Result<(), InferenceError> {
        let options = &self.inner.options;
        let mut state = self.inner.state.lock().await;
        if generation != state.response_generation {
            return Ok(());
        }
        state
            .responses
            .retain(|_, r| r.finished.elapsed() < options.response_cache_ttl);
        if options.response_cache_ttl.is_zero() {
            return Ok(());
        }
        // Never let a repeated ID replace the evidence/bytes of another completion.
        if let Some(owner) = state
            .pending_ids
            .get(&id)
            .and_then(std::sync::Weak::upgrade)
        {
            if !reservation
                .as_ref()
                .is_some_and(|token| Arc::ptr_eq(&owner, token))
            {
                return Err(ApiError::DuplicateCompletionId.into());
            }
        }
        state.pending_ids.remove(&id);
        if state.responses.contains_key(&id) {
            return Err(ApiError::DuplicateCompletionId.into());
        }
        state.responses.insert(
            id,
            Arc::new(Record {
                finished: Instant::now(),
                state: StdMutex::new(record),
            }),
        );
        Ok(())
    }
    pub async fn verify_response(
        &self,
        id: &str,
    ) -> Result<VerifiedCompletionResult, InferenceError> {
        let record = {
            let mut state = self.inner.state.lock().await;
            state
                .responses
                .retain(|_, r| r.finished.elapsed() < self.inner.options.response_cache_ttl);
            state
                .responses
                .get(id)
                .cloned()
                .ok_or(ApiError::CompletionNotFound)?
        };
        let future = {
            let mut state = record.state.lock().expect("response record mutex poisoned");
            if state.verification.is_none() {
                if let Some(receipt) = state.pq.clone() {
                    state.verification =
                        Some(async move { receipt.verify().await }.boxed().shared());
                }
            }
            if state.verification.is_none() {
                // Capture only the evidence to avoid a cycle with the cached future.
                let captured =
                    Arc::clone(state.captured.as_ref().expect("unverified response bytes"));
                let id = id.to_owned();
                let algo = self.inner.options.signing_algo;
                let ephemeral = self.inner.options.uses_ephemeral_model_key();
                state.verification = Some(
                    async move {
                        let session = &captured.session;
                        let signature = session
                            .api
                            .fetch_completion_signature(&id, Some(algo))
                            .await?;
                        if signature.signer.signing_algo != algo {
                            return Err(VerificationError::SignatureSignerMismatch.into());
                        }
                        if captured.gateway_only
                            && signature.kind != CompletionSignatureKind::Gateway
                        {
                            return Err(VerificationError::SignatureKindMismatch {
                                expected: CompletionSignatureKind::Gateway,
                                actual: signature.kind,
                            }
                            .into());
                        }
                        if ephemeral && signature.kind != CompletionSignatureKind::ProviderTee {
                            return Err(VerificationError::SignatureKindMismatch {
                                expected: CompletionSignatureKind::ProviderTee,
                                actual: signature.kind,
                            }
                            .into());
                        }
                        let mut attestations = Vec::new();
                        let attestation = match signature.kind {
                            CompletionSignatureKind::Gateway => {
                                let gateway = &session.gateway;
                                verify_gateway_response(
                                    &captured.request,
                                    &captured.response,
                                    (&signature, id.as_str()),
                                    gateway,
                                )?;
                                VerifiedCompletionAttestation::Gateway(gateway.clone())
                            }
                            CompletionSignatureKind::ProviderTee => {
                                let selected_model_attestation = session.selected_model().ok_or(
                                    VerificationError::SignatureKindMismatch {
                                        expected: CompletionSignatureKind::Gateway,
                                        actual: signature.kind,
                                    },
                                )?;
                                verify_model_response(
                                    &captured.request,
                                    &captured.response,
                                    &signature,
                                    selected_model_attestation,
                                )?;
                                attestations = crate::find_model_attestations_for_signature(
                                    &session.models,
                                    &signature,
                                )?
                                .into_iter()
                                .cloned()
                                .collect();
                                // Preserve the deprecated representative for existing callers.
                                #[allow(deprecated)]
                                let representative = VerifiedCompletionAttestation::Model(
                                    selected_model_attestation.clone(),
                                );
                                representative
                            }
                        };
                        Ok(VerifiedCompletionResult {
                            id,
                            signature,
                            attestation,
                            attestations,
                        })
                    }
                    .boxed()
                    .shared(),
                );
            }
            state
                .verification
                .as_ref()
                .expect("initialized future")
                .clone()
        };
        let result = future.clone().await;
        let retryable = result
            .as_ref()
            .err()
            .is_some_and(|e| e.retryable() || e.code() == "api.completion_signature_unavailable");
        let mut state = record.state.lock().expect("response record mutex poisoned");
        if state
            .verification
            .as_ref()
            .is_some_and(|f| f.ptr_eq(&future))
        {
            if retryable {
                state.verification = None;
            } else {
                // Cached terminal results no longer need the original wire bytes.
                state.captured = None;
                state.pq = None;
            }
        }
        result
    }
}

fn validate_embeddings(value: &Value) -> Result<(), ApiError> {
    let data = value["data"]
        .as_array()
        .ok_or_else(invalid_embedding_response)?;
    let valid = data.iter().all(|item| match &item["embedding"] {
        Value::Array(vector) => !vector.is_empty() && vector.iter().all(Value::is_number),
        Value::String(encoded) => !encoded.trim().is_empty(),
        _ => false,
    });
    if data.is_empty()
        || !valid
        || value
            .get("id")
            .is_some_and(|id| id.as_str().is_none_or(|s| s.trim().is_empty()))
    {
        return Err(invalid_embedding_response());
    }
    Ok(())
}

fn invalid_embedding_response() -> ApiError {
    ApiError::InvalidResponse {
        path: "embeddings".into(),
        expected:
            "a non-empty list of numeric vectors or encoded embeddings and an optional non-empty ID"
                .into(),
        actual: "missing or invalid".into(),
    }
}

fn validate_images(value: &Value) -> Result<(), ApiError> {
    let data = value["data"]
        .as_array()
        .ok_or_else(invalid_image_response)?;
    let valid = data.iter().all(|item| {
        ["url", "b64_json"]
            .iter()
            .any(|key| item[*key].as_str().is_some_and(|s| !s.trim().is_empty()))
    });
    if data.is_empty()
        || !valid
        || value
            .get("id")
            .is_some_and(|id| id.as_str().is_none_or(|s| s.trim().is_empty()))
    {
        return Err(invalid_image_response());
    }
    Ok(())
}

fn invalid_image_response() -> ApiError {
    ApiError::InvalidResponse {
        path: "images/generations".into(),
        expected: "a non-empty image list with a URL or b64_json in every item and an optional non-empty ID".into(),
        actual: "missing or invalid".into(),
    }
}

fn bind_response_id(id: &mut String, value: &Value) -> Result<(), InferenceError> {
    if value["id"].is_null() {
        return Ok(());
    }
    let next = value["id"].as_str().ok_or_else(invalid_response)?;
    if next.trim().is_empty() {
        return Ok(());
    }
    if matches!(next, "." | "..")
        || next.len() > 255
        || (!id.is_empty() && next != id)
        || !next
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_' | b'.' | b':'))
    {
        return Err(invalid_response().into());
    }
    if id.is_empty() {
        id.push_str(next);
    }
    Ok(())
}

pub(crate) fn input(field: &str, reason: &str) -> ApiError {
    ApiError::InvalidInput {
        field: field.into(),
        reason: reason.into(),
        expected: None,
        actual: None,
    }
}
fn transport(reason: ApiTransportReason) -> ApiError {
    ApiError::Transport {
        resource: ApiResource::Completion,
        reason,
    }
}

async fn execute_completion(
    client: &reqwest::Client,
    request: reqwest::Request,
    attempt: &mut retry::Attempt,
) -> Result<reqwest::Response, ApiError> {
    client
        .execute(request)
        .await
        .map_err(|error| attempt.transport(error, ApiResource::Completion))
}

fn replica_unavailable(body: &[u8]) -> bool {
    has_error_code(body, "ephemeral_replica_unavailable")
}

fn is_stale_model_key(body: &[u8]) -> bool {
    has_error_code(body, "stale_model_key")
}

fn has_error_code(body: &[u8], code: &str) -> bool {
    serde_json::from_slice::<Value>(body)
        .ok()
        .is_some_and(|error| error.pointer("/error/code").and_then(Value::as_str) == Some(code))
}

fn verified_at() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
pub(crate) fn ordinary_client() -> Result<reqwest::Client, InferenceError> {
    reqwest::Client::builder()
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| input("client", "invalid HTTP configuration").into())
}
pub(crate) struct PolicyVerifier<'a> {
    pub(crate) model: &'a str,
    pub(crate) original: Option<&'a dyn DeploymentVerifier>,
    pub(crate) policy: Option<&'a dyn DeploymentPolicy>,
}
#[async_trait::async_trait]
impl DeploymentVerifier for PolicyVerifier<'_> {
    async fn verify(&self, deployment: &MeasuredDeployment) -> Result<(), VerificationError> {
        if let Some(v) = self.original {
            v.verify(deployment).await?;
        }
        if let Some(v) = self.policy {
            v.verify(self.model, deployment).await?;
        }
        Ok(())
    }
}

struct ModelSession {
    gateway: Arc<GatewaySession>,
    cache: Arc<EvidenceCache>,
    selection: Selection,
    #[cfg(test)]
    golden_measurements: Option<GoldenMeasurementsResult>,
}

struct GatewaySession {
    pin_failed: Arc<AtomicBool>,
    api: AttestationClient,
    client: reqwest::Client,
    gateway: VerifiedGatewayAttestation,
    ohttp: Option<crate::OhttpClient>,
}

async fn verified_gateway(
    options: &InferenceClientOptions,
) -> Result<GatewaySession, InferenceError> {
    let api = AttestationClient::with_base_url(options.api_key.clone(), &options.base_url)?
        .with_headers(options.headers.clone());
    let fetched = api
        .fetch_gateway_attestation(GatewayAttestationFetchOptions {
            signing_algo: Some(options.signing_algo),
            include_spki_fingerprint: options.gateway_verification.include_spki_fingerprint,
        })
        .await?;
    let pin_failed = Arc::new(AtomicBool::new(false));
    let client = if options.gateway_verification.include_spki_fingerprint {
        let pin = fetched
            .client_binding
            .spki_fingerprint
            .as_ref()
            .ok_or(VerificationError::SpkiFingerprintRequired)?;
        crate::pinned_tls::monitored_client(std::slice::from_ref(pin), pin_failed.clone())?
    } else {
        ordinary_client()?
    };
    let api = api.with_http_client(client.clone());
    let o = &options.gateway_verification;
    let result = verify_gateway_attestation(
        &fetched.attestation,
        &fetched.client_binding,
        o.policy.as_ref(),
        o.verifiers(),
    )
    .await?;
    if result.evidence.signer.signing_algo != options.signing_algo {
        return Err(InferenceError::from(
            VerificationError::SignatureSignerMismatch,
        ));
    }
    let ohttp = if options.ohttp {
        let raw = fetched.ohttp_attestation.as_ref().ok_or_else(|| {
            protocol(
                "ohttp.attestation_required",
                "Gateway omitted OHTTP evidence",
            )
        })?;
        let config = verify_ohttp_key_config(raw, &result.evidence.signer)?;
        Some(create_ohttp_client(
            &config,
            &options.base_url,
            client.clone(),
            options.headers.keys().map(|k| k.to_string()).collect(),
        )?)
    } else {
        None
    };
    Ok(GatewaySession {
        pin_failed,
        api,
        client,
        gateway: result,
        ohttp,
    })
}

async fn create_session(
    model: &str,
    options: InferenceClientOptions,
) -> Result<Arc<Session>, InferenceError> {
    let GatewaySession {
        api,
        client,
        gateway,
        ohttp,
        ..
    } = verified_gateway(&options).await?;
    let model_attestations = async {
        let o = &options.model_verification;
        if options.signing_algo.pq_profile().is_some()
            || !supports_near_model_attestation(&api.fetch_model_metadata(model).await?)
        {
            let required = options.e2ee
                || o.policy.is_some()
                || o.deployment.is_some()
                || options.deployment_policy.is_some();
            #[cfg(test)]
            let required = required || options.golden_measurements.is_some();
            if required {
                return Err(protocol(
                    "policy.model_attestation_required",
                    "model does not support NEAR attestation",
                )
                .into());
            }
            return Ok(Vec::new());
        }
        let fetched = api
            .fetch_model_attestations_in_mode(
                model,
                Some(options.signing_algo),
                None,
                options.uses_ephemeral_model_key(),
            )
            .await?;
        if fetched.attestations.is_empty() {
            return Err(protocol(
                "policy.model_attestation_required",
                "no model reports returned",
            )
            .into());
        }
        let policy = PolicyVerifier {
            model,
            original: o.deployment.as_deref(),
            policy: options.deployment_policy.as_deref(),
        };
        let deployment = if o.deployment.is_some() || options.deployment_policy.is_some() {
            Some(&policy as &dyn DeploymentVerifier)
        } else {
            None
        };
        let results = futures_util::future::join_all(fetched.attestations.iter().map(|report| {
            crate::model::verify_model_with_binding(
                report,
                &fetched.client_binding,
                o.policy.as_ref(),
                o.verifiers(deployment),
                options
                    .uses_ephemeral_model_key()
                    .then_some((model, options.signing_algo)),
            )
        }))
        .await;

        let mut verified = Vec::new();
        let mut first_error = None;

        for result in results {
            match result {
                Ok(report) => verified.push(report),
                Err(error) if options.uses_ephemeral_model_key() => {
                    first_error.get_or_insert(error);
                }
                Err(error) => return Err(error.into()),
            }
        }

        if verified.is_empty() {
            if let Some(error) = first_error {
                return Err(error.into());
            }
        }
        Ok::<_, InferenceError>(verified)
    };
    let model_attestations = model_attestations.await?;
    let selected_index = select_model_index(
        &model_attestations,
        options.signing_algo,
        options.uses_ephemeral_model_key(),
        |count| rand::thread_rng().gen_range(0..count),
    );
    if !model_attestations.is_empty() && selected_index.is_none() {
        return Err(protocol(
            "e2ee.model_public_key_required",
            "no matching verified model public key",
        )
        .into());
    }
    Ok(Arc::new(Session {
        retired_keys: Vec::new(),
        gateway,
        models: model_attestations,
        selected_index,
        verified_at: verified_at(),
        client,
        api,
        ohttp,
    }))
}

fn select_model_index(
    models: &[VerifiedModelAttestation],
    signing_algo: SigningAlgo,
    ephemeral: bool,
    choose: impl FnOnce(usize) -> usize,
) -> Option<usize> {
    let eligible: Vec<_> = models
        .iter()
        .enumerate()
        .filter(|(_, report)| {
            report.evidence.signer.signing_algo == signing_algo
                && report.signing_public_key.is_some()
        })
        .map(|(index, _)| index)
        .collect();

    if ephemeral && eligible.len() > 1 {
        Some(eligible[choose(eligible.len())])
    } else {
        eligible.first().copied()
    }
}

#[cfg(test)]
mod cache_tests {
    use super::*;
    use crate::golden_measurements::tests as golden_measurements;
    use std::future::{poll_fn, Future};

    #[test]
    fn ephemeral_evidence_uses_the_configured_ttl() {
        let mut options = InferenceClientOptions::default();
        assert_eq!(
            options.effective_attestation_ttl(),
            options.attestation_cache_ttl
        );

        options.model_key_mode = Some(crate::ModelKeyMode::Ephemeral);
        assert_eq!(
            options.effective_attestation_ttl(),
            options.attestation_cache_ttl
        );

        options.attestation_cache_ttl = Duration::from_secs(5);
        assert_eq!(options.effective_attestation_ttl(), Duration::from_secs(5));

        options.attestation_cache_ttl = Duration::ZERO;
        assert_eq!(options.effective_attestation_ttl(), Duration::ZERO);
    }

    fn selection_report(seed: u8) -> VerifiedModelAttestation {
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let public_key = hex::encode(key.verifying_key().as_bytes());
        let signer = SigningIdentity {
            signing_algo: SigningAlgo::Ed25519,
            signing_address: public_key.clone(),
        };

        VerifiedModelAttestation {
            report: Arc::new(ModelAttestation {
                dstack_attestation: None,
                key_mode: None,
                model_name: None,
                signing_public_key: Some(public_key.clone()),
                encryption_public_key: None,
                compose_manager_attestation: None,
                evidence: AttestationEvidence {
                    vm_config: None,
                    nonce: String::new(),
                    signer: signer.clone(),
                    intel_quote: String::new(),
                    event_log: AttestationEventLog::Entries(Vec::new()),
                    app_compose: String::new(),
                },
                reported_quote_data: None,
                nvidia_payload: None,
            }),
            signing_public_key: Some(public_key),
            model_key_id: None,
            evidence: VerifiedAttestationEvidence {
                boot_measurements: None,
                signer,
                tcb_status: TcbStatus::UpToDate,
                advisory_ids: Vec::new(),
                deployment: MeasuredDeployment {
                    compose_manager: None,
                    app_compose: String::new(),
                    runtime_measurements: RuntimeMeasurements::default(),
                },
                deployment_provenance: DeploymentProvenanceStatus::NotChecked,
            },
            gpu_evidence: GpuEvidenceStatus::NotProvided,
        }
    }

    #[test]
    fn ephemeral_selection_pins_encryption_and_receipt_signer() {
        use ed25519_dalek::Signer;

        let mut missing_key = selection_report(9);
        missing_key.signing_public_key = None;
        let mut other_algorithm = selection_report(10);
        other_algorithm.evidence.signer.signing_algo = SigningAlgo::Ecdsa;
        let models = vec![
            missing_key,
            selection_report(7),
            other_algorithm,
            selection_report(8),
        ];
        let request = br#"{"model":"test-model"}"#;
        let response = b"{}";
        let text = format!(
            "test-model:{}:{}",
            hex::encode(crate::util::sha256(request)),
            hex::encode(crate::util::sha256(response)),
        );

        for choice in 0..2 {
            let selected_index = select_model_index(&models, SigningAlgo::Ed25519, true, |count| {
                assert_eq!(count, 2);
                choice
            });
            let session = Session {
                models: models.clone(),
                selected_index,
                ..test_session("ab")
            };
            let selected = session.selected_model().unwrap();

            assert_eq!(selected_index, Some(if choice == 0 { 1 } else { 3 }));
            assert_eq!(
                session.model_key().unwrap().public_key,
                selected.signing_public_key.clone().unwrap()
            );
            assert!(std::ptr::eq(selected, session.selected_model().unwrap()));

            for (signer_index, seed) in [7, 8].into_iter().enumerate() {
                let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
                let signature = CompletionSignature {
                    kind: CompletionSignatureKind::ProviderTee,
                    signer: SigningIdentity {
                        signing_algo: SigningAlgo::Ed25519,
                        signing_address: hex::encode(key.verifying_key().as_bytes()),
                    },
                    signed_text: text.clone(),
                    signature: hex::encode(key.sign(text.as_bytes()).to_bytes()),
                };
                let result = verify_model_response(request, response, &signature, selected);

                if signer_index == choice {
                    assert!(result.is_ok());
                } else {
                    assert!(matches!(
                        result,
                        Err(VerificationError::SignatureSignerMismatch)
                    ));
                }
            }
        }

        let no_random = |_| panic!("unexpected random selection");
        assert_eq!(
            select_model_index(&models, SigningAlgo::Ed25519, false, no_random),
            Some(1)
        );
        assert_eq!(
            select_model_index(&models[..2], SigningAlgo::Ed25519, true, no_random),
            Some(1)
        );
        assert_eq!(
            select_model_index(&models[..1], SigningAlgo::Ed25519, true, no_random),
            None
        );
    }

    #[tokio::test]
    async fn reserve_stream_ids_until_drop_or_cache_reset() {
        let (client, _record) = captured_client().await;
        let duplicate = client.reserve_response_id("receipt", 0).await.unwrap_err();
        assert_eq!(duplicate.code(), "api.duplicate_completion_id");

        let first = client
            .reserve_response_id("stream", 0)
            .await
            .unwrap()
            .unwrap();
        let duplicate = client.reserve_response_id("stream", 0).await.unwrap_err();
        assert_eq!(duplicate.code(), "api.duplicate_completion_id");

        drop(first);
        let next = client
            .reserve_response_id("stream", 0)
            .await
            .unwrap()
            .unwrap();
        client.clear_response_cache().await;

        let current = client
            .reserve_response_id("stream", 1)
            .await
            .unwrap()
            .unwrap();
        drop(next);
        assert!(client.reserve_response_id("stream", 1).await.is_err());
        drop(current);
    }

    fn test_session(image: &str) -> Session {
        Session {
            retired_keys: Vec::new(),
            gateway: golden_measurements::gateway(image),
            models: Vec::new(),
            selected_index: None,
            verified_at: 0,
            client: reqwest::Client::new(),
            api: AttestationClient::new(None),
            ohttp: None,
        }
    }

    fn golden_session(image: &str) -> Arc<Session> {
        Arc::new(Session {
            models: vec![golden_measurements::model()],
            ..test_session(image)
        })
    }

    #[tokio::test]
    async fn plaintext_ml_dsa_embeddings_expose_header_id_and_keep_signed_bytes() {
        use serde_json::json;
        use wiremock::{matchers::path, Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let client = InferenceClient::with_options(InferenceClientOptions {
            base_url: format!("{}/tenant/v1", server.uri()),
            signing_algo: SigningAlgo::MlDsa65,
            ..Default::default()
        })
        .unwrap();
        client.inner.state.lock().await.sessions.insert(
            "model".into(),
            (Instant::now(), Arc::new(test_session("ab"))),
        );
        let params = json!({"model":"model"});
        let header_required = Mock::given(path("/tenant/v1/embeddings"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"id":"body","data":[{"embedding":[1]}]})),
            )
            .mount_as_scoped(&server)
            .await;
        assert_eq!(
            client
                .create_embedding(params.clone())
                .await
                .unwrap_err()
                .code(),
            "api.invalid_response"
        );
        drop(header_required);
        for body in [
            r#"{ "data":[{"embedding":[1]}] }"#,
            r#"{ "data":[{"embedding":[1]}], "id":"body" }"#,
        ] {
            let _mock = Mock::given(path("/tenant/v1/embeddings"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("Inference-Id", "header")
                        .set_body_raw(body, "application/json"),
                )
                .mount_as_scoped(&server)
                .await;
            let result = client.create_embedding(params.clone()).await.unwrap();
            assert_eq!(result["id"], "header");
            {
                let state = client.inner.state.lock().await;
                assert!(!state.responses.contains_key("body"));
                let record = state.responses["header"].state.lock().unwrap();
                assert_eq!(record.captured.as_ref().unwrap().response, body.as_bytes());
            }
            client.clear_response_cache().await;
            let request = client.embedding_request(params.clone()).unwrap();
            let response = client.send(request).await.unwrap();
            assert_eq!(response.headers["inference-id"], "header");
            assert_eq!(response.bytes().await.unwrap(), body.as_bytes());
            client.clear_response_cache().await;
        }
    }

    #[tokio::test]
    async fn plaintext_ml_dsa_images_expose_header_id_and_keep_signed_bytes() {
        use serde_json::json;
        use wiremock::{matchers::path, Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let client = InferenceClient::with_options(InferenceClientOptions {
            base_url: format!("{}/tenant/v1", server.uri()),
            signing_algo: SigningAlgo::MlDsa65,
            ..Default::default()
        })
        .unwrap();
        client.inner.state.lock().await.sessions.insert(
            "model".into(),
            (Instant::now(), Arc::new(test_session("ab"))),
        );
        let params = json!({"model":"model"});
        let header_required = Mock::given(path("/tenant/v1/images/generations"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"id":"body","data":[{"b64_json":"AA=="}]})),
            )
            .mount_as_scoped(&server)
            .await;
        assert_eq!(
            client
                .generate_image(params.clone())
                .await
                .unwrap_err()
                .code(),
            "api.invalid_response"
        );
        drop(header_required);
        for body in [
            r#"{ "data":[{"b64_json":"AA=="}] }"#,
            r#"{ "data":[{"b64_json":"AA=="}], "id":"body" }"#,
        ] {
            let _mock = Mock::given(path("/tenant/v1/images/generations"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("Inference-Id", "header")
                        .set_body_raw(body, "application/json"),
                )
                .mount_as_scoped(&server)
                .await;
            let result = client.generate_image(params.clone()).await.unwrap();
            assert_eq!(result["id"], "header");
            {
                let state = client.inner.state.lock().await;
                assert!(!state.responses.contains_key("body"));
                let record = state.responses["header"].state.lock().unwrap();
                assert_eq!(record.captured.as_ref().unwrap().response, body.as_bytes());
            }
            client.clear_response_cache().await;
            let request = client.image_generation_request(params.clone()).unwrap();
            let response = client.send(request).await.unwrap();
            assert_eq!(response.headers["inference-id"], "header");
            assert_eq!(response.bytes().await.unwrap(), body.as_bytes());
            client.clear_response_cache().await;
        }

        for endpoint in ["score", "rerank"] {
            Mock::given(path(format!("/tenant/v1/{endpoint}")))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("Inference-Id", endpoint)
                        .set_body_json(json!({"results":[]})),
                )
                .mount(&server)
                .await;
            let request = client.json_request(endpoint, &params).unwrap();
            client.send(request).await.unwrap().bytes().await.unwrap();
            assert!(client
                .inner
                .state
                .lock()
                .await
                .responses
                .contains_key(endpoint));
        }
    }

    #[tokio::test]
    async fn pinned_gateway_reuses_only_valid_sessions() {
        use wiremock::{matchers::path, Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(path("/v1/attestation/report"))
            .respond_with(ResponseTemplate::new(503))
            .expect(3)
            .mount(&server)
            .await;
        let client = InferenceClient::with_options(InferenceClientOptions {
            base_url: format!("{}/v1", server.uri()),
            e2ee: true,
            signing_algo: SigningAlgo::MlDsa65,
            ..Default::default()
        })
        .unwrap();
        let session = Arc::new(GatewaySession {
            api: AttestationClient::new(None),
            client: reqwest::Client::new(),
            gateway: golden_measurements::gateway("ab"),
            ohttp: None,
            pin_failed: Arc::default(),
        });
        let cached = || (Instant::now(), session.clone());
        client.inner.state.lock().await.gateway = Some(cached());

        let (hit, cache_hit) = client.model_gateway(false).await.unwrap();
        assert!(cache_hit);
        assert!(Arc::ptr_eq(&hit, &session));
        assert!(client.model_gateway(true).await.is_err());

        let expired = Instant::now() - client.inner.options.effective_attestation_ttl();
        client.inner.state.lock().await.gateway = Some((expired, session.clone()));
        assert!(client.model_gateway(false).await.is_err());

        client.inner.state.lock().await.gateway = Some(cached());
        session.pin_failed.store(true, Ordering::Release);
        assert!(client.model_gateway(false).await.is_err());
    }

    pub(super) fn golden_policy_once() -> Arc<dyn GoldenMeasurementsVerifier> {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct AllowOnce(AtomicBool);

        #[async_trait::async_trait]
        impl GoldenMeasurementsVerifier for AllowOnce {
            async fn verify(
                &self,
                gateway: &VerifiedGatewayAttestation,
                models: &[VerifiedModelAttestation],
            ) -> Result<GoldenMeasurementsResult, VerificationError> {
                if self.0.swap(false, Ordering::Relaxed) {
                    return GoldenMeasurementsCatalog::fixture()
                        .verify(gateway, models)
                        .await;
                }
                Err(VerificationError::GoldenMeasurements { reason: "revoked" })
            }
        }

        Arc::new(AllowOnce(AtomicBool::new(true)))
    }

    async fn allow_golden_once(options: InferenceClientOptions) -> InferenceClient {
        let client = InferenceClient::with_options(InferenceClientOptions {
            golden_measurements: Some(golden_policy_once()),
            ..options
        })
        .unwrap();
        client
            .inner
            .state
            .lock()
            .await
            .sessions
            .insert("model".into(), (Instant::now(), golden_session("ab")));
        client
    }

    #[tokio::test]
    async fn system_one_rechecks_golden_before_retry() {
        use wiremock::{matchers::path, Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(path("/v1/systemone"))
            .respond_with(ResponseTemplate::new(503).insert_header("retry-after-ms", "1"))
            .expect(1)
            .mount(&server)
            .await;
        let client = allow_golden_once(InferenceClientOptions {
            base_url: format!("{}/v1", server.uri()),
            max_retries: 1,
            ..Default::default()
        })
        .await;
        let request = serde_json::from_value(serde_json::json!({
            "model": "model", "state": "Hello",
            "questions": {"match": {"type": "noul", "instructions": "Greeting?"}}
        }))
        .unwrap();
        assert!(matches!(
            client.system_one(&request).await,
            Err(InferenceError::Verification(
                VerificationError::GoldenMeasurements { reason: "revoked" }
            ))
        ));
        server.verify().await;
    }

    #[tokio::test]
    async fn cached_evidence_does_not_reuse_a_golden_decision() {
        let client = allow_golden_once(InferenceClientOptions::default()).await;
        assert!(client
            .verify("model")
            .await
            .unwrap()
            .golden_measurements
            .is_some());
        assert!(matches!(
            client.verify("model").await,
            Err(InferenceError::Verification(
                VerificationError::GoldenMeasurements { reason: "revoked" }
            ))
        ));
    }

    #[tokio::test]
    async fn client_propagates_custom_golden_rejection_without_retry() {
        let session = golden_session("ab");
        let client = InferenceClient::with_options(InferenceClientOptions {
            golden_measurements: Some(Arc::new(golden_measurements::Reject)),
            ..Default::default()
        })
        .unwrap();
        let refresh = std::future::ready(Ok(session.clone())).boxed().shared();
        {
            let mut state = client.inner.state.lock().await;
            state
                .sessions
                .insert("model".into(), (Instant::now(), session));
            state
                .pending
                .insert("model".into(), refresh.downgrade().unwrap());
        }
        assert!(matches!(
            client.verify("model").await,
            Err(InferenceError::Verification(
                VerificationError::GoldenMeasurements { reason: "custom" }
            ))
        ));
        assert!(refresh.peek().is_none());
    }

    #[tokio::test]
    async fn golden_refreshes_attestation_and_online_catalog_together() {
        let steps: Vec<Value> =
            serde_json::from_str(include_str!("../../test-fixtures/golden-refresh.json")).unwrap();
        let catalog = GoldenMeasurementsCatalog::fixture();
        for fixed in [false, true] {
            let cache = Arc::new(if fixed {
                DefaultGoldenMeasurementsVerifier::from_catalog(catalog.clone())
            } else {
                DefaultGoldenMeasurementsVerifier::default()
            });
            let client = InferenceClient::with_options(InferenceClientOptions {
                golden_measurements: Some(cache.clone()),
                ..Default::default()
            })
            .unwrap();
            let (mut attestations, mut catalogs) = (0usize, 0usize);
            for step in &steps {
                // Queue both inputs. Only a cache miss or a forced refresh should poll them.
                let att = std::future::ready(Ok(golden_session("ab")))
                    .boxed()
                    .shared();
                client
                    .inner
                    .state
                    .lock()
                    .await
                    .pending
                    .insert("model".into(), att.downgrade().unwrap());
                let download = cache.queue_catalog(catalog.clone()).await;
                let result = client
                    .verify_with_options(
                        "model",
                        VerifyOptions {
                            force_refresh: step["force"].as_bool().unwrap(),
                        },
                    )
                    .await
                    .unwrap();
                assert_eq!(result.golden_measurements.unwrap().digest, catalog.digest());
                attestations += usize::from(att.peek().is_some());
                catalogs += usize::from(download.peek().is_some());
                assert_eq!(step["attestations"], attestations, "{step}");
                assert_eq!(
                    catalogs,
                    if fixed {
                        0
                    } else {
                        step["catalogs"].as_u64().unwrap() as usize
                    },
                    "{step}"
                );
            }
        }
    }

    #[tokio::test]
    async fn golden_mismatch_refreshes_cached_attestation_and_catalog_in_parallel() {
        let cache = Arc::new(DefaultGoldenMeasurementsVerifier::default());
        let client = InferenceClient::with_options(InferenceClientOptions {
            golden_measurements: Some(cache.clone()),
            ..Default::default()
        })
        .unwrap();
        let _initial = cache
            .queue_catalog(GoldenMeasurementsCatalog::fixture())
            .await;
        cache.get(false).await.unwrap();
        let download = cache
            .queue_catalog(GoldenMeasurementsCatalog::fixture())
            .await;
        let (release, wait) = tokio::sync::oneshot::channel();
        let attestation = async move {
            wait.await.unwrap();
            Ok(golden_session("ab"))
        }
        .boxed()
        .shared();
        {
            let mut state = client.inner.state.lock().await;
            state
                .sessions
                .insert("model".into(), (Instant::now(), golden_session("cd")));
            state
                .pending
                .insert("model".into(), attestation.downgrade().unwrap());
        }
        let check = client.verify("model");
        tokio::pin!(check);
        assert!(futures_util::poll!(&mut check).is_pending());
        assert!(
            download.peek().is_some(),
            "catalog should refresh while waiting for the new attestation"
        );
        release.send(()).unwrap();
        assert!(check.await.unwrap().golden_measurements.is_some());
    }

    #[tokio::test]
    async fn static_catalog_refreshes_cached_evidence_and_blocks_mismatched_chat() {
        let server = wiremock::MockServer::start().await;
        let client = InferenceClient::with_options(InferenceClientOptions {
            base_url: format!("{}/v1", server.uri()),
            golden_measurements: Some(Arc::new(GoldenMeasurementsCatalog::fixture())),
            ..Default::default()
        })
        .unwrap();
        client
            .inner
            .state
            .lock()
            .await
            .sessions
            .insert("model".into(), (Instant::now(), golden_session("cd")));
        let pending = std::future::ready(Ok(golden_session("cd")))
            .boxed()
            .shared();
        client
            .inner
            .state
            .lock()
            .await
            .pending
            .insert("model".into(), pending.downgrade().unwrap());
        let error = client
            .create_chat_completion(serde_json::json!({
                "model":"model", "messages":[{"role":"user","content":"test"}]
            }))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            InferenceError::Verification(VerificationError::GoldenMeasurements { reason: "image" })
        ));
        assert!(
            pending.peek().is_some(),
            "cached evidence must be refreshed once"
        );
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    async fn captured_client() -> (InferenceClient, Arc<Record>) {
        let client = InferenceClient::new(None).unwrap();
        let session = golden_session("ab");
        client
            .register(
                "receipt".into(),
                vec![1; 1024],
                vec![2; 1024].into(),
                session,
                false,
                0,
            )
            .await
            .unwrap();
        let record = client.inner.state.lock().await.responses["receipt"].clone();
        (client, record)
    }

    fn verified_result() -> VerifiedCompletionResult {
        VerifiedCompletionResult {
            id: "receipt".into(),
            signature: CompletionSignature {
                kind: CompletionSignatureKind::Gateway,
                signed_text: "fixture hashes".into(),
                signature: "fixture signature".into(),
                signer: SigningIdentity {
                    signing_algo: SigningAlgo::Ed25519,
                    signing_address: "fixture signer".into(),
                },
            },
            attestation: VerifiedCompletionAttestation::Gateway(golden_measurements::gateway("ab")),
            attestations: Vec::new(),
        }
    }

    #[tokio::test]
    async fn terminal_receipts_release_bytes_and_session_but_keep_result_and_expiry() {
        for result in [
            Ok(verified_result()),
            Err(VerificationError::SignatureSignerMismatch.into()),
        ] {
            let (client, record) = captured_client().await;
            let finished = record.finished;
            let (capture, session) = {
                let mut state = record.state.lock().expect("response record mutex poisoned");
                let captured = state.captured.as_ref().unwrap();
                let refs = (Arc::downgrade(captured), Arc::downgrade(&captured.session));
                // Isolate retention from the cryptographic verification covered by integration tests.
                state.verification =
                    Some(futures_util::future::ready(result.clone()).boxed().shared());
                refs
            };
            for _ in 0..2 {
                let actual = client.verify_response("receipt").await;
                match &result {
                    Ok(expected) => assert_eq!(actual.unwrap().id, expected.id),
                    Err(expected) => assert_eq!(actual.unwrap_err().code(), expected.code()),
                }
            }
            assert!(capture.upgrade().is_none());
            assert!(session.upgrade().is_none());
            assert_eq!(record.finished, finished);
            assert!(Arc::ptr_eq(
                &record,
                &client.inner.state.lock().await.responses["receipt"]
            ));
            client.clear_response_cache().await;
            assert_eq!(
                client.verify_response("receipt").await.unwrap_err().code(),
                "api.completion_not_found"
            );
        }
    }

    #[tokio::test]
    async fn terminal_capture_release_cannot_be_cancelled_after_verification() {
        for result in [
            Ok(verified_result()),
            Err(VerificationError::SignatureSignerMismatch.into()),
        ] {
            let (client, record) = captured_client().await;
            let terminal_result = result.clone();
            let verification = async move {
                // Finish verification with no cooperative budget left for an async lock.
                while tokio::task::coop::has_budget_remaining() {
                    tokio::task::coop::consume_budget().await;
                }
                terminal_result
            }
            .boxed()
            .shared();
            let (capture, session) = {
                let mut state = record.state.lock().expect("response record mutex poisoned");
                let captured = state.captured.as_ref().unwrap();
                let refs = (Arc::downgrade(captured), Arc::downgrade(&captured.session));
                state.verification = Some(verification.clone());
                refs
            };
            let mut caller = Box::pin(client.verify_response("receipt"));
            // Dropping a pending caller models timeout/select cancellation at the yield point.
            let _ = poll_fn(|cx| std::task::Poll::Ready(caller.as_mut().poll(cx))).await;
            drop(caller);
            assert!(
                verification.peek().is_some(),
                "verification reached a terminal result"
            );
            assert!(
                capture.upgrade().is_none(),
                "capture retained after terminal verification"
            );
            assert!(session.upgrade().is_none());
            let cached = client.verify_response("receipt").await;
            match result {
                Ok(expected) => assert_eq!(cached.unwrap().id, expected.id),
                Err(expected) => assert_eq!(cached.unwrap_err().code(), expected.code()),
            }
        }
    }

    #[tokio::test]
    async fn retryable_receipts_keep_bytes_for_a_later_lookup() {
        for error in [
            ApiError::HttpStatus {
                resource: ApiResource::CompletionSignature,
                status: 503,
            },
            ApiError::CompletionSignatureUnavailable {
                provider_error_code: "fixture".into(),
                provider_message: "not ready".into(),
            },
        ] {
            let (client, record) = captured_client().await;
            let capture = {
                let mut state = record.state.lock().expect("response record mutex poisoned");
                let captured = state.captured.as_ref().unwrap();
                let refs = Arc::downgrade(captured);
                state.verification = Some(
                    futures_util::future::ready(Err(error.into()))
                        .boxed()
                        .shared(),
                );
                refs
            };
            client.verify_response("receipt").await.unwrap_err();
            assert!(record
                .state
                .lock()
                .expect("response record mutex poisoned")
                .verification
                .is_none());
            assert!(capture.upgrade().is_some());
            record
                .state
                .lock()
                .expect("response record mutex poisoned")
                .verification = Some(
                futures_util::future::ready(Ok(verified_result()))
                    .boxed()
                    .shared(),
            );
            client.verify_response("receipt").await.unwrap();
            assert!(capture.upgrade().is_none());
        }
    }
}
