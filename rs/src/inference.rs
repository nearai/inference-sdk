//! Verified Gateway Chat, shared admission checks, and exact-byte receipts.
use crate::*;
use crate::{
    e2ee::{decode_request, decrypt_response_ctx, invalid_response, remove_e2ee_headers},
    errors::protocol,
};
use futures_util::{
    future::{BoxFuture, Shared, WeakShared},
    stream::BoxStream,
    FutureExt, Stream, StreamExt,
};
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
pub type CreateResponseParams = Value;
pub type CreateMessageParams = Value;

pub type ChatCompletionsStream = BoxStream<'static, Result<Value, InferenceError>>;
pub type ResponsesStream = BoxStream<'static, Result<Value, InferenceError>>;
pub type MessagesStream = BoxStream<'static, Result<Value, InferenceError>>;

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
    Direct(Vec<crate::direct::VerifiedDirectModelAttestation>),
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
pub(crate) enum EvidenceApi {
    Gateway(AttestationClient),
    Direct(crate::direct::DirectAttestationClient),
}
impl EvidenceApi {
    async fn signature(
        &self,
        id: &str,
        algo: SigningAlgo,
    ) -> Result<CompletionSignature, ApiError> {
        match self {
            Self::Gateway(api) => api.fetch_completion_signature(id, Some(algo)).await,
            Self::Direct(api) => api.fetch_completion_signature(id, Some(algo)).await,
        }
    }
}
#[derive(Clone)]
pub(crate) struct Session {
    pub retired_keys: Vec<String>,
    pub gateway: Option<VerifiedGatewayAttestation>,
    pub models: Vec<VerifiedModelAttestation>,
    pub selected_index: Option<usize>,
    pub direct: Option<crate::direct::DirectAttestationVerificationResult>,
    pub verified_at: u64,
    pub client: reqwest::Client,
    pub api: EvidenceApi,
    pub ohttp: Option<crate::OhttpClient>,
}
impl Session {
    #[cfg(test)]
    fn verified_gateway(&self) -> Result<&VerifiedGatewayAttestation, VerificationError> {
        self.gateway
            .as_ref()
            .ok_or(VerificationError::GoldenMeasurements {
                reason: "invalid_evidence",
            })
    }

    fn selected_model(&self) -> Option<&VerifiedModelAttestation> {
        let index = self.selected_index?;
        match &self.direct {
            Some(direct) => direct.attestations.get(index).map(|a| &a.attestation),
            None => self.models.get(index),
        }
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
    pq: Option<Arc<pq::e2ee_v4::Receipt>>,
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
    pq_clients: HashMap<(String, &'static str), Arc<pq::e2ee_v4::Client>>,
    sessions: HashMap<String, (Instant, Arc<Session>)>,
    pending: HashMap<String, PendingSession<Session>>,
    responses: HashMap<String, Arc<Record>>,
    pending_ids: HashMap<String, std::sync::Weak<()>>,
    response_generation: u64,
}
struct Inner {
    model_profile: Option<pq::Profile>,
    options: InferenceClientOptions,
    direct: bool,
    state: Mutex<State>,
}
#[derive(Clone)]
pub struct InferenceClient {
    max_retries: u32,
    inner: Arc<Inner>,
}
struct ResponseCapture {
    inference_id: Option<String>,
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
            let is_v4 = self.enc_ctx.as_ref().is_some_and(|c| c.v4.is_some());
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

    async fn read_json(
        self,
        mut source: ByteStream,
    ) -> Result<(bytes::Bytes, Value), InferenceError> {
        let mut wire = Vec::new();
        while let Some(chunk) = source.next().await {
            wire.extend_from_slice(&chunk?);
        }
        let mut value: Value = serde_json::from_slice(&wire).map_err(|_| invalid_response())?;
        if let Some(ctx) = self.enc_ctx.as_ref() {
            decrypt_response_ctx(&mut value, ctx, false)?;
        }
        let id = self
            .inference_id
            .as_deref()
            .or_else(|| value.get("id").and_then(Value::as_str))
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(invalid_response)?
            .to_owned();
        let wire = bytes::Bytes::from(wire);
        self.register(id, wire.clone()).await?;
        Ok((wire, value))
    }
}

impl InferenceClient {
    pub fn new(api_key: impl Into<Option<String>>) -> Result<Self, InferenceError> {
        Self::with_options(InferenceClientOptions {
            api_key: api_key.into(),
            ..Default::default()
        })
    }
    pub fn with_options(options: InferenceClientOptions) -> Result<Self, InferenceError> {
        Self::create(options, false)
    }
    pub(crate) fn create(
        mut options: InferenceClientOptions,
        direct: bool,
    ) -> Result<Self, InferenceError> {
        options.base_url = crate::cloud_api::parse_base_url(&options.base_url)?.to_string();
        let profile = options.signing_algo.pq_profile();
        let model_profile = profile.filter(|_| options.e2ee);
        if profile.is_some() {
            if direct || options.ohttp || options.e2ee_version != E2eeVersion::V4 {
                return Err(input(
                    "signing_algo",
                    "ML-DSA requires a Gateway client without OHTTP or E2EE v3",
                )
                .into());
            }
            // Authenticate the Gateway independently of the model receipt.
            if options.e2ee {
                options.signing_algo = SigningAlgo::Ed25519;
            }
        }
        #[cfg(test)]
        {
            options.golden_measurements = options
                .golden_measurements
                .map(|v| v.into_client_verifier());
        }
        if options.uses_ephemeral_model_key()
            && (direct || !options.e2ee || options.e2ee_version != E2eeVersion::V4)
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
                direct,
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
        let client = {
            let mut state = self.inner.state.lock().await;
            let key = (model.to_owned(), profile.name());
            if let Some(client) = state.pq_clients.get(&key) {
                client.clone()
            } else {
                let mut client = pq::e2ee_v4::Client::new(
                    options
                        .base_url
                        .parse()
                        .map_err(|_| protocol("input.invalid", "invalid base URL"))?,
                    profile,
                )?;
                client.attestation_cache_ttl = options.attestation_cache_ttl;
                client.headers = options.headers.clone();
                let client = Arc::new(client);
                if state.pq_clients.len() >= 32 {
                    state.pq_clients.clear();
                }
                state.pq_clients.insert(key, client.clone());
                client
            }
        };
        let (selection, model_hit) = client
            .attest(
                model,
                None,
                Some(&gateway.client),
                refresh,
                |report, challenge| pq::e2ee_v4::authenticate(report, challenge, model, options),
            )
            .await?;

        let session = ModelSession {
            gateway,
            client,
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
            let models = session.models()?;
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
                        .verify_attestations(&session.gateway.gateway, session.models()?, &catalog)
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
        payload: Value,
        profile: pq::Profile,
        request_headers: &HeaderMap,
    ) -> Result<(StatusCode, HeaderMap, ChatCompletionsStream), InferenceError> {
        if !matches!(
            path,
            "/v1/chat/completions"
                | "/v1/embeddings"
                | "/v1/rerank"
                | "/v1/score"
                | "/v1/images/generations"
        ) {
            return Err(input("path", "expected an E2EE v4 model endpoint").into());
        }
        let generation = self.inner.state.lock().await.response_generation;
        let model = payload["model"]
            .as_str()
            .ok_or_else(|| input("model", "missing model"))?;
        let mut retries = 0;
        let (mut response, pending, client, gateway, evidence) = loop {
            let ModelSession {
                gateway,
                client,
                selection,
                ..
            } = self.model_transport(model, profile, false).await?;
            let evidence = selection.model.clone().ok_or_else(invalid_response)?;
            let mut attempt = crate::retry::Attempt::default();
            let result = client
                .start(
                    path,
                    &payload,
                    request_headers,
                    &gateway.client,
                    selection,
                    &mut attempt,
                )
                .await;

            if !attempt.wait_for_retry(retries, self.max_retries).await {
                let (response, pending) = result?;
                break (response, pending, client, gateway, evidence);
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
                        yield event;
                    }
                }
                (None, decoder.finish()?)
            } else {
                let wire = pq::e2ee_v4::read_json(response).await?;
                let (value, check) = pending.open_json(&wire)?;
                bind_response_id(&mut id, &value)?;
                (Some(value), check)
            };

            if !id.is_empty() {
                let receipt = pq::e2ee_v4::Receipt {
                    client,
                    http: gateway.client.clone(),
                    pin_failed: gateway.pin_failed.clone(),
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

    async fn send_model(
        &self,
        request: reqwest::Request,
        profile: pq::Profile,
    ) -> Result<InferenceResponse, InferenceError> {
        let path = request.url().path();
        let endpoint = path
            .strip_prefix("/v1/")
            .ok_or_else(|| input("path", "expected v4 endpoint"))?;
        let expected = crate::cloud_api::parse_base_url(self.base_url())?
            .join(endpoint)
            .map_err(|_| input("path", "invalid endpoint"))?;
        if request.method() != reqwest::Method::POST || request.url() != &expected {
            return Err(input("request", "expected a POST to the configured endpoint").into());
        }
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
                let value = value?;
                if stream {
                    yield bytes::Bytes::from(format!("data: {value}\n\n"));
                } else {
                    yield bytes::Bytes::from(value.to_string());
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
                models: vec![session.selection.model.ok_or_else(invalid_response)?],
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
            gateway: session
                .gateway
                .clone()
                .ok_or_else(|| input("client", "expected Gateway client"))?,
            models: session.models.clone(),
            verified_at: session.verified_at,
        })
    }
    pub(crate) async fn session(&self, model: &str) -> Result<Arc<Session>, InferenceError> {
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
            let summary = verify_golden_measurements(
                session.verified_gateway()?,
                &session.models,
                Some(verifier),
            )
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
            .verify_attestations(session.verified_gateway()?, &session.models, &golden)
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
            .verify_attestations(session.verified_gateway()?, &session.models, &golden?)
            .await?;
        Ok((session, Some(summary)))
    }
    pub(crate) async fn session_with_options(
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
                let direct = self.inner.direct;
                let future = async move {
                    if direct {
                        crate::direct::create_session(&owned, options).await
                    } else {
                        create_session(&owned, options).await
                    }
                }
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
        if self.inner.direct || options.e2ee || options.ohttp {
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
        self.json_request("chat/completions", body)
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
        self.json_request("responses", body)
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
        self.json_request("messages", body)
    }

    pub(crate) async fn create_json(
        &self,
        path: &str,
        body: Value,
    ) -> Result<Value, InferenceError> {
        if body.get("stream") == Some(&Value::Bool(true)) {
            return Err(input("stream", "use the streaming creation method").into());
        }
        if let Some(profile) = self.inner.model_profile {
            let (_, _, mut values) = self
                .model_values(&format!("/v1/{path}"), body, profile, &HeaderMap::new())
                .await?;
            return values.next().await.ok_or_else(invalid_response)?;
        }
        let (response, capture) = self.send_creation(path, body).await?;
        if response.has_media_type("text/event-stream") {
            return Err(invalid_response().into());
        }
        let (_, json) = capture.read_json(response.body).await?;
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
                .model_values(&format!("/v1/{path}"), body, profile, &HeaderMap::new())
                .await?;
            return Ok(values);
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
        let (response, capture) = self.exchange(self.json_request(path, body)?).await?;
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

    fn json_request(&self, path: &str, body: Value) -> Result<reqwest::Request, InferenceError> {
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
                let encrypted = capture.enc_ctx.is_some();
                Box::pin(futures_util::stream::once(async move {
                    let (wire, value) = capture.read_json(response.body).await?;
                    Ok(if encrypted {
                        value.to_string().into()
                    } else {
                        wire
                    })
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
        let mut actual = request.url().clone();
        actual.set_query(None);
        let expected = crate::cloud_api::parse_base_url(self.base_url())?
            .join("chat/completions")
            .map_err(|_| input("base_url", "invalid URL"))?;
        let responses = actual
            == crate::cloud_api::parse_base_url(self.base_url())?
                .join("responses")
                .map_err(|_| input("base_url", "invalid URL"))?;
        let messages = actual
            == crate::cloud_api::parse_base_url(self.base_url())?
                .join("messages")
                .map_err(|_| input("base_url", "invalid URL"))?;
        let mut header_id = false;
        let mut text_completion = false;
        if self.inner.options.signing_algo.pq_profile().is_some() {
            let base = crate::cloud_api::parse_base_url(self.base_url())?;
            if request.url().query().is_some() {
                return Err(input("request.url", "unexpected query").into());
            }
            header_id = ["embeddings", "rerank", "score", "images/generations"]
                .iter()
                .any(|path| base.join(path).as_ref() == Ok(&actual));
            text_completion = base.join("completions").as_ref() == Ok(&actual);
        }
        let gateway_only = responses || messages || header_id || text_completion;
        if actual != expected && !gateway_only {
            return Err(input(
                "request.url",
                "expected configured inference creation endpoint",
            )
            .into());
        }
        if gateway_only && (self.inner.direct || self.inner.options.e2ee) {
            return Err(input(
                "request",
                "Responses and Messages require a Gateway client with field-level E2EE disabled",
            )
            .into());
        }
        let parsed = decode_request(&request)?;
        let model = parsed["model"]
            .as_str()
            .ok_or_else(|| input("model", "missing model"))?;
        let session = self.session(model).await?;
        let options = &self.inner.options;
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
            let prepared =
                prepare_e2ee_chat_request_with_version(request, &model_key, options.e2ee_version)?;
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
            let response = session
                .client
                .execute(request)
                .await
                .map_err(|e| attempt.transport(e, ApiResource::Completion))?;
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

            let replica_unavailable =
                serde_json::from_slice::<Value>(&body)
                    .ok()
                    .is_some_and(|value| {
                        value.pointer("/error/code").and_then(Value::as_str)
                            == Some("ephemeral_replica_unavailable")
                    });
            if is_stale_model_key(&body) || replica_unavailable {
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
            owner: self.clone(),
            mode,
            session,
            enc_ctx,
            request_body,
            generation,
        };
        if response.status.is_success() {
            if let Some(v4_ctx) = capture.enc_ctx.as_ref().and_then(|c| c.v4.as_ref()) {
                let expected = if v4_ctx.outer_stream {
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
    pub(crate) async fn register(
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
                        let signature = session.api.signature(&id, algo).await?;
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
                                let gateway = session.gateway.as_ref().ok_or(
                                    VerificationError::SignatureKindMismatch {
                                        expected: CompletionSignatureKind::ProviderTee,
                                        actual: signature.kind,
                                    },
                                )?;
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
                                if let Some(direct) = &session.direct {
                                    let matching = direct
                                        .attestations
                                        .iter()
                                        .filter(|a| {
                                            crate::direct::same_signer(
                                                &a.attestation.evidence.signer,
                                                &selected_model_attestation.evidence.signer,
                                            )
                                        })
                                        .cloned()
                                        .collect();
                                    VerifiedCompletionAttestation::Direct(matching)
                                } else {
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

fn is_stale_model_key(body: &[u8]) -> bool {
    serde_json::from_slice::<Value>(body)
        .ok()
        .is_some_and(|error| {
            error.pointer("/error/code").and_then(Value::as_str) == Some("stale_model_key")
        })
}

pub(crate) fn verified_at() -> u64 {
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
    pub model: &'a str,
    pub original: Option<&'a dyn DeploymentVerifier>,
    pub policy: Option<&'a dyn DeploymentPolicy>,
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
    client: Arc<pq::e2ee_v4::Client>,
    selection: pq::e2ee_v4::Selection,
    #[cfg(test)]
    golden_measurements: Option<GoldenMeasurementsResult>,
}

#[cfg(test)]
impl ModelSession {
    fn models(&self) -> Result<&[VerifiedModelAttestation], InferenceError> {
        let model = self.selection.model.as_ref().ok_or_else(invalid_response)?;
        Ok(std::slice::from_ref(model))
    }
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
                None,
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
        gateway: Some(gateway),
        models: model_attestations,
        selected_index,
        direct: None,
        verified_at: verified_at(),
        client,
        api: EvidenceApi::Gateway(api),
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
                retired_keys: Vec::new(),
                gateway: None,
                models: models.clone(),
                selected_index,
                direct: None,
                verified_at: 0,
                client: reqwest::Client::new(),
                api: EvidenceApi::Gateway(AttestationClient::new(None)),
                ohttp: None,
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

    fn empty_session() -> Session {
        Session {
            retired_keys: Vec::new(),
            gateway: None,
            models: Vec::new(),
            selected_index: None,
            direct: None,
            verified_at: 0,
            client: reqwest::Client::new(),
            api: EvidenceApi::Gateway(AttestationClient::new(None)),
            ohttp: None,
        }
    }

    fn golden_session(image: &str) -> Arc<Session> {
        Arc::new(Session {
            gateway: Some(golden_measurements::gateway(image)),
            models: vec![golden_measurements::model()],
            ..empty_session()
        })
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

    async fn allow_golden_once(options: InferenceClientOptions) -> InferenceClient {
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

        let client = InferenceClient::with_options(InferenceClientOptions {
            golden_measurements: Some(Arc::new(AllowOnce(AtomicBool::new(true)))),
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
    async fn direct_catalog_refreshes_cached_evidence_and_blocks_mismatched_chat() {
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
        let session = Arc::new(empty_session());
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
                kind: CompletionSignatureKind::ProviderTee,
                signed_text: "fixture hashes".into(),
                signature: "fixture signature".into(),
                signer: SigningIdentity {
                    signing_algo: SigningAlgo::Ed25519,
                    signing_address: "fixture signer".into(),
                },
            },
            attestation: VerifiedCompletionAttestation::Direct(Vec::new()),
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
