//! Reusable client and request-specific handles sharing the same sessions and receipts.
use crate::{
    cloud_api::CloudApiClient,
    inference::{Endpoint, Inference},
    receipts::Receipts,
    *,
};
use reqwest::header::HeaderMap;
use serde_json::Value;
use std::sync::Arc;

/// A reusable inference context with a per-model session cache and an ID-indexed receipt store.
#[derive(Clone)]
pub struct InferenceClient {
    pub(crate) inference: Inference,
    // Public lookups never use a session's pinned connection.
    models: Arc<CloudApiClient>,
}

impl InferenceClient {
    pub fn new(api_key: impl Into<Option<String>>) -> Result<Self, InferenceError> {
        Self::with_options(InferenceClientOptions {
            api_key: api_key.into(),
            ..Default::default()
        })
    }

    pub fn with_options(options: InferenceClientOptions) -> Result<Self, InferenceError> {
        let options = options.resolve()?;
        let receipts = Receipts::new(options.response_cache_ttl);
        let inference = Inference::new(options, RequestOptions::default(), receipts);
        Ok(Self {
            models: Arc::new(inference.options.api_client()?),
            inference,
        })
    }

    /// Override inference sends on a handle sharing the original session and receipt caches.
    pub fn with_request_options(&self, request: RequestOptions) -> Self {
        let mut handle = self.clone();
        handle.inference.request = request;
        handle
    }

    pub fn with_max_retries(&self, count: u32) -> Self {
        self.with_request_options(RequestOptions {
            max_retries: Some(count),
            ..self.inference.request.clone()
        })
    }

    pub fn base_url(&self) -> &str {
        self.inference.base_url()
    }

    pub async fn verify_response(
        &self,
        id: &str,
    ) -> Result<VerifiedCompletionResult, InferenceError> {
        self.inference.receipts.verify(id).await
    }

    /// Send a buffered POST to a configured inference endpoint. HTTP errors
    /// retain their status, headers and body in the returned [`InferenceResponse`].
    pub async fn send(
        &self,
        request: reqwest::Request,
    ) -> Result<InferenceResponse, InferenceError> {
        self.inference.send(request).await
    }

    pub async fn clear_response_cache(&self) {
        self.inference.receipts.clear();
    }

    /// List the models available to this Gateway client.
    pub async fn list_models(&self) -> Result<crate::ModelList, InferenceError> {
        Ok(self.models.fetch_model_list().await?)
    }

    /// Read one page of the public model catalog with pricing and capabilities.
    pub async fn list_model_catalog(
        &self,
        params: crate::ModelCatalogParams,
    ) -> Result<crate::ModelCatalog, InferenceError> {
        Ok(self.models.fetch_model_catalog(params).await?)
    }

    /// Retrieve the catalog entry for one model, including pricing and capabilities.
    pub async fn retrieve_model(
        &self,
        model: &str,
    ) -> Result<crate::ModelCatalogEntry, InferenceError> {
        Ok(self.models.fetch_model_catalog_entry(model).await?)
    }

    #[deprecated(note = "use verify_deployment")]
    pub async fn verify(
        &self,
        model: &str,
    ) -> Result<AttestationVerificationResult, InferenceError> {
        self.verify_deployment(model).await
    }
    #[deprecated(note = "use verify_deployment_with_options")]
    pub async fn verify_with_options(
        &self,
        model: &str,
        options: VerifyOptions,
    ) -> Result<AttestationVerificationResult, InferenceError> {
        self.verify_deployment_with_options(model, options).await
    }

    pub async fn verify_deployment(
        &self,
        model: &str,
    ) -> Result<AttestationVerificationResult, InferenceError> {
        self.verify_deployment_with_options(model, VerifyOptions::default())
            .await
    }

    pub async fn verify_deployment_with_options(
        &self,
        model: &str,
        options: VerifyOptions,
    ) -> Result<AttestationVerificationResult, InferenceError> {
        self.inference
            .sessions
            .verify_deployment(model, options)
            .await
    }

    #[deprecated(note = "use create_chat_completion instead")]
    pub async fn chat_completions(&self, body: Value) -> Result<Value, InferenceError> {
        self.inference.create_json(Endpoint::Chat, body).await
    }

    pub async fn create_chat_completion(
        &self,
        body: CreateChatCompletionParams,
    ) -> Result<Value, InferenceError> {
        self.inference.create_json(Endpoint::Chat, body).await
    }

    /// Stream decoded Chat completion chunks.
    pub async fn create_chat_completion_stream(
        &self,
        body: CreateChatCompletionParams,
    ) -> Result<ChatCompletionsStream, InferenceError> {
        self.inference.create_stream(Endpoint::Chat, body).await
    }

    pub fn chat_request(
        &self,
        body: CreateChatCompletionParams,
    ) -> Result<reqwest::Request, InferenceError> {
        self.inference.json_request(Endpoint::Chat, body)
    }

    /// Create a non-streaming embedding list. Use its ID, when present, to verify the receipt.
    pub async fn create_embedding(
        &self,
        body: CreateEmbeddingParams,
    ) -> Result<Value, InferenceError> {
        self.inference.create_json(Endpoint::Embeddings, body).await
    }

    pub fn embedding_request(
        &self,
        body: CreateEmbeddingParams,
    ) -> Result<reqwest::Request, InferenceError> {
        self.inference.json_request(Endpoint::Embeddings, body)
    }

    pub async fn create_response(
        &self,
        body: CreateResponseParams,
    ) -> Result<Value, InferenceError> {
        self.inference.create_json(Endpoint::Responses, body).await
    }

    /// Stream decoded Responses events.
    pub async fn create_response_stream(
        &self,
        body: CreateResponseParams,
    ) -> Result<ResponsesStream, InferenceError> {
        self.inference
            .create_stream(Endpoint::Responses, body)
            .await
    }

    pub fn response_request(
        &self,
        body: CreateResponseParams,
    ) -> Result<reqwest::Request, InferenceError> {
        self.inference.json_request(Endpoint::Responses, body)
    }

    pub async fn create_message(&self, body: CreateMessageParams) -> Result<Value, InferenceError> {
        self.inference.create_json(Endpoint::Messages, body).await
    }

    /// Stream decoded Messages events.
    pub async fn create_message_stream(
        &self,
        body: CreateMessageParams,
    ) -> Result<MessagesStream, InferenceError> {
        self.inference.create_stream(Endpoint::Messages, body).await
    }

    pub fn message_request(
        &self,
        body: CreateMessageParams,
    ) -> Result<reqwest::Request, InferenceError> {
        self.inference.json_request(Endpoint::Messages, body)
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
        self.inference.system_one(request, headers).await
    }
}
