//! Request preparation and execution shared by client and standalone calls.
mod api;
mod execute;
mod json;
mod options;
mod plan;
pub(crate) mod protocol;
mod request;
mod standalone;
pub(crate) mod systemone;
mod target;

pub use api::*;
pub use options::*;
pub use standalone::*;

use crate::encryption::remove_e2ee_headers;
use crate::{
    client::Sessions,
    cloud_api::CloudApiClient,
    response::{ReceiptBinding, Receipts, ResponseCapture, SignerPolicy},
    utils::errors::{input, invalid_api_input, protocol},
    *,
};
use execute::Exchange;
use futures_util::{stream::BoxStream, StreamExt};
pub(crate) use plan::Endpoint;
use plan::InferencePlan;
use protocol::{decode_request, invalid_response};
use request::Operation;
use reqwest::{
    header::{HeaderMap, HeaderValue},
    StatusCode,
};
use serde_json::Value;
use std::{sync::Arc, time::Duration};
use target::Route;

pub type CreateChatCompletionParams = Value;
pub type ChatCompletion = Value;
pub type ChatCompletionChunk = Value;
pub type ChatCompletionsStream = BoxStream<'static, Result<ChatCompletionChunk, InferenceError>>;

pub type CreateEmbeddingParams = Value;
pub type CreateEmbeddingResponse = Value;

pub type GenerateImageParams = Value;
pub type ImagesResponse = Value;

pub type CreateResponseParams = Value;
pub type Response = Value;
pub type ResponseStreamEvent = Value;
pub type ResponsesStream = BoxStream<'static, Result<ResponseStreamEvent, InferenceError>>;

pub type CreateMessageParams = Value;
pub type Message = Value;
pub type RawMessageStreamEvent = Value;
pub type MessagesStream = BoxStream<'static, Result<RawMessageStreamEvent, InferenceError>>;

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
        let bytes = self.bytes().await?;
        serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes))
            .map_err(|_| invalid_response().into())
    }
}

#[derive(Clone)]
pub(crate) struct Inference {
    pub(crate) request: RequestOptions,
    pub(crate) receipts: Receipts,
    options: Arc<SendOptions>,
}

struct SendOptions {
    signing_algo: Option<SigningAlgo>,
    route: Route,
    base_url: String,
    headers: HeaderMap,
    max_retries: u32,
    e2ee: bool,
    e2ee_version: E2eeVersion,
    model_key_mode: Option<ModelKeyMode>,
    ohttp: bool,
}

impl SendOptions {
    fn is_pq(&self) -> bool {
        self.signing_algo
            .and_then(SigningAlgo::pq_profile)
            .is_some()
    }

    fn uses_ephemeral_model_key(&self) -> bool {
        self.model_key_mode == Some(ModelKeyMode::Ephemeral)
    }
}

impl Inference {
    pub(crate) fn new(options: &InferenceClientOptions, sessions: Arc<Sessions>) -> Self {
        Self {
            request: RequestOptions::default(),
            receipts: Receipts::new(options.response_cache_ttl),
            options: Arc::new(SendOptions {
                route: Route::Client(sessions),
                signing_algo: Some(options.signing_algo),
                base_url: options.base_url.clone(),
                headers: options.headers.clone(),
                max_retries: options.max_retries,
                e2ee: options.e2ee,
                e2ee_version: options.e2ee_version,
                model_key_mode: options.model_key_mode,
                ohttp: options.ohttp,
            }),
        }
    }

    fn max_retries(&self) -> u32 {
        self.request.max_retries.unwrap_or(self.options.max_retries)
    }

    pub(crate) fn base_url(&self) -> &str {
        &self.options.base_url
    }
}
