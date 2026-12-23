//! Request preparation and execution shared by client and standalone calls.
pub(crate) mod e2ee;
mod embeddings;
mod endpoints;
mod execute;
mod options;
pub(crate) mod protocol;
mod request;
mod standalone;
pub(crate) mod systemone;

pub use options::*;
pub use standalone::*;

use crate::{
    cloud_api::CloudApiClient,
    receipts::{ReceiptBinding, Receipts, ResponseCapture, SignerPolicy},
    session::{Session, Sessions},
    utils::errors::{input, invalid_api_input, protocol},
    *,
};
use e2ee::remove_e2ee_headers;
pub(crate) use endpoints::Endpoint;
use execute::Exchange;
use futures_util::{stream::BoxStream, StreamExt};
use protocol::{decode_request, invalid_response};
use request::Operation;
use reqwest::{
    header::{HeaderMap, HeaderValue},
    StatusCode,
};
use serde_json::Value;
use std::{sync::Arc, time::Duration};

pub type CreateChatCompletionParams = Value;
pub type CreateEmbeddingParams = Value;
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
        let bytes = self.bytes().await?;
        serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes))
            .map_err(|_| invalid_response().into())
    }
}

#[derive(Clone)]
pub(crate) struct Inference {
    pub(crate) request: RequestOptions,
    pub(crate) options: Arc<InferenceClientOptions>,
    pub(crate) sessions: Arc<Sessions>,
    pub(crate) receipts: Receipts,
}

impl Inference {
    pub(crate) fn new(
        options: InferenceClientOptions,
        request: RequestOptions,
        receipts: Receipts,
    ) -> Self {
        let options = Arc::new(options);
        Self {
            request,
            sessions: Arc::new(Sessions::new(options.clone())),
            options,
            receipts,
        }
    }

    fn max_retries(&self) -> u32 {
        self.request.max_retries.unwrap_or(self.options.max_retries)
    }

    pub(crate) fn base_url(&self) -> &str {
        &self.options.base_url
    }
}
