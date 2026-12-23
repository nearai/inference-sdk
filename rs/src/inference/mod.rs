//! Request preparation and execution shared by client and standalone calls.
pub(crate) mod e2ee;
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
use execute::Exchange;
use futures_util::{stream::BoxStream, StreamExt};
use protocol::{decode_request, invalid_response};
use request::{Endpoint, Operation};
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
    pub(crate) fn create(
        mut options: InferenceClientOptions,
        request: RequestOptions,
        receipts: Receipts,
    ) -> Result<Self, InferenceError> {
        options.base_url = crate::cloud_api::parse_base_url(&options.base_url)?.to_string();
        if options.ohttp && options.signing_algo != SigningAlgo::Ed25519 {
            return Err(invalid_api_input(
                "signing_algo",
                "unsupported_value",
                Some("ed25519 when OHTTP is enabled".into()),
                Some(options.signing_algo.to_string()),
            )
            .into());
        }
        if options.uses_ephemeral_model_key()
            && (!options.e2ee || options.e2ee_version != E2eeVersion::V4)
        {
            return Err(invalid_api_input(
                "model_key_mode",
                "unsupported_value",
                Some("ephemeral with model E2EE v4 through the Gateway".into()),
                None,
            )
            .into());
        }
        options.resolve_verifiers();
        if let Some(key) = &options.api_key {
            options.headers.insert(
                "authorization",
                HeaderValue::from_str(&format!("Bearer {key}"))
                    .map_err(|_| input("api_key", "invalid header"))?,
            );
            options.headers.remove("api-key");
        }
        let options = Arc::new(options);
        Ok(Self {
            request,
            sessions: Arc::new(Sessions::new(options.clone())),
            options,
            receipts,
        })
    }

    fn max_retries(&self) -> u32 {
        self.request.max_retries.unwrap_or(self.options.max_retries)
    }

    pub(crate) fn base_url(&self) -> &str {
        &self.options.base_url
    }
}
