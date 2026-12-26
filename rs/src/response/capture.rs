use super::{records::Record, verify::CapturedResponse, ReceiptBinding, Receipts};
use crate::{
    encryption::ResponseContext,
    inference::{protocol::json_bytes, Endpoint},
    transport::sse::{SseDecoder, SseOutput, SseStream},
    ApiError, ApiResource, ApiTransportReason, ByteStream, InferenceError,
};
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use serde_json::Value;
use std::sync::Arc;

pub(crate) struct ResponseCapture {
    pub(crate) header_id: Option<String>,
    pub(crate) receipts: Receipts,
    pub(crate) endpoint: Endpoint,
    pub(crate) binding: ReceiptBinding,
    pub(crate) enc_ctx: Option<ResponseContext>,
    pub(crate) generation: u64,
}

// The stream has exactly one writer. Dropping the reader settles any pending
// receipt locally, even when no other task is currently awaiting verification.
#[derive(Default)]
struct StreamReceipt(Option<Arc<Record>>);

impl StreamReceipt {
    fn fail(&mut self, error: &InferenceError) {
        if let Some(record) = self.0.take() {
            record.finish(Err(error.clone()));
        }
    }
}

impl Drop for StreamReceipt {
    fn drop(&mut self) {
        self.fail(
            &ApiError::Transport {
                resource: ApiResource::Completion,
                reason: ApiTransportReason::ResponseBody,
            }
            .into(),
        );
    }
}

impl ResponseCapture {
    pub(crate) fn records<T: SseOutput + Send>(
        self,
        mut source: ByteStream,
    ) -> impl Stream<Item = Result<T, InferenceError>> + Send {
        async_stream::try_stream! {
            let receipts = &self.receipts;
            let mut wire = receipts.enabled().then(Vec::new);
            let mut receipt = StreamReceipt::default();
            let mut decoder = SseDecoder::default();
            let mut events = SseStream::new(self.endpoint.sse_mode()?);
            let is_v4 = self.enc_ctx.as_ref().is_some_and(|c| c.v4().is_some());
            let mut terminal = None;
            loop {
                let chunk = source.next().await.transpose().inspect_err(|e| receipt.fail(e))?;
                let eof = chunk.is_none();
                let bytes = chunk.as_deref().unwrap_or_default();
                if let Some(wire) = &mut wire {
                    wire.extend_from_slice(bytes);
                }
                // Tail bytes are signed but invisible. v4 also authenticates the
                // end frame and rejects non-whitespace after its sentinel.
                if is_v4 || !events.is_terminal() {
                    for record in decoder.push(bytes, eof) {
                        let output = events.transform::<T>(record, self.enc_ctx.as_ref())
                            .inspect_err(|e| receipt.fail(e))?;
                        if wire.is_some() && receipt.0.is_none() {
                            if let Some(id) = events.receipt_id() {
                                receipt.0 = receipts.reserve(id, self.generation)?;
                                if receipt.0.is_none() {
                                    wire = None;
                                }
                            }
                        }
                        if !is_v4 && events.is_terminal() {
                            terminal = output;
                            break;
                        }
                        if let Some(item) = output { yield item; }
                    }
                    if !events.is_terminal() {
                        decoder.validate_pending().inspect_err(|e| receipt.fail(e))?;
                    }
                }
                if eof { break; }
            }
            events.finish(is_v4).inspect_err(|e| receipt.fail(e))?;
            if let (Some(record), Some(wire)) = (receipt.0.take(), wire) {
                record.finish(Ok(CapturedResponse {binding: self.binding, response: wire.into()}));
            }
            if is_v4 {
                terminal = T::control(b"data: [DONE]\n\n".to_vec());
            }
            if let Some(item) = terminal { yield item; }
        }
    }

    pub(crate) async fn read_json(
        self,
        mut source: ByteStream,
    ) -> Result<(Value, Option<Bytes>), InferenceError> {
        let mut wire = Vec::new();
        while let Some(chunk) = source.next().await {
            wire.extend_from_slice(&chunk?);
        }
        let wire = Bytes::from(wire);
        let (mut value, raw) = match &self.enc_ctx {
            Some(ctx) => ctx.decrypt_json(&wire)?,
            None => (
                serde_json::from_slice(json_bytes(&wire))
                    .map_err(|_| self.endpoint.invalid_response())?,
                Some(wire.clone()),
            ),
        };
        let id = self
            .endpoint
            .receipt_id(&value, self.header_id.as_deref())?;
        self.receipts
            .register(id, self.generation, self.binding, wire)?;
        // Only the parsed result exposes the Gateway ID. Raw HTTP keeps the signed bytes.
        if let Some(id) = self.header_id {
            value["id"] = Value::String(id);
        }
        Ok((value, raw))
    }
}
