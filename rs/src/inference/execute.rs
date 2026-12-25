//! Request attempts share the wire protocol. Only client attempts resolve verified sessions.
use super::*;
use crate::inference::e2ee::ResponseContext;
use crate::transport::{retry::Attempt, Transport};

pub(super) struct Exchange {
    pub response: InferenceResponse,
    pub binding: ReceiptBinding,
    pub generation: u64,
    pub enc_ctx: Option<ResponseContext>,
}

impl Inference {
    pub(super) fn apply_headers(&self, request: &mut reqwest::Request, endpoint: Endpoint) {
        let defaults = &self.options.headers;
        let mut headers = defaults.clone();
        headers.extend(self.request.headers.clone());
        headers.extend(std::mem::take(request.headers_mut()));
        for name in ["authorization", "api-key", "x-api-key"] {
            headers.remove(name);
            if let Some(value) = defaults.get(name) {
                headers.insert(name, value.clone());
            }
        }
        if endpoint == Endpoint::Messages {
            headers
                .entry("anthropic-version")
                .or_insert(HeaderValue::from_static("2023-06-01"));
        }
        headers.insert("accept-encoding", HeaderValue::from_static("identity"));
        for name in ["host", "transfer-encoding", "trailer"] {
            headers.remove(name);
        }
        *request.headers_mut() = headers;
        if let Some(timeout) = self.request.timeout {
            *request.timeout_mut() = Some(timeout);
        }
    }

    /// Send a buffered request to one of the configured inference endpoints. Authentication
    /// is always supplied by this client, including evidence and signature calls.
    pub(crate) async fn send(
        &self,
        request: reqwest::Request,
    ) -> Result<InferenceResponse, InferenceError> {
        let endpoint = Endpoint::resolve(&request, self.base_url())?;
        if endpoint == Endpoint::SystemOne {
            return self.raw_system_one(request).await;
        }
        let (mut response, capture) = self.exchange(request, endpoint).await?;
        if response.status.is_success() {
            response.body = if response.has_media_type("text/event-stream") {
                Box::pin(capture.records(response.body))
            } else {
                Box::pin(futures_util::stream::once(async move {
                    let (value, raw) = capture.read_json(response.body).await?;
                    // Only v3 transforms individual JSON fields.
                    Ok(raw.unwrap_or_else(|| value.to_string().into()))
                }))
            };
        }
        Ok(response)
    }

    pub(super) async fn exchange(
        &self,
        mut request: reqwest::Request,
        endpoint: Endpoint,
    ) -> Result<(InferenceResponse, ResponseCapture), InferenceError> {
        let generation = self.receipts.generation();
        self.apply_headers(&mut request, endpoint);
        let operation = Operation::parse(request, endpoint, &self.options)?;
        let Exchange {
            mut response,
            binding,
            generation,
            enc_ctx,
        } = self.send_with_retries(operation, generation).await?;
        let capture = ResponseCapture {
            header_id: endpoint.header_receipt_id(&self.options, &response)?,
            receipts: self.receipts.clone(),
            endpoint,
            binding,
            enc_ctx,
            generation,
        };
        if response.status.is_success() {
            if endpoint == Endpoint::Embeddings {
                embeddings::validate_response(&response)?;
            }
            if let Some(v4_ctx) = capture.enc_ctx.as_ref().and_then(|c| c.v4()) {
                if v4_ctx.is_pq() {
                    response.body = crate::pq::e2ee_v4::bounded_response(response.body);
                }
                let expected = if v4_ctx.streaming() {
                    "text/event-stream"
                } else {
                    "application/json"
                };
                if !response.has_media_type(expected) {
                    return Err(crate::utils::errors::protocol(
                        "e2ee.decryption_failed",
                        "response content type does not match request stream mode",
                    )
                    .into());
                }
            }
            crate::inference::protocol::remove_body_headers(&mut response.headers);
        }
        Ok((response, capture))
    }

    pub(super) async fn send_with_retries(
        &self,
        operation: Operation,
        generation: u64,
    ) -> Result<Exchange, InferenceError> {
        crate::cloud_api::validate_model_id(&operation.model)?;
        let mut index = 0;
        loop {
            let session;
            let (transport, model_key, managed) = match &self.options.route {
                Route::Client(sessions) => {
                    session = sessions
                        .for_request(&operation.model, operation.endpoint.pin_model_key())
                        .await?;
                    (
                        &session.transport,
                        session.model_key(),
                        Some((sessions, &session)),
                    )
                }
                Route::Standalone {
                    transport,
                    model_key,
                } => (transport.as_ref(), model_key.clone(), None),
            };
            let model_key = model_key.filter(|_| operation.endpoint.pin_model_key());
            let (request, enc_ctx) = operation.prepare(&self.options, model_key.as_ref())?;
            let request_body = if self.receipts.enabled() {
                request
                    .body()
                    .and_then(reqwest::Body::as_bytes)
                    .ok_or_else(|| input("body", "buffered body required"))?
                    .to_vec()
            } else {
                Vec::new()
            };
            if let Some((_, session)) = managed {
                session.check_pin()?;
            }
            let mut attempt = Attempt::default();
            let mut result = transport
                .send_attempt(request, operation.endpoint.resource(), &mut attempt)
                .await;
            if let Some((_, session)) = managed {
                session.check_pin()?;
            }
            if let Ok(response) = &mut result {
                attempt.status(response.status, &response.headers);
                if self.options.uses_ephemeral_model_key()
                    && (managed.is_some() || self.options.is_pq())
                    && rejected_key(response, self.options.is_pq()).await?
                {
                    if self.options.is_pq() {
                        // ML-DSA retirements require a new caller-initiated request.
                        attempt.delay = None;
                    }
                    if let Some((sessions, session)) = managed {
                        sessions.reject_key(&operation.model, session).await;
                    }
                }
            }
            match attempt.delay {
                Some(delay) if index < self.max_retries() => {
                    drop(result);
                    delay.sleep(index).await;
                    index += 1;
                }
                _ => {
                    return Ok(Exchange {
                        response: result?,
                        generation,
                        binding: ReceiptBinding {
                            request: request_body,
                            signing_algo: self.options.signing_algo,
                            context: enc_ctx
                                .as_ref()
                                .and_then(ResponseContext::v4)
                                .map(|v4| v4.response_context()),
                            session: managed.map(|(_, session)| session.clone()),
                            model_key,
                            policy: operation.endpoint.signer_policy(&self.options),
                        },
                        enc_ctx,
                    })
                }
            }
        }
    }
}

impl Transport {
    async fn send_attempt(
        &self,
        request: reqwest::Request,
        resource: ApiResource,
        attempt: &mut Attempt,
    ) -> Result<InferenceResponse, InferenceError> {
        let client = match self {
            Self::Http(client) => client,
            Self::Ohttp(ohttp) => return ohttp.send_attempt(request, attempt).await,
        };
        let response = client
            .execute(request)
            .await
            .map_err(|e| attempt.transport(e, resource))?;
        Ok(InferenceResponse {
            status: response.status(),
            headers: response.headers().clone(),
            body: Box::pin(response.bytes_stream().map(move |chunk| {
                chunk.map_err(|_| {
                    ApiError::Transport {
                        resource,
                        reason: ApiTransportReason::ResponseBody,
                    }
                    .into()
                })
            })),
        })
    }
}

// An interrupted error body can still permit an HTTP retry. It cannot retire a key.
async fn rejected_key(response: &mut InferenceResponse, pq: bool) -> Result<bool, InferenceError> {
    if !matches!(response.status.as_u16(), 409 | 429 | 503) {
        return Ok(false);
    }
    let mut body = Vec::new();
    while let Some(part) = response.body.next().await {
        match part {
            Ok(bytes) if pq && body.len() + bytes.len() > 64 << 10 => {
                return Err(ApiError::BodyTooLarge {
                    resource: ApiResource::Completion,
                }
                .into());
            }
            Ok(bytes) => body.extend_from_slice(&bytes),
            Err(error) => {
                response.body = Box::pin(futures_util::stream::once(async { Err(error) }));
                return Ok(false);
            }
        }
    }
    let rejected = match replica_error_code(&body).as_deref() {
        Some("stale_model_key") => !pq || response.status == StatusCode::CONFLICT,
        Some("ephemeral_replica_unavailable") => !pq || response.status != StatusCode::CONFLICT,
        _ => false,
    };
    response.body = Box::pin(futures_util::stream::once(async move { Ok(body.into()) }));
    Ok(rejected)
}

pub(super) fn replica_error_code(body: &[u8]) -> Option<String> {
    let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
    let error: Value = serde_json::from_slice(body).ok()?;
    error.pointer("/error/code")?.as_str().map(str::to_owned)
}
