//! One parsed operation can make several attempts. Each attempt binds to its own session.
use super::*;
use crate::inference::e2ee::ResponseContext;
use crate::transport::retry::Attempt;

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
            if let Some(v4_ctx) = capture.enc_ctx.as_ref().and_then(|c| c.v4.as_ref()) {
                let expected = if v4_ctx.outer_stream {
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
        let mut index = 0;
        loop {
            let session = self.sessions.for_request(&operation.model).await?;
            let (request, enc_ctx) = operation.prepare(&self.options, &session)?;
            let request_body = if self.receipts.enabled() {
                request
                    .body()
                    .and_then(reqwest::Body::as_bytes)
                    .ok_or_else(|| input("body", "buffered body required"))?
                    .to_vec()
            } else {
                Vec::new()
            };
            let mut attempt = Attempt::default();
            let mut result = send_once(
                &session,
                request,
                operation.endpoint.resource(),
                &mut attempt,
            )
            .await;
            if let Ok(response) = &mut result {
                attempt.status(response.status, &response.headers);
                if self.options.uses_ephemeral_model_key() && rejected_key(response).await {
                    self.sessions.reject_key(&operation.model, &session).await;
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
                            session,
                            algo: self.options.signing_algo,
                            policy: operation.endpoint.signer_policy(&self.options),
                        },
                        enc_ctx,
                    })
                }
            }
        }
    }
}

async fn send_once(
    session: &Session,
    request: reqwest::Request,
    resource: ApiResource,
    attempt: &mut Attempt,
) -> Result<InferenceResponse, InferenceError> {
    if let Some(ohttp) = &session.ohttp {
        return ohttp.send_attempt(request, attempt).await;
    }
    let response = session
        .client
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

// An interrupted error body can still permit an HTTP retry. It cannot retire a key.
async fn rejected_key(response: &mut InferenceResponse) -> bool {
    if !matches!(response.status.as_u16(), 409 | 429 | 503) {
        return false;
    }
    let mut body = Vec::new();
    while let Some(part) = response.body.next().await {
        match part {
            Ok(bytes) => body.extend_from_slice(&bytes),
            Err(error) => {
                response.body = Box::pin(futures_util::stream::once(async { Err(error) }));
                return false;
            }
        }
    }
    let rejected = matches!(
        replica_error_code(&body).as_deref(),
        Some("stale_model_key" | "ephemeral_replica_unavailable")
    );
    response.body = Box::pin(futures_util::stream::once(async move { Ok(body.into()) }));
    rejected
}

pub(super) fn replica_error_code(body: &[u8]) -> Option<String> {
    let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
    let error: Value = serde_json::from_slice(body).ok()?;
    error.pointer("/error/code")?.as_str().map(str::to_owned)
}
