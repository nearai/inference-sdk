use super::*;
use crate::transport::{retry::retryable_status, sse::SseMode};

impl Inference {
    pub(crate) async fn create_json(
        &self,
        path: &str,
        body: Value,
    ) -> Result<Value, InferenceError> {
        if body.get("stream") == Some(&Value::Bool(true)) {
            return Err(input("stream", "use the streaming creation method").into());
        }
        let (response, capture) = self.send_creation(path, body).await?;
        if response.has_media_type("text/event-stream") {
            return Err(invalid_response().into());
        }
        let (json, _) = capture.read_json(response.body).await?;
        Ok(json)
    }

    pub(crate) async fn create_stream(
        &self,
        path: &str,
        mut body: Value,
    ) -> Result<BoxStream<'static, Result<Value, InferenceError>>, InferenceError> {
        body.as_object_mut()
            .ok_or_else(|| input("body", "expected a JSON object"))?
            .insert("stream".into(), Value::Bool(true));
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
        let request = self.json_request(path, body)?;
        let endpoint = Endpoint::resolve(&request, self.base_url())?;
        let (response, capture) = self.exchange(request, endpoint).await?;
        if !response.status.is_success() {
            let status = response.status;
            let retryable = retryable_status(status, &response.headers, &[]);
            if self.options.uses_ephemeral_model_key()
                && status == StatusCode::CONFLICT
                && execute::replica_error_code(&response.bytes().await?).as_deref()
                    == Some("stale_model_key")
            {
                return Err(ApiError::StaleModelKey.into());
            }

            return Err(ApiError::HttpStatus {
                resource: ApiResource::Completion,
                status: status.as_u16(),
                retryable,
            }
            .into());
        }
        Ok((response, capture))
    }

    pub(crate) fn json_request(
        &self,
        path: &str,
        body: Value,
    ) -> Result<reqwest::Request, InferenceError> {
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

    async fn exchange(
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
        } = self.dispatch(operation, generation).await?;
        let mode = match endpoint {
            Endpoint::Responses => SseMode::Responses,
            Endpoint::Messages => SseMode::Messages,
            _ => SseMode::Chat,
        };
        let embeddings = endpoint == Endpoint::Embeddings;
        let capture = ResponseCapture {
            receipts: self.receipts.clone(),
            mode,
            embeddings,
            binding,
            enc_ctx,
            generation,
        };
        if response.status.is_success() {
            if embeddings && !response.has_media_type("application/json") {
                return Err(invalid_response().into());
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
}
