use super::*;
use crate::transport::retry::retryable_status;

/// Create a single Chat Completions reply. For streamed chunks, use
/// [`create_chat_completion_stream`].
pub async fn create_chat_completion(
    request: CreateChatCompletionParams,
    options: ChatCompletionOptions<'_>,
) -> Result<ChatCompletion, InferenceError> {
    options.scope()?.create_json(Endpoint::Chat, request).await
}

/// Stream decoded Chat Completions chunks. This sets `stream` to `true`.
/// Consume the stream to completion before awaiting [`verify_response`] in the same task.
/// Dropping an unfinished stream fails any pending receipt.
pub async fn create_chat_completion_stream(
    request: CreateChatCompletionParams,
    options: ChatCompletionOptions<'_>,
) -> Result<ChatCompletionsStream, InferenceError> {
    options
        .scope()?
        .create_stream(Endpoint::Chat, request)
        .await
}

/// Create embeddings and return their receipt ID.
pub async fn create_embedding(
    request: CreateEmbeddingParams,
    options: EmbeddingOptions<'_>,
) -> Result<CreateEmbeddingResponse, InferenceError> {
    options
        .scope()?
        .create_json(Endpoint::Embeddings, request)
        .await
}

/// Generate images and return their receipt ID.
pub async fn generate_image(
    request: GenerateImageParams,
    options: ImageGenerationOptions<'_>,
) -> Result<ImagesResponse, InferenceError> {
    options
        .scope()?
        .create_json(Endpoint::Images, request)
        .await
}

/// Create a single Responses reply. For streamed events, use [`create_response_stream`].
pub async fn create_response(
    request: CreateResponseParams,
    options: ResponseOptions<'_>,
) -> Result<Response, InferenceError> {
    options
        .scope()?
        .create_json(Endpoint::Responses, request)
        .await
}

/// Stream Responses events. The receipt uses `response.id`, independent of output item IDs.
/// Consume the entire stream before awaiting [`verify_response`] in the same task.
/// A verified receipt can also cover a failed or incomplete generation.
pub async fn create_response_stream(
    request: CreateResponseParams,
    options: ResponseOptions<'_>,
) -> Result<ResponsesStream, InferenceError> {
    options
        .scope()?
        .create_stream(Endpoint::Responses, request)
        .await
}

/// Create a single Messages reply. For streamed events, use [`create_message_stream`].
pub async fn create_message(
    request: CreateMessageParams,
    options: MessageOptions<'_>,
) -> Result<Message, InferenceError> {
    options
        .scope()?
        .create_json(Endpoint::Messages, request)
        .await
}

/// Stream Messages events from `message_start` through `message_stop`.
/// Consume the entire stream before awaiting [`verify_response`] in the same task.
/// An incomplete stream cannot produce a valid receipt.
pub async fn create_message_stream(
    request: CreateMessageParams,
    options: MessageOptions<'_>,
) -> Result<MessagesStream, InferenceError> {
    options
        .scope()?
        .create_stream(Endpoint::Messages, request)
        .await
}

/// Request a System One decision and check the answer types.
/// The receipt ID comes from the response's `X-Generation-Id` header.
/// System One requires E2EE and OHTTP to be disabled.
pub async fn system_one(
    request: &SystemOneParams,
    options: SystemOneOptions<'_>,
) -> Result<SystemOneDecision, InferenceError> {
    options.scope()?.system_one(request, HeaderMap::new()).await
}

impl Inference {
    pub(crate) async fn create_json(
        &self,
        endpoint: Endpoint,
        body: Value,
    ) -> Result<Value, InferenceError> {
        if !endpoint.non_streaming() && body["stream"] == true {
            return Err(input("stream", "use the streaming creation method").into());
        }
        let (response, capture) = self.send_creation(endpoint, body).await?;
        if response.has_media_type("text/event-stream") {
            return Err(invalid_response().into());
        }
        let (json, _) = capture.read_json(response.body).await?;
        Ok(json)
    }

    pub(crate) async fn create_stream(
        &self,
        endpoint: Endpoint,
        mut body: Value,
    ) -> Result<BoxStream<'static, Result<Value, InferenceError>>, InferenceError> {
        body.as_object_mut()
            .ok_or_else(|| input("body", "expected a JSON object"))?
            .insert("stream".into(), Value::Bool(true));
        let (response, capture) = self.send_creation(endpoint, body).await?;
        if !response.has_media_type("text/event-stream") {
            return Err(invalid_response().into());
        }
        Ok(Box::pin(capture.records(response.body)))
    }

    async fn send_creation(
        &self,
        endpoint: Endpoint,
        body: Value,
    ) -> Result<(InferenceResponse, ResponseCapture), InferenceError> {
        let request = self.json_request(endpoint, body)?;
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

    fn json_request(
        &self,
        endpoint: Endpoint,
        body: Value,
    ) -> Result<reqwest::Request, InferenceError> {
        let mut request = endpoint.request(self.base_url())?;
        *request.body_mut() = Some(body.to_string().into());
        request
            .headers_mut()
            .insert("content-type", HeaderValue::from_static("application/json"));
        Ok(request)
    }
}
