use super::*;
use crate::transport::{retry::retryable_status, sse::SseMode};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Endpoint {
    Chat,
    Embeddings,
    Responses,
    Messages,
    SystemOne,
}

impl Endpoint {
    fn path(self) -> &'static str {
        match self {
            Self::Chat => "chat/completions",
            Self::Embeddings => "embeddings",
            Self::Responses => "responses",
            Self::Messages => "messages",
            Self::SystemOne => "systemone",
        }
    }

    pub(super) fn request(self, base: &str) -> Result<reqwest::Request, ApiError> {
        let url = crate::cloud_api::parse_base_url(base)?
            .join(self.path())
            .map_err(|_| input("base_url", "invalid URL"))?;
        Ok(reqwest::Request::new(reqwest::Method::POST, url))
    }

    pub(super) fn resolve(request: &reqwest::Request, base: &str) -> Result<Self, ApiError> {
        if request.method() != reqwest::Method::POST {
            return Err(input("request", "expected an inference POST"));
        }
        let mut url = request.url().clone();
        url.set_query(None);
        let path = url.as_str().strip_prefix(base);
        [
            Self::Chat,
            Self::Embeddings,
            Self::Responses,
            Self::Messages,
            Self::SystemOne,
        ]
        .into_iter()
        .find(|endpoint| Some(endpoint.path()) == path)
        .ok_or_else(|| {
            input(
                "request.url",
                "expected configured inference creation endpoint",
            )
        })
    }

    pub(super) fn validate(self, options: &SendOptions) -> Result<(), ApiError> {
        match self {
            Self::Embeddings => embeddings::validate_options(options),
            Self::Responses | Self::Messages if options.e2ee => Err(input(
                "e2ee",
                "Responses and Messages require E2EE disabled",
            )),
            Self::SystemOne if options.ohttp || options.e2ee => {
                Err(input("systemone", "requires a plaintext Gateway client"))
            }
            _ => Ok(()),
        }
    }

    pub(super) fn encrypted_path(self) -> Result<&'static str, ApiError> {
        match self {
            Self::Chat => Ok("/v1/chat/completions"),
            Self::Embeddings => Ok("/v1/embeddings"),
            _ => Err(input("e2ee", "unsupported endpoint")),
        }
    }

    pub(super) fn pin_model_key(self) -> bool {
        match self {
            Self::Chat | Self::Embeddings | Self::Responses | Self::SystemOne => true,
            Self::Messages => false,
        }
    }

    pub(super) fn signer_policy(self, options: &SendOptions) -> SignerPolicy {
        match self {
            Self::Chat if options.uses_ephemeral_model_key() => SignerPolicy::ModelOnly,
            Self::Chat | Self::Embeddings | Self::SystemOne => SignerPolicy::GatewayOrModel,
            Self::Responses | Self::Messages => SignerPolicy::GatewayOnly,
        }
    }

    pub(crate) fn sse_mode(self) -> Result<SseMode, ApiError> {
        match self {
            Self::Chat => Ok(SseMode::Chat),
            Self::Responses => Ok(SseMode::Responses),
            Self::Messages => Ok(SseMode::Messages),
            Self::Embeddings | Self::SystemOne => Err(self.invalid_response()),
        }
    }

    pub(crate) fn invalid_response(self) -> ApiError {
        match self {
            Self::Embeddings => embeddings::invalid_response(),
            _ => invalid_response(),
        }
    }

    pub(crate) fn receipt_id(self, value: &Value) -> Result<Option<&str>, ApiError> {
        if self == Self::Embeddings {
            return embeddings::receipt_id(value);
        }
        value
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .map(Some)
            .ok_or_else(invalid_response)
    }

    pub(super) fn resource(self) -> ApiResource {
        match self {
            Self::SystemOne => ApiResource::SystemOne,
            _ => ApiResource::Completion,
        }
    }
}

impl Inference {
    pub(crate) async fn create_json(
        &self,
        endpoint: Endpoint,
        body: Value,
    ) -> Result<Value, InferenceError> {
        if endpoint != Endpoint::Embeddings && body["stream"] == true {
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

    pub(crate) fn json_request(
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
