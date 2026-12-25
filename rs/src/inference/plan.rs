use super::*;
use crate::transport::sse::SseMode;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Endpoint {
    Chat,
    Text,
    Images,
    Embeddings,
    Responses,
    Messages,
    SystemOne,
}

impl Endpoint {
    fn path(self) -> &'static str {
        match self {
            Self::Chat => "chat/completions",
            Self::Text => "completions",
            Self::Images => "images/generations",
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
            Self::Text,
            Self::Images,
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

    pub(super) fn plan(self, options: &SendOptions) -> Result<InferencePlan, ApiError> {
        self.validate(options)?;
        let gateway_signed = options.is_pq() && !options.e2ee;
        let pin_model_key = !gateway_signed && !matches!(self, Self::Messages | Self::Text);
        let signer_policy = match self {
            Self::Messages | Self::Text | Self::Responses => SignerPolicy::GatewayOnly,
            _ if gateway_signed => SignerPolicy::GatewayOnly,
            _ if options.uses_ephemeral_model_key() => SignerPolicy::ModelOnly,
            _ => SignerPolicy::GatewayOrModel,
        };
        Ok(InferencePlan {
            pin_model_key,
            signer_policy,
            header_receipt: gateway_signed && self.non_streaming(),
        })
    }

    pub(super) fn validate(self, options: &SendOptions) -> Result<(), ApiError> {
        if options.is_pq() {
            return match self {
                Self::SystemOne => Err(input("systemone", "requires Ed25519 or ECDSA")),
                Self::Responses | Self::Messages | Self::Text if options.e2ee => {
                    Err(input("e2ee", "unsupported ML-DSA encryption endpoint"))
                }
                _ => Ok(()),
            };
        }
        match self {
            Self::Text | Self::Images => Err(input("request.url", "endpoint requires ML-DSA")),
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
            Self::Images => Ok("/v1/images/generations"),
            _ => Err(input("e2ee", "unsupported endpoint")),
        }
    }

    pub(super) fn non_streaming(self) -> bool {
        matches!(self, Self::Embeddings | Self::Images)
    }

    pub(crate) fn sse_mode(self) -> Result<SseMode, ApiError> {
        match self {
            Self::Chat | Self::Text => Ok(SseMode::Chat),
            Self::Responses => Ok(SseMode::Responses),
            Self::Messages => Ok(SseMode::Messages),
            _ => Err(self.invalid_response()),
        }
    }

    pub(crate) fn invalid_response(self) -> ApiError {
        match self {
            Self::Embeddings => embeddings::invalid_response(),
            _ => invalid_response(),
        }
    }

    pub(crate) fn receipt_id<'a>(
        self,
        value: &'a Value,
        header_id: Option<&'a str>,
    ) -> Result<Option<&'a str>, ApiError> {
        if self == Self::Embeddings {
            // Validate the list even when the Gateway supplies the lookup ID.
            return Ok(header_id.or(embeddings::receipt_id(value)?));
        }
        if !value.is_object() {
            return Err(self.invalid_response());
        }
        if header_id.is_some() {
            return Ok(header_id);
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

pub(super) struct InferencePlan {
    pub pin_model_key: bool,
    pub signer_policy: SignerPolicy,
    header_receipt: bool,
}

impl InferencePlan {
    pub(super) fn header_receipt_id(
        &self,
        response: &InferenceResponse,
    ) -> Result<Option<String>, ApiError> {
        if !self.header_receipt || !response.status.is_success() {
            return Ok(None);
        }
        if response.has_media_type("text/event-stream") {
            return Err(invalid_response());
        }
        let id = response
            .headers
            .get("inference-id")
            .and_then(|v| v.to_str().ok())
            .filter(|id| !id.trim().is_empty())
            .ok_or_else(invalid_response)?;
        Ok(Some(id.to_owned()))
    }
}
