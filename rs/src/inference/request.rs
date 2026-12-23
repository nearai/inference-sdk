use super::*;
use crate::inference::e2ee::{prepare_decoded_request, ResponseContext};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Endpoint {
    Chat,
    Embeddings,
    Responses,
    Messages,
    SystemOne,
}

impl Endpoint {
    pub(super) fn resolve(request: &reqwest::Request, base: &str) -> Result<Self, ApiError> {
        if request.method() != reqwest::Method::POST {
            return Err(input("request", "expected an inference POST"));
        }
        let mut url = request.url().clone();
        url.set_query(None);
        match url.as_str().strip_prefix(base) {
            Some("chat/completions") => Ok(Self::Chat),
            Some("embeddings") => Ok(Self::Embeddings),
            Some("responses") => Ok(Self::Responses),
            Some("messages") => Ok(Self::Messages),
            Some("systemone") => Ok(Self::SystemOne),
            _ => Err(input(
                "request.url",
                "expected configured inference creation endpoint",
            )),
        }
    }

    pub(super) fn validate(self, options: &InferenceClientOptions) -> Result<(), ApiError> {
        match self {
            Self::SystemOne if options.ohttp || options.e2ee => {
                Err(input("systemone", "requires a plaintext Gateway client"))
            }
            Self::Messages | Self::Responses if options.e2ee => Err(input(
                "e2ee",
                "Responses and Messages require E2EE disabled",
            )),
            Self::Embeddings
                if options.e2ee
                    && (options.e2ee_version != E2eeVersion::V4
                        || options.uses_ephemeral_model_key()) =>
            {
                Err(input(
                    "e2ee",
                    "embeddings require E2EE v4 with the default model key",
                ))
            }
            _ => Ok(()),
        }
    }

    pub(super) fn signer_policy(self, options: &InferenceClientOptions) -> SignerPolicy {
        match self {
            Self::Responses | Self::Messages => SignerPolicy::GatewayOnly,
            _ if options.uses_ephemeral_model_key() => SignerPolicy::ModelOnly,
            _ => SignerPolicy::GatewayOrModel,
        }
    }

    pub(super) fn resource(self) -> ApiResource {
        match self {
            Self::SystemOne => ApiResource::SystemOne,
            _ => ApiResource::Completion,
        }
    }
}

pub(super) struct Operation {
    pub endpoint: Endpoint,
    pub request: reqwest::Request,
    pub model: String,
    pub encrypted_input: Option<Value>,
}

impl Operation {
    pub(super) fn parse(
        request: reqwest::Request,
        endpoint: Endpoint,
        options: &InferenceClientOptions,
    ) -> Result<Self, ApiError> {
        endpoint.validate(options)?;
        let decoded = decode_request(&request)?;
        if endpoint == Endpoint::Embeddings && decoded["stream"] == true {
            return Err(input("stream", "expected non-streaming embeddings"));
        }
        let model = decoded["model"]
            .as_str()
            .ok_or_else(|| input("model", "missing model"))?
            .to_owned();
        Ok(Self {
            endpoint,
            request,
            model,
            encrypted_input: options.e2ee.then_some(decoded),
        })
    }

    pub(super) fn prepare(
        &self,
        options: &InferenceClientOptions,
        session: &Session,
    ) -> Result<(reqwest::Request, Option<ResponseContext>), InferenceError> {
        let mut request = self
            .request
            .try_clone()
            .ok_or_else(|| input("body", "buffered body required"))?;
        if let Some(decoded) = &self.encrypted_input {
            let model_key = session.model_key().ok_or_else(|| {
                protocol(
                    "policy.model_attestation_required",
                    "E2EE requires model evidence",
                )
            })?;
            let path = if self.endpoint == Endpoint::Embeddings {
                "/v1/embeddings"
            } else {
                "/v1/chat/completions"
            };
            let prepared = prepare_decoded_request(
                request,
                decoded,
                &model_key,
                options.e2ee_version,
                path,
                options.model_key_mode,
            )?;
            return Ok((prepared.request, Some(prepared.ctx)));
        }
        let headers = request.headers_mut();
        remove_e2ee_headers(headers);
        headers.insert(NO_ALIASING_HEADER, HeaderValue::from_static("true"));
        if let Some(key) = session
            .model_key()
            .filter(|_| self.endpoint != Endpoint::Messages)
        {
            headers.insert(
                "x-model-pub-key",
                HeaderValue::from_str(&key.public_key)
                    .map_err(|_| input("model_key", "invalid header"))?,
            );
        }
        Ok((request, None))
    }
}
