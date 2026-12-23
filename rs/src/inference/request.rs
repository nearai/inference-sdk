use super::*;
use crate::inference::e2ee::{prepare_decoded_request, ResponseContext};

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
        if endpoint == Endpoint::Embeddings {
            embeddings::validate_input(&decoded)?;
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
            let prepared = prepare_decoded_request(
                request,
                decoded,
                &model_key,
                options.e2ee_version,
                self.endpoint.encrypted_path()?,
                options.model_key_mode,
            )?;
            return Ok((prepared.request, Some(prepared.ctx)));
        }
        let headers = request.headers_mut();
        remove_e2ee_headers(headers);
        headers.insert(NO_ALIASING_HEADER, HeaderValue::from_static("true"));
        if let Some(key) = session
            .model_key()
            .filter(|_| self.endpoint.pin_model_key())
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
