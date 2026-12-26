use super::*;
use crate::encryption::{prepare_decoded_request, ResponseContext};

pub(super) struct Operation {
    pub endpoint: Endpoint,
    pub plan: InferencePlan,
    pub request: reqwest::Request,
    pub model: String,
    pub encrypted_input: Option<Value>,
}

impl Operation {
    pub(super) fn parse(
        request: reqwest::Request,
        endpoint: Endpoint,
        options: &SendOptions,
    ) -> Result<Self, ApiError> {
        let plan = endpoint.plan(options)?;
        if options.is_pq() && request.url().query().is_some() {
            return Err(input("request.url", "unexpected query"));
        }
        let decoded = decode_request(&request)?;
        if endpoint.non_streaming() {
            let encrypted_pq = options.is_pq() && options.e2ee;
            if decoded["stream"] == true || (encrypted_pq && decoded.get("stream").is_some()) {
                return Err(input("stream", "expected a non-streaming JSON request"));
            }
        }
        let model = decoded["model"]
            .as_str()
            .ok_or_else(|| input("model", "missing model"))?
            .to_owned();
        Ok(Self {
            endpoint,
            plan,
            request,
            model,
            encrypted_input: options.e2ee.then_some(decoded),
        })
    }

    pub(super) fn prepare(
        &self,
        options: &SendOptions,
        model_key: Option<&ModelKey>,
    ) -> Result<(reqwest::Request, Option<ResponseContext>), InferenceError> {
        let mut request = self
            .request
            .try_clone()
            .ok_or_else(|| input("body", "buffered body required"))?;
        if let Some(decoded) = &self.encrypted_input {
            let model_key = model_key.ok_or_else(|| {
                protocol(
                    "policy.model_attestation_required",
                    "E2EE requires model evidence",
                )
            })?;
            let prepared = prepare_decoded_request(
                request,
                decoded,
                model_key,
                options.e2ee_version,
                self.endpoint.encrypted_path()?,
                options.model_key_mode,
            )?;
            return Ok((prepared.request, Some(prepared.ctx)));
        }
        let headers = request.headers_mut();
        remove_e2ee_headers(headers);
        headers.insert(NO_ALIASING_HEADER, HeaderValue::from_static("true"));
        if let Some(profile) = options.signing_algo.and_then(SigningAlgo::pq_profile) {
            headers.insert("x-signing-algo", HeaderValue::from_static(profile.name()));
        }
        if let Some(key) = model_key {
            headers.insert(
                "x-model-pub-key",
                HeaderValue::from_str(&key.public_key)
                    .map_err(|_| input("model_key", "invalid header"))?,
            );
        }
        Ok((request, None))
    }
}
