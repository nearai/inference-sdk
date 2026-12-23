mod input;
pub(crate) mod types;

use super::*;

impl Inference {
    pub(crate) async fn system_one(
        &self,
        request: &SystemOneParams,
        headers: HeaderMap,
    ) -> Result<SystemOneDecision, InferenceError> {
        let body = self.system_one_body(request)?;
        if request.model.is_empty() {
            return Err(input("model", "missing model").into());
        }
        if request.questions.is_empty() {
            return Err(input("systemone.questions", "expected named questions").into());
        }
        let (data, decision_id) = self
            .send_system_one(&request.model, body, headers, |bytes| {
                let data = types::decode_response(bytes)?;
                for (name, question) in &request.questions {
                    if !data
                        .answers
                        .get(name)
                        .is_some_and(|answer| answer.matches(question))
                    {
                        return Err(ApiError::InvalidResponse {
                            path: "systemone.answers".into(),
                            expected: "an answer of the requested type for each question".into(),
                            actual: "missing or mismatched answer".into(),
                        });
                    }
                }
                Ok(data)
            })
            .await?;
        Ok(crate::SystemOneDecision {
            model: data.model,
            answers: data.answers,
            usage: data.usage,
            decision_id,
        })
    }

    pub(crate) fn system_one_body(
        &self,
        request: &impl serde::Serialize,
    ) -> Result<Vec<u8>, ApiError> {
        let options = &self.options;
        if options.e2ee || options.ohttp {
            return Err(input("systemone", "requires a plaintext Gateway client"));
        }
        serde_json::to_vec(request).map_err(|_| input("systemone", "expected JSON request"))
    }

    pub(crate) async fn send_system_one<T>(
        &self,
        model: &str,
        body: Vec<u8>,
        headers: HeaderMap,
        decode: impl FnOnce(&[u8]) -> Result<T, ApiError>,
    ) -> Result<(T, String), InferenceError> {
        let generation = self.receipts.generation();
        let url = crate::cloud_api::parse_base_url(self.base_url())?
            .join("systemone")
            .map_err(|_| input("base_url", "invalid URL"))?;
        let mut request = reqwest::Request::new(reqwest::Method::POST, url);
        *request.headers_mut() = headers;
        self.apply_headers(&mut request, Endpoint::SystemOne);
        let exchange = self
            .dispatch_decision(request, model.to_owned(), body, generation)
            .await?;
        let (data, id, _) = self.finish_decision(exchange, decode).await?;
        Ok((data, id))
    }

    pub(super) async fn raw_system_one(
        &self,
        mut request: reqwest::Request,
    ) -> Result<InferenceResponse, InferenceError> {
        let generation = self.receipts.generation();
        Endpoint::SystemOne.validate(&self.options)?;
        self.apply_headers(&mut request, Endpoint::SystemOne);
        let (model, body) = input::parse(&request).await?;
        let exchange = self
            .dispatch_decision(request, model, body, generation)
            .await?;
        if !exchange.response.status.is_success() {
            return Ok(exchange.response);
        }
        let (_, _, response) = self.finish_decision(exchange, |_| Ok(())).await?;
        Ok(response)
    }

    async fn dispatch_decision(
        &self,
        mut request: reqwest::Request,
        model: String,
        body: Vec<u8>,
        generation: u64,
    ) -> Result<Exchange, InferenceError> {
        let headers = request.headers_mut();
        crate::inference::protocol::remove_body_headers(headers);
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        headers.insert("accept", HeaderValue::from_static("application/json"));
        *request.body_mut() = Some(body.into());
        self.dispatch(
            Operation {
                endpoint: Endpoint::SystemOne,
                model,
                request,
                encrypted_input: None,
            },
            generation,
        )
        .await
    }

    async fn finish_decision<T>(
        &self,
        exchange: Exchange,
        decode: impl FnOnce(&[u8]) -> Result<T, ApiError>,
    ) -> Result<(T, String, InferenceResponse), InferenceError> {
        let Exchange {
            mut response,
            binding,
            generation,
            ..
        } = exchange;
        if !response.status.is_success() {
            return Err(ApiError::HttpStatus {
                resource: ApiResource::SystemOne,
                status: response.status.as_u16(),
                retryable: false,
            }
            .into());
        }
        let decision_id = response
            .headers
            .get("x-generation-id")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ApiError::InvalidResponse {
                path: "systemone.x-generation-id".into(),
                expected: "nonempty receipt ID".into(),
                actual: "missing or invalid".into(),
            })?
            .to_owned();
        let mut body = Vec::new();
        while let Some(chunk) = response.body.next().await {
            body.extend_from_slice(&chunk?);
        }
        let data = decode(crate::inference::protocol::json_bytes(&body))?;
        let bytes = bytes::Bytes::from(body);
        self.receipts
            .register(&decision_id, generation, binding, bytes.clone())?;
        crate::inference::protocol::remove_body_headers(&mut response.headers);
        response.body = Box::pin(futures_util::stream::once(async move { Ok(bytes) }));
        Ok((data, decision_id, response))
    }
}
