use super::{invalid, Profile};
use crate::{ApiError, ApiResource, ApiTransportReason, InferenceError, VerificationError};
use rand::{rngs::OsRng, RngCore};
use serde_json::Value;
use sha2::{Digest, Sha512};
use std::{
    future::Future,
    sync::Mutex,
    time::{Duration, Instant},
};

#[derive(Clone)]
struct Evidence {
    model: String,
    tls: Option<[u8; 32]>,
    started: Instant,
    nonce: [u8; 32],
    report: Value,
}

/// Authenticated HTTP client for the receipt-verified v4 profiles.
pub struct Client {
    http: reqwest::Client,
    base: reqwest::Url,
    api_key: String,
    profile: Profile,
    evidence: Mutex<Option<Evidence>>,
    /// Evidence lifetime, one hour by default. Zero disables caching.
    pub attestation_cache_ttl: Duration,
}

impl Client {
    pub fn new(
        base: reqwest::Url,
        api_key: String,
        profile: Profile,
    ) -> Result<Self, InferenceError> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()
            .map_err(|_| invalid())?;

        Ok(Self {
            http,
            base,
            api_key,
            profile,
            evidence: Mutex::new(None),
            attestation_cache_ttl: Duration::from_secs(3600),
        })
    }

    async fn send(
        &self,
        request: reqwest::Request,
        resource: ApiResource,
    ) -> Result<reqwest::Response, InferenceError> {
        let response = self
            .http
            .execute(request)
            .await
            .map_err(|_| ApiError::Transport {
                resource,
                reason: ApiTransportReason::Request,
            })?;

        if !response.status().is_success() {
            return Err(ApiError::HttpStatus {
                resource,
                status: response.status().as_u16(),
            }
            .into());
        }
        Ok(response)
    }

    async fn get(
        &self,
        path: &str,
        query: &[(&str, &str)],
        resource: ApiResource,
    ) -> Result<Value, InferenceError> {
        let request = self
            .http
            .get(self.base.join(path).map_err(|_| invalid())?)
            .bearer_auth(&self.api_key)
            .query(query)
            .build()
            .map_err(|_| invalid())?;

        self.send(request, resource)
            .await?
            .json()
            .await
            .map_err(|_| ApiError::InvalidJson { resource }.into())
    }

    /// Return a single JSON result or ordered SSE events after verifying the receipt.
    /// The verifier must authenticate the selected quote, enforce TEE policy and
    /// return the report data. Supply the expected SPKI digest for TLS binding.
    pub async fn request<F, Fut>(
        &self,
        path: &str,
        payload: &Value,
        tls: Option<&[u8; 32]>,
        verify_quote: F,
    ) -> Result<Vec<Value>, InferenceError>
    where
        F: FnOnce(Value) -> Fut,
        Fut: Future<Output = Result<[u8; 64], VerificationError>>,
    {
        if crate::e2ee::v4::resolve_endpoint_path(path)? != path {
            return Err(invalid().into());
        }
        let model = payload["model"].as_str().ok_or_else(invalid)?;
        let algorithm = self.profile.name();
        let cached = self
            .evidence
            .lock()
            .map_err(|_| invalid())?
            .as_ref()
            .filter(|entry| {
                entry.model == model
                    && entry.tls.as_ref() == tls
                    && entry.started.elapsed() < self.attestation_cache_ttl
            })
            .cloned();

        let fresh = cached.is_none();
        let entry = if let Some(entry) = cached {
            entry
        } else {
            let started = Instant::now();
            let mut nonce = [0; 32];
            OsRng.fill_bytes(&mut nonce);
            let challenge = hex::encode(nonce);
            let mut query = vec![
                ("key_mode", "ephemeral"),
                ("signing_algo", algorithm),
                ("model", model),
                ("nonce", challenge.as_str()),
            ];
            if tls.is_some() {
                query.push(("include_tls_fingerprint", "true"));
            }

            let evidence = self
                .get(
                    "/v1/attestation/report",
                    &query,
                    ApiResource::ModelAttestation,
                )
                .await?;

            let report = match evidence.get("model_attestations") {
                Some(reports) => reports.get(0).ok_or_else(invalid)?,
                None => &evidence,
            };

            Evidence {
                model: model.to_owned(),
                tls: tls.copied(),
                started,
                nonce,
                report: report.clone(),
            }
        };

        let report = &entry.report;
        if report["signing_algo"] != algorithm
            || report["key_mode"] != "ephemeral"
            || report["model_name"] != model
        {
            return Err(invalid().into());
        }

        let encryption = decode(report, "encryption_public_key")?;
        let signing = decode(report, "signing_public_key")?;
        if report["signing_address"] != hex::encode(Sha512::digest(&signing)) {
            return Err(invalid().into());
        }
        let data = verify_quote(report.clone()).await?;
        let keys =
            self.profile
                .verify_binding(model, &encryption, &signing, &entry.nonce, tls, &data)?;

        if fresh && !self.attestation_cache_ttl.is_zero() {
            *self.evidence.lock().map_err(|_| invalid())? = Some(entry);
        }

        let request = self
            .http
            .post(self.base.join(path).map_err(|_| invalid())?)
            .bearer_auth(&self.api_key)
            .json(payload)
            .build()
            .map_err(|_| invalid())?;
        let (request, pending) = keys.prepare(request)?;
        let mut response = match self.send(request, ApiResource::Completion).await {
            Ok(response) => response,
            Err(error) => {
                self.evidence.lock().map_err(|_| invalid())?.take();
                return Err(error);
            }
        };

        let read_error = |_| ApiError::Transport {
            resource: ApiResource::Completion,
            reason: ApiTransportReason::ResponseBody,
        };

        let (values, check) = if payload["stream"] == true {
            let mut stream = pending.into_stream()?;
            let mut events = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(read_error)? {
                events.extend(stream.push(&chunk)?);
            }
            (events, stream.finish()?)
        } else {
            let bytes = response.bytes().await.map_err(read_error)?;
            let (value, check) = pending.open_json(&bytes)?;
            (vec![value], check)
        };

        let id = values
            .first()
            .and_then(|first| first["id"].as_str())
            .filter(|id| {
                !id.is_empty()
                    && id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            })
            .ok_or_else(invalid)?;
        let receipt = self
            .get(
                &format!("/v1/signature/{id}"),
                &[("signing_algo", algorithm)],
                ApiResource::CompletionSignature,
            )
            .await?;

        check.verify(
            receipt["signing_algo"].as_str().ok_or_else(invalid)?,
            receipt["signing_address"].as_str().ok_or_else(invalid)?,
            receipt["text"].as_str().ok_or_else(invalid)?,
            &decode(&receipt, "signature")?,
        )?;
        Ok(values)
    }
}

fn decode(value: &Value, field: &str) -> Result<Vec<u8>, VerificationError> {
    let text = value[field].as_str().ok_or_else(invalid)?;
    hex::decode(text).map_err(|_| invalid())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::{matchers, Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn mismatched_binding_stops_before_inference() {
        let server = MockServer::start().await;
        let signing = vec![0; 1952];
        let report = json!({
            "model_name": "model",
            "key_mode": "ephemeral",
            "signing_algo": "ml-dsa-65",
            "signing_address": hex::encode(Sha512::digest(&signing)),
            "signing_public_key": hex::encode(signing),
            "encryption_public_key": hex::encode([0; 1216]),
        });
        Mock::given(matchers::method("GET"))
            .and(matchers::path("/v1/attestation/report"))
            .and(matchers::query_param("include_tls_fingerprint", "true"))
            .respond_with(ResponseTemplate::new(200).set_body_json(report))
            .expect(1)
            .mount(&server)
            .await;

        let client = Client::new(
            server.uri().parse().unwrap(),
            String::new(),
            Profile::MlDsa65,
        )
        .unwrap();
        let result = client
            .request(
                "/v1/embeddings",
                &json!({"model": "model"}),
                Some(&[0; 32]),
                |_| async { Ok([0; 64]) },
            )
            .await;

        assert_eq!(result.unwrap_err().code(), "e2ee.pq_binding_failed");
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}
