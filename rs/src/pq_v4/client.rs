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
    verified: Option<super::ModelKeys>,
}

/// Authenticated HTTP client for the receipt-verified v4 profiles.
pub struct Client {
    http: reqwest::Client,
    pub(crate) headers: reqwest::header::HeaderMap,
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
            headers: Default::default(),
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
        http: &reqwest::Client,
        resource: ApiResource,
    ) -> Result<reqwest::Response, InferenceError> {
        let response = http
            .execute(request)
            .await
            .map_err(|_| ApiError::Transport {
                resource,
                reason: ApiTransportReason::Request,
            })?;

        if !response.status().is_success() {
            if response.status().as_u16() == 409 && matches!(resource, ApiResource::Completion) {
                let bytes = bounded(response, resource, 65536).await?;
                if serde_json::from_slice::<Value>(&bytes)
                    .is_ok_and(|v| v["error"]["code"] == "stale_model_key")
                {
                    return Err(ApiError::StaleModelKey.into());
                }
                return Err(ApiError::HttpStatus {
                    resource,
                    status: 409,
                }
                .into());
            }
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
        http: &reqwest::Client,
        path: &str,
        query: &[(&str, &str)],
        resource: ApiResource,
    ) -> Result<Value, InferenceError> {
        let request = self
            .http
            .get(self.base.join(path).map_err(|_| invalid())?)
            .headers(self.headers.clone())
            .bearer_auth(&self.api_key)
            .query(query)
            .build()
            .map_err(|_| invalid())?;

        let response = self.send(request, http, resource).await?;
        let body = bounded(response, resource, 8 << 20).await?;
        serde_json::from_slice(&body).map_err(|_| ApiError::InvalidJson { resource }.into())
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
        F: Fn(Value) -> Fut,
        Fut: Future<Output = Result<[u8; 64], VerificationError>>,
    {
        self.request_with_events(path, payload, tls, verify_quote, |_| {})
            .await
    }

    /// Events remain provisional until this call succeeds.
    pub async fn request_with_events<F, Fut>(
        &self,
        path: &str,
        payload: &Value,
        tls: Option<&[u8; 32]>,
        verify_quote: F,
        on_event: impl FnMut(&Value),
    ) -> Result<Vec<Value>, InferenceError>
    where
        F: Fn(Value) -> Fut,
        Fut: Future<Output = Result<[u8; 64], VerificationError>>,
    {
        self.request_with_challenge(
            path,
            payload,
            tls,
            |report, _| verify_quote(report),
            on_event,
        )
        .await
    }

    /// Verify the report against a copy of the original attestation challenge.
    /// Custom verifiers must use this challenge for all auxiliary evidence.
    pub async fn request_with_challenge<F, Fut>(
        &self,
        path: &str,
        payload: &Value,
        tls: Option<&[u8; 32]>,
        verify_quote: F,
        on_event: impl FnMut(&Value),
    ) -> Result<Vec<Value>, InferenceError>
    where
        F: Fn(Value, [u8; 32]) -> Fut,
        Fut: Future<Output = Result<[u8; 64], VerificationError>>,
    {
        self.exchange(path, payload, tls, verify_quote, on_event, None)
            .await
    }

    pub(crate) async fn exchange<F, Fut>(
        &self,
        path: &str,
        payload: &Value,
        tls: Option<&[u8; 32]>,
        verify_quote: F,
        mut on_event: impl FnMut(&Value),
        gateway: Option<&reqwest::Client>,
    ) -> Result<Vec<Value>, InferenceError>
    where
        F: Fn(Value, [u8; 32]) -> Fut,
        Fut: Future<Output = Result<[u8; 64], VerificationError>>,
    {
        if crate::e2ee::v4::resolve_endpoint_path(path)? != path {
            return Err(invalid().into());
        }
        let model = payload["model"].as_str().ok_or_else(invalid)?;
        let builtin = gateway.is_some();
        let pinned = tls
            .map(|pin| crate::create_pinned_tls_client(&[hex::encode(pin)]))
            .transpose()?;
        let http = pinned.as_ref().or(gateway).unwrap_or(&self.http);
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
        let mut entry = if let Some(entry) = cached {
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
                    http,
                    "/v1/attestation/report",
                    &query,
                    ApiResource::ModelAttestation,
                )
                .await?;

            Evidence {
                model: model.to_owned(),
                tls: tls.copied(),
                started,
                nonce,
                report: evidence,
                verified: None,
            }
        };
        let keys = if let Some(keys) = entry.verified.as_ref().filter(|_| builtin) {
            keys.clone()
        } else {
            if let Some(all) = entry.report.get("all_attestations") {
                let mut serving = entry.report.clone();
                let object = serving.as_object_mut().ok_or_else(invalid)?;
                for field in [
                    "all_attestations",
                    "compose_manager_attestation",
                    "ohttp_key_config",
                    "ohttp_attestation",
                ] {
                    object.remove(field);
                }
                if !all.as_array().is_some_and(|items| items.contains(&serving)) {
                    return Err(invalid().into());
                }
            }
            let candidates = match entry.report.get("model_attestations") {
                Some(items) => items.as_array().ok_or_else(invalid)?.as_slice(),
                None => std::slice::from_ref(&entry.report),
            };
            let mut selected = Err(invalid());
            for report in candidates {
                if report["signing_algo"] != algorithm
                    || report["model_name"] != model
                    || report["key_mode"] != "ephemeral"
                    || report["request_nonce"] != hex::encode(entry.nonce)
                {
                    continue;
                }
                selected = async {
                    let encryption = decode(report, "encryption_public_key")?;
                    let signing = decode(report, "signing_public_key")?;
                    if report["signing_address"] != hex::encode(Sha512::digest(&signing)) {
                        return Err(invalid());
                    }
                    let data = verify_quote(report.clone(), entry.nonce).await?;
                    self.profile.verify_binding(
                        model,
                        &encryption,
                        &signing,
                        &entry.nonce,
                        tls,
                        &data,
                    )
                }
                .await;
                if selected.is_ok() {
                    break;
                }
            }
            selected?
        };
        let nonce = entry.nonce;
        if fresh && !self.attestation_cache_ttl.is_zero() {
            if builtin {
                entry.verified = Some(keys.clone());
            }
            *self.evidence.lock().map_err(|_| invalid())? = Some(entry);
        }
        let request = self
            .http
            .post(self.base.join(path).map_err(|_| invalid())?)
            .headers(self.headers.clone())
            .bearer_auth(&self.api_key)
            .json(payload)
            .build()
            .map_err(|_| invalid())?;
        let (request, pending) = keys.prepare(request)?;
        let mut response = match self.send(request, http, ApiResource::Completion).await {
            Ok(response) => response,
            Err(error) => {
                if matches!(error, InferenceError::Api(ApiError::StaleModelKey)) {
                    self.evidence
                        .lock()
                        .map_err(|_| invalid())?
                        .take_if(|e| e.nonce == nonce);
                }
                return Err(error);
            }
        };

        let read_error = |_| ApiError::Transport {
            resource: ApiResource::Completion,
            reason: ApiTransportReason::ResponseBody,
        };

        let unavailable = response
            .headers()
            .get("x-receipt-status")
            .is_some_and(|v| v == "unavailable");
        let (values, check) = if payload["stream"] == true {
            let mut stream = pending.into_stream()?;
            let mut events = Vec::new();
            let mut size = 0;
            while let Some(chunk) = response.chunk().await.map_err(read_error)? {
                size += chunk.len();
                if size > 64 << 20 {
                    return Err(ApiError::BodyTooLarge {
                        resource: ApiResource::Completion,
                    }
                    .into());
                }
                for value in stream.push(&chunk)? {
                    on_event(&value);
                    events.push(value);
                }
            }
            (events, stream.finish()?)
        } else {
            let bytes = bounded(response, ApiResource::Completion, 64 << 20).await?;
            let (value, check) = pending.open_json(&bytes)?;
            (vec![value], check)
        };

        let mut id = "";
        for value in &values {
            if value["id"].is_null() {
                continue;
            }
            let next = value["id"].as_str().ok_or_else(invalid)?;
            if next.trim().is_empty() {
                continue;
            }
            if matches!(next, "." | "..")
                || next.len() > 255
                || (!id.is_empty() && next != id)
                || !next
                    .bytes()
                    .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_' | b'.' | b':'))
            {
                return Err(invalid().into());
            }
            id = next;
        }
        if !unavailable && !id.is_empty() {
            for attempt in 0..3 {
                if attempt > 0 {
                    tokio::time::sleep(Duration::from_millis(50 * attempt)).await;
                }
                let receipt = match self
                    .get(
                        http,
                        &format!("/v1/signature/{id}"),
                        &[("signing_algo", algorithm)],
                        ApiResource::CompletionSignature,
                    )
                    .await
                {
                    Err(e) if e.retryable() => continue,
                    Err(InferenceError::Api(ApiError::HttpStatus { .. })) => break,
                    Err(e) => return Err(e),
                    Ok(v)
                        if (v["status"] == "unavailable"
                            || (v["error_code"].is_string() && v["message"].is_string()))
                            && [
                                "signature",
                                "signature_kind",
                                "text",
                                "signing_address",
                                "signing_algo",
                            ]
                            .iter()
                            .all(|key| v.get(key).is_none()) =>
                    {
                        continue
                    }
                    Ok(v) => v,
                };
                if receipt
                    .get("signature_kind")
                    .is_some_and(|v| v != "provider_tee")
                    || check
                        .verify(
                            receipt["signing_algo"].as_str().unwrap_or_default(),
                            receipt["signing_address"].as_str().unwrap_or_default(),
                            receipt["text"].as_str().unwrap_or_default(),
                            &decode(&receipt, "signature").unwrap_or_default(),
                        )
                        .is_err()
                {
                    return Err(crate::errors::protocol(
                        "e2ee.invalid_receipt",
                        "model receipt did not match the transcript",
                    )
                    .into());
                }
                return Ok(values);
            }
        }
        Err(ApiError::PQReceiptUnavailable {
            record: Box::new(check.record(id.into())),
            values,
        }
        .into())
    }
}

async fn bounded(
    mut response: reqwest::Response,
    resource: ApiResource,
    max: usize,
) -> Result<Vec<u8>, InferenceError> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| ApiError::Transport {
        resource,
        reason: ApiTransportReason::ResponseBody,
    })? {
        if bytes.len() + chunk.len() > max {
            return Err(ApiError::BodyTooLarge { resource }.into());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn decode(value: &Value, field: &str) -> Result<Vec<u8>, VerificationError> {
    let text = value[field].as_str().ok_or_else(invalid)?;
    hex::decode(text).map_err(|_| invalid())
}

#[derive(serde::Deserialize)]
pub(super) struct QuoteEvidence {
    pub(super) intel_quote: String,
    pub(super) event_log: crate::AttestationEventLog,
    pub(super) info: crate::cloud_api::WireInfo,
    pub(super) report_data: Option<String>,
    pub(super) compose_manager_attestation: Option<crate::ComposeManagerAttestation>,
    pub(super) nvidia_payload: Option<String>,
}

pub(crate) async fn authenticate(
    value: Value,
    challenge: [u8; 32],
    model: &str,
    options: &crate::InferenceClientOptions,
) -> Result<[u8; 64], VerificationError> {
    use crate::{
        AttestationPolicy, DeploymentVerifier, GpuEvidenceRequirement, MeasuredDeployment,
    };
    let evidence: QuoteEvidence = serde_json::from_value(value).map_err(|_| invalid())?;
    let nonce = hex::encode(challenge);
    let o = &options.model_verification;
    let policy = o.policy.as_ref().map(|policy| AttestationPolicy {
        accepted_tcb_statuses: policy.accepted_tcb_statuses.clone(),
    });
    let quote = crate::attestation::verify_tdx_quote_policy(
        &evidence.intel_quote,
        policy.as_ref(),
        o.tdx_quote.as_deref(),
    )
    .await?;
    crate::bindings::verify_report_data_claim(evidence.report_data.as_deref(), &quote.report_data)?;
    let app_compose = evidence.info.tcb_info.app_compose;
    crate::bindings::verify_app_compose_mrconfigid_binding(&app_compose, &quote.mr_config_id)?;
    let runtime_measurements =
        crate::event_log::verify_and_replay_rtmr3(&evidence.event_log, &quote.rt_mr3)?;
    let compose_manager = if let Some(manager) = evidence.compose_manager_attestation {
        Some(
            crate::compose_manager::verify_compose_manager_attestation(
                &manager,
                &app_compose,
                &nonce,
                policy.as_ref(),
                o.tdx_quote.as_deref(),
            )
            .await?,
        )
    } else {
        None
    };
    crate::inference::PolicyVerifier {
        model,
        original: o.deployment.as_deref(),
        policy: options.deployment_policy.as_deref(),
    }
    .verify(&MeasuredDeployment {
        app_compose,
        runtime_measurements,
        compose_manager,
    })
    .await?;
    crate::model::verify_gpu_evidence(
        evidence.nvidia_payload.as_deref(),
        &nonce,
        o.policy
            .as_ref()
            .map(|policy| policy.gpu_evidence)
            .unwrap_or(GpuEvidenceRequirement::IfPresent),
        o.gpu_evidence.as_deref(),
    )
    .await?;
    quote.report_data.try_into().map_err(|_| invalid())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::{matchers, Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn fresh_and_cached_challenge() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../../test-fixtures/pq-interop.json")).unwrap();
        for case in cases {
            let profile = match case["algorithm"].as_str().unwrap() {
                "ml-dsa-65" => Profile::MlDsa65,
                "ml-dsa-87" => Profile::MlDsa87,
                _ => panic!("unknown test profile"),
            };
            let encryption = decode(&case, "public_key").unwrap();
            let signing = decode(&case, "signing_key").unwrap();
            let report = json!({
                "model_name": "m",
                "key_mode": "ephemeral",
                "signing_algo": profile.name(),
                "signing_address": case["receipt"]["signing_address"],
                "signing_public_key": case["signing_key"],
                "encryption_public_key": case["public_key"],
                "request_nonce": hex::encode([0; 32]),
            });

            let server = MockServer::start().await;
            Mock::given(matchers::method("GET"))
                .respond_with(ResponseTemplate::new(200).set_body_json(&report))
                .up_to_n_times(1)
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(matchers::method("GET"))
                .respond_with(move |req: &wiremock::Request| {
                    let (_, challenge) = req.url.query_pairs().find(|(k, _)| k == "nonce").unwrap();
                    let mut current = report.clone();
                    current["request_nonce"] = json!(challenge);
                    ResponseTemplate::new(200).set_body_json(current)
                })
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(matchers::method("POST"))
                .respond_with(ResponseTemplate::new(503))
                .expect(1)
                .mount(&server)
                .await;

            let client =
                Client::new(server.uri().parse().unwrap(), String::new(), profile).unwrap();
            let verified = std::cell::RefCell::new(Vec::new());
            let verify = |report: Value, nonce: [u8; 32]| {
                assert_eq!(report["request_nonce"], hex::encode(nonce));
                let mut calls = verified.borrow_mut();
                calls.push(nonce);
                if calls.len() > 1 {
                    // Simulate a GPU verifier rejecting the cached report.
                    assert_eq!(calls[0], nonce);
                    return std::future::ready(Err(invalid()));
                }
                let digest = Sha512::new_with_prefix(format!(
                    "nearai-ephemeral-xwing-{}-model-key-v1\0",
                    profile.name()
                ))
                .chain_update(&encryption)
                .chain_update(&signing)
                .chain_update([0, 0, 0, 1, b'm', 0])
                .chain_update(nonce)
                .finalize();
                std::future::ready(Ok(digest.into()))
            };
            let payload = json!({"model": "m"});
            let request =
                || client.request_with_challenge("/v1/embeddings", &payload, None, verify, |_| {});

            assert_eq!(
                request().await.unwrap_err().code(),
                "e2ee.pq_binding_failed"
            );
            assert!(verified.borrow().is_empty());
            assert_eq!(server.received_requests().await.unwrap().len(), 1);

            assert_eq!(request().await.unwrap_err().code(), "api.http_status");
            assert_eq!(verified.borrow().len(), 1);
            assert_eq!(
                request().await.unwrap_err().code(),
                "e2ee.pq_binding_failed"
            );
            assert_eq!(verified.borrow().len(), 2);
            assert_eq!(server.received_requests().await.unwrap().len(), 3);
        }
    }

    #[tokio::test]
    async fn metadata_limit_counts_response_bytes() {
        let server = MockServer::start().await;
        Mock::given(matchers::method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes("12345"))
            .mount(&server)
            .await;

        let response = reqwest::get(server.uri()).await.unwrap();
        let error = bounded(response, ApiResource::ModelAttestation, 4)
            .await
            .unwrap_err();

        assert_eq!(error.code(), "api.body_too_large");
    }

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
        let unpinned = client
            .request(
                "/v1/embeddings",
                &json!({"model": "model"}),
                Some(&[0; 32]),
                |_| async { Ok([0; 64]) },
            )
            .await;

        assert!(unpinned.is_err());
        assert!(server.received_requests().await.unwrap().is_empty());

        let result = client
            .request(
                "/v1/embeddings",
                &json!({"model": "model"}),
                None,
                |_| async { Ok([0; 64]) },
            )
            .await;

        assert_eq!(result.unwrap_err().code(), "e2ee.pq_binding_failed");
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}
