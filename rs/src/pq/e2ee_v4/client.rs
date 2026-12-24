use super::{invalid, Profile};
use crate::{ApiError, ApiResource, ApiTransportReason, InferenceError, VerificationError};
use rand::{rngs::OsRng, RngCore};
use serde_json::Value;
use sha2::{Digest, Sha512};
use std::{
    future::Future,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};

#[derive(Clone)]
struct Evidence {
    model: String,
    tls: Option<[u8; 32]>,
    started: Instant,
    nonce: [u8; 32],
    report: Value,
    verified: Option<Selection>,
    retired: std::collections::HashSet<[u8; 64]>,
}

impl Evidence {
    fn retire(&mut self, selected: [u8; 64]) {
        self.retired.insert(selected);
        if self
            .verified
            .as_ref()
            .is_some_and(|active| key_id(&active.keys.encryption, &active.keys.signing) == selected)
        {
            self.verified = None;
        }
    }
}

#[derive(Clone)]
pub(crate) struct Selection {
    keys: super::ModelKeys,
    pub(crate) model: Option<crate::VerifiedModelAttestation>,
}

pub(crate) struct Receipt {
    pub(crate) client: std::sync::Arc<Client>,
    pub(crate) http: reqwest::Client,
    pub(crate) pin_failed: std::sync::Arc<AtomicBool>,
    pub(crate) record: super::Record,
    pub(crate) model: crate::VerifiedModelAttestation,
}

/// Authenticated HTTP client for the receipt-verified v4 profiles.
pub struct Client {
    http: reqwest::Client,
    pub(crate) headers: reqwest::header::HeaderMap,
    base: reqwest::Url,
    profile: Profile,
    evidence: Mutex<Option<Evidence>>,
    attesting: tokio::sync::Mutex<()>,
    /// Evidence lifetime, one hour by default. Zero disables caching.
    pub attestation_cache_ttl: Duration,
}

fn key_id(encryption: &[u8], signing: &[u8]) -> [u8; 64] {
    Sha512::new_with_prefix(encryption)
        .chain_update(signing)
        .finalize()
        .into()
}

impl Client {
    pub fn new(base: reqwest::Url, profile: Profile) -> Result<Self, InferenceError> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()
            .map_err(|_| invalid())?;

        Ok(Self {
            http,
            headers: Default::default(),
            base,
            profile,
            evidence: Mutex::new(None),
            attesting: tokio::sync::Mutex::new(()),
            attestation_cache_ttl: Duration::from_secs(3600),
        })
    }

    async fn get(
        &self,
        http: &reqwest::Client,
        path: &str,
        query: &[(&str, &str)],
        resource: ApiResource,
    ) -> Result<(Value, bool), InferenceError> {
        let request = self
            .http
            .get(self.base.join(path).map_err(|_| invalid())?)
            .headers(self.headers.clone())
            .query(query)
            .build()
            .map_err(|_| invalid())?;

        let response = http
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
        let allow_retry = response
            .headers()
            .get("x-should-retry")
            .is_none_or(|hint| hint != "false");
        let body = bounded(response, resource, 8 << 20).await?;
        let value =
            serde_json::from_slice(&body).map_err(|_| ApiError::InvalidJson { resource })?;
        Ok((value, allow_retry))
    }

    pub(crate) async fn attest<F, Fut>(
        &self,
        model: &str,
        tls: Option<&[u8; 32]>,
        gateway: Option<&reqwest::Client>,
        refresh: bool,
        verify_quote: F,
    ) -> Result<(Selection, bool), InferenceError>
    where
        F: Fn(Value, [u8; 32]) -> Fut,
        Fut: Future<
            Output = Result<
                (super::ModelKeys, Option<crate::VerifiedModelAttestation>),
                VerificationError,
            >,
        >,
    {
        let builtin = gateway.is_some();
        let pinned = tls
            .map(|pin| crate::create_pinned_tls_client(&[hex::encode(pin)]))
            .transpose()?;
        let http = pinned.as_ref().or(gateway).unwrap_or(&self.http);
        let algorithm = self.profile.name();
        // Each integrated client is scoped to a model and profile. Let concurrent
        // callers observe the completed cache fill before starting a challenge.
        let _guard = if builtin && !self.attestation_cache_ttl.is_zero() {
            Some(self.attesting.lock().await)
        } else {
            None
        };

        let snapshot = self.evidence.lock().map_err(|_| invalid())?.clone();
        let cached = snapshot.as_ref().filter(|entry| {
            !refresh
                && entry.model == model
                && entry.tls.as_ref() == tls
                && entry.started.elapsed() < self.attestation_cache_ttl
        });

        if let Some(entry) = cached {
            if let Some(keys) = entry.verified.as_ref().filter(|_| builtin) {
                return Ok((keys.clone(), true));
            }

            match self.select(entry, &verify_quote).await {
                Ok(keys) => {
                    let mut cache = self.evidence.lock().map_err(|_| invalid())?;
                    if let Some(current) = cache.as_mut() {
                        if current
                            .retired
                            .contains(&key_id(&keys.keys.encryption, &keys.keys.signing))
                        {
                            return Err(ApiError::StaleModelKey.into());
                        }
                        if builtin && current.nonce == entry.nonce && current.verified.is_none() {
                            current.verified = Some(keys.clone());
                        }
                    }

                    return Ok((keys, true));
                }
                Err(error) if entry.retired.is_empty() => return Err(error.into()),
                // The cached report has no eligible candidates left.
                Err(_) => {}
            }
        }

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

        let (evidence, _) = self
            .get(
                http,
                "/v1/attestation/report",
                &query,
                ApiResource::ModelAttestation,
            )
            .await?;

        let mut entry = Evidence {
            model: model.to_owned(),
            tls: tls.copied(),
            started,
            nonce,
            report: evidence,
            verified: None,
            retired: Default::default(),
        };
        let keys = self.select(&entry, &verify_quote).await?;

        if !self.attestation_cache_ttl.is_zero() {
            if builtin {
                entry.verified = Some(keys.clone());
            }
            let mut cache = self.evidence.lock().map_err(|_| invalid())?;
            if let Some(current) = cache.as_ref() {
                let selected = key_id(&keys.keys.encryption, &keys.keys.signing);
                if current.retired.contains(&selected)
                    && !snapshot
                        .as_ref()
                        .is_some_and(|prior| prior.retired.contains(&selected))
                {
                    return Err(ApiError::StaleModelKey.into());
                }
            }

            if cache.as_ref().is_none_or(|current| {
                current.started <= started
                    && snapshot.as_ref().is_some_and(|old| {
                        old.nonce == current.nonce && old.retired == current.retired
                    })
            }) {
                *cache = Some(entry);
            }
        }

        Ok((keys, false))
    }

    async fn select<F, Fut>(
        &self,
        entry: &Evidence,
        verify_quote: &F,
    ) -> Result<Selection, VerificationError>
    where
        F: Fn(Value, [u8; 32]) -> Fut,
        Fut: Future<
            Output = Result<
                (super::ModelKeys, Option<crate::VerifiedModelAttestation>),
                VerificationError,
            >,
        >,
    {
        let model = entry.model.as_str();
        let algorithm = self.profile.name();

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
                return Err(invalid());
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
                if !entry.retired.is_empty()
                    && entry.retired.contains(&key_id(&encryption, &signing))
                {
                    return Err(invalid());
                }
                if report["signing_address"] != hex::encode(Sha512::digest(&signing)) {
                    return Err(invalid());
                }
                let (keys, verified) = verify_quote(report.clone(), entry.nonce).await?;
                if keys.profile != self.profile
                    || keys.model != model
                    || keys.signing != signing
                    || keys.encryption != encryption
                {
                    return Err(invalid());
                }

                Ok(Selection {
                    keys,
                    model: verified,
                })
            }
            .await;
            if selected.is_ok() {
                break;
            }
        }
        selected
    }

    pub(crate) async fn start(
        &self,
        path: &str,
        payload: &Value,
        request_headers: &reqwest::header::HeaderMap,
        http: &reqwest::Client,
        selection: Selection,
        attempt: &mut crate::retry::Attempt,
    ) -> Result<(reqwest::Response, super::Pending), InferenceError> {
        let keys = selection.keys;
        let mut headers = request_headers.clone();
        for name in [
            "authorization",
            "proxy-authorization",
            "api-key",
            "x-api-key",
            "cookie",
            "host",
            "content-type",
        ] {
            headers.remove(name);
        }

        let request = self
            .http
            .post(self.base.join(path).map_err(|_| invalid())?)
            .headers(self.headers.clone())
            .headers(headers)
            .json(payload)
            .build()
            .map_err(|_| invalid())?;
        let (request, pending) = keys.prepare(request)?;
        let selected = key_id(&keys.encryption, &keys.signing);
        if self
            .evidence
            .lock()
            .map_err(|_| invalid())?
            .as_ref()
            .is_some_and(|entry| entry.retired.contains(&selected))
        {
            return Err(ApiError::StaleModelKey.into());
        }

        let resource = ApiResource::Completion;
        let response = http
            .execute(request)
            .await
            .map_err(|error| attempt.transport(error, resource))?;

        let status = response.status();
        if !status.is_success() {
            let headers = response.headers().clone();
            if matches!(status.as_u16(), 409 | 429 | 503) {
                let body = bounded(response, resource, 64 << 10).await?;
                let error = serde_json::from_slice::<Value>(&body).ok();
                let code = error.as_ref().and_then(|v| v["error"]["code"].as_str());
                let stale = status.as_u16() == 409 && code == Some("stale_model_key");
                let unavailable =
                    status.as_u16() != 409 && code == Some("ephemeral_replica_unavailable");
                if stale || unavailable {
                    let mut cache = self.evidence.lock().map_err(|_| invalid())?;
                    if let Some(entry) = cache.as_mut() {
                        entry.retire(selected);
                    }

                    // A caller must initiate the next request after a key rejection.
                    return Err(if stale {
                        ApiError::StaleModelKey
                    } else {
                        ApiError::HttpStatus {
                            resource,
                            status: status.as_u16(),
                        }
                    }
                    .into());
                }
            }
            attempt.status(status, &headers);
            return Err(ApiError::HttpStatus {
                resource,
                status: status.as_u16(),
            }
            .into());
        }

        Ok((response, pending))
    }

    #[cfg(test)]
    async fn test_exchange<F, Fut>(
        &self,
        model: &str,
        tls: Option<&[u8; 32]>,
        max_retries: u32,
        verify: F,
    ) -> Result<(), InferenceError>
    where
        F: Fn(Value, [u8; 32]) -> Fut,
        Fut: Future<Output = Result<[u8; 64], VerificationError>>,
    {
        let mut retries = 0;
        loop {
            let (selection, _) = self
                .attest(model, tls, None, false, |report, nonce| {
                    let verified = verify(report.clone(), nonce);
                    async move {
                        let data = verified.await?;
                        let keys = self.profile.verify_binding(
                            model,
                            &decode(&report, "encryption_public_key")?,
                            &decode(&report, "signing_public_key")?,
                            &nonce,
                            tls,
                            &data,
                        )?;

                        Ok((keys, None))
                    }
                })
                .await?;
            let mut attempt = crate::retry::Attempt::default();
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert("idempotency-key", "once".parse().unwrap());
            headers.insert("authorization", "ignored".parse().unwrap());
            headers.insert("x-client-pub-key", "ignored".parse().unwrap());

            let result = self
                .start(
                    "/v1/chat/completions",
                    &serde_json::json!({"model": model}),
                    &headers,
                    &self.http,
                    selection,
                    &mut attempt,
                )
                .await;

            if !attempt.wait_for_retry(retries, max_retries).await {
                return result.map(|_| ());
            }
            retries += 1;
        }
    }
}

impl Client {
    async fn lookup_receipt(
        &self,
        http: &reqwest::Client,
        id: &str,
        algorithm: &str,
        pin_failed: &AtomicBool,
    ) -> Result<Value, InferenceError> {
        for attempt in 0..3 {
            if pin_failed.load(Ordering::Acquire) {
                return Err(VerificationError::SpkiFingerprintMismatch.into());
            }
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(50 * attempt)).await;
            }
            match self
                .get(
                    http,
                    &format!("/v1/signature/{id}"),
                    &[("signing_algo", algorithm)],
                    ApiResource::CompletionSignature,
                )
                .await
            {
                Err(_) if pin_failed.load(Ordering::Acquire) => {
                    return Err(VerificationError::SpkiFingerprintMismatch.into());
                }
                Err(e) if e.retryable() => continue,
                Err(e) => return Err(e),
                Ok((v, allow_retry))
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
                    if !allow_retry {
                        break;
                    }
                    continue;
                }
                Ok((v, _)) => return Ok(v),
            };
        }
        Err(ApiError::CompletionSignatureUnavailable {
            provider_error_code: "receipt_unavailable".into(),
            provider_message: "Model receipt unavailable".into(),
        }
        .into())
    }
}

impl Receipt {
    pub(crate) async fn verify(&self) -> Result<crate::VerifiedCompletionResult, InferenceError> {
        let id = &self.record.id;
        let algorithm = self.record.algorithm.as_str();
        let receipt = self
            .client
            .lookup_receipt(&self.http, id, algorithm, &self.pin_failed)
            .await?;

        if receipt["signature_kind"] != "provider_tee"
            || self
                .record
                .verify(
                    receipt["signing_algo"].as_str().unwrap_or_default(),
                    receipt["signing_address"].as_str().unwrap_or_default(),
                    receipt["text"].as_str().unwrap_or_default(),
                    &decode(&receipt, "signature").unwrap_or_default(),
                )
                .is_err()
        {
            return Err(VerificationError::SignatureInvalid {
                signing_algo: self.model.evidence.signer.signing_algo,
            }
            .into());
        }

        let signature = crate::CompletionSignature {
            kind: crate::CompletionSignatureKind::ProviderTee,
            signed_text: self.record.text.clone(),
            signature: receipt["signature"]
                .as_str()
                .ok_or_else(invalid)?
                .to_owned(),
            signer: self.model.evidence.signer.clone(),
        };
        #[allow(deprecated)]
        let attestation = crate::VerifiedCompletionAttestation::Model(self.model.clone());
        Ok(crate::VerifiedCompletionResult {
            id: id.clone(),
            signature,
            attestation,
            attestations: vec![self.model.clone()],
        })
    }
}

pub(crate) async fn read_json(response: reqwest::Response) -> Result<Vec<u8>, InferenceError> {
    bounded(response, ApiResource::Completion, 64 << 20).await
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

pub(crate) async fn authenticate(
    value: Value,
    challenge: [u8; 32],
    model: &str,
    options: &crate::InferenceClientOptions,
) -> Result<(super::ModelKeys, Option<crate::VerifiedModelAttestation>), VerificationError> {
    let report = crate::cloud_api::decode_model_value(&value).map_err(|_| invalid())?;
    let o = &options.model_verification;
    let policy = crate::inference::PolicyVerifier {
        model,
        original: o.deployment.as_deref(),
        policy: options.deployment_policy.as_deref(),
    };
    let binding = crate::ModelClientBinding {
        nonce: hex::encode(challenge),
        key_mode: Some(crate::ModelKeyMode::Ephemeral),
        model_name: Some(model.into()),
        signing_algo: Some(report.evidence.signer.signing_algo),
    };
    let verifiers = o.verifiers(Some(&policy)).resolved();

    let (verified, keys) = crate::model::verify_model(
        &report,
        &binding,
        o.policy.as_ref(),
        verifiers,
        None,
        None,
        None,
    )
    .await?;
    Ok((keys.ok_or_else(invalid)?, Some(verified)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::{matchers, Mock, MockServer, ResponseTemplate};

    #[test]
    fn retire_only_the_rejected_pair_on_current_evidence() {
        let keys = super::super::ModelKeys {
            profile: Profile::MlDsa65,
            model: "m".to_owned(),
            digest: [0; 64],
            encryption: vec![1],
            signing: vec![2],
        };
        let active = key_id(&keys.encryption, &keys.signing);
        let stale = key_id(&keys.encryption, &[3]);
        let mut entry = Evidence {
            model: keys.model.clone(),
            tls: None,
            started: Instant::now(),
            nonce: [1; 32],
            report: Value::Null,
            verified: Some(Selection { keys, model: None }),
            retired: Default::default(),
        };

        entry.retire(stale);
        assert!(entry.verified.is_some());

        entry.retire(active);
        assert!(entry.verified.is_none());
        assert_eq!(entry.retired, [active, stale].into());
    }

    #[tokio::test]
    async fn receipt_polling_stops_on_pin_failure() {
        let server = MockServer::start().await;
        let client = Client::new(server.uri().parse().unwrap(), Profile::MlDsa65).unwrap();
        let pin_failed = AtomicBool::new(true);

        let error = client
            .lookup_receipt(&client.http, "receipt", client.profile.name(), &pin_failed)
            .await
            .unwrap_err();

        assert_eq!(error.code(), "binding.spki_fingerprint_mismatch");
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn receipt_polling_stops_on_denial_or_explicit_hint() {
        for (status, code) in [
            (403, "api.http_status"),
            (200, "api.completion_signature_unavailable"),
        ] {
            let server = MockServer::start().await;
            let client = Client::new(server.uri().parse().unwrap(), Profile::MlDsa65).unwrap();
            Mock::given(matchers::method("GET"))
                .respond_with(
                    ResponseTemplate::new(status)
                        .insert_header("x-should-retry", "false")
                        .set_body_json(json!({"status":"unavailable"})),
                )
                .expect(1)
                .mount(&server)
                .await;

            let error = client
                .lookup_receipt(
                    &client.http,
                    "receipt",
                    client.profile.name(),
                    &AtomicBool::new(false),
                )
                .await
                .unwrap_err();

            assert_eq!(error.code(), code);
        }
    }

    #[tokio::test]
    async fn pq_snp_model_policy() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../../../test-fixtures/pq-interop.json"))
                .unwrap();
        let envelope = include_bytes!("../../../../test-fixtures/turin-with-chain.scale");
        let mut options = crate::InferenceClientOptions::default();
        options.model_verification.policy = Some(crate::ModelAttestationPolicy {
            accepted_tcb_statuses: Some(vec![]),
            ..Default::default()
        });

        for case in cases {
            let model = case["model"].as_str().unwrap();
            let nonce = [1; 32];
            let mut report = json!({
                "model_name": model,
                "key_mode": "ephemeral",
                "request_nonce": hex::encode(nonce),
                "signing_algo": case["algorithm"],
                "signing_address": case["receipt"]["signing_address"],
                "signing_public_key": case["signing_key"],
                "encryption_public_key": case["public_key"],
                "info": {"tcb_info": {"app_compose": "{}"}},
                "intel_quote": "",
                "event_log": [],
                "dstack_attestation": hex::encode(envelope),
            });

            // An empty policy rejects the SNP report before collateral lookup.
            let result = authenticate(report.clone(), nonce, model, &options).await;
            assert!(matches!(
                result,
                Err(VerificationError::TcbStatusNotAllowed { .. })
            ));

            report["dstack_attestation"] = json!(hex::encode(&envelope[..4]));
            report["intel_quote"] = json!("aa");
            let result = authenticate(report, nonce, model, &options).await;
            assert_eq!(result.err().unwrap().code(), "quote.verification_failed");
        }
    }

    fn exchange_client(server: &MockServer, profile: Profile) -> Client {
        let mut client = Client::new(server.uri().parse().unwrap(), profile).unwrap();

        // Keep mock connection recycling from consuming a scripted retry.
        client
            .headers
            .insert("connection", "close".parse().unwrap());
        client
    }

    #[tokio::test]
    async fn replica_recovery() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../../../test-fixtures/pq-interop.json"))
                .unwrap();
        for case in cases {
            let profile = match case["algorithm"].as_str().unwrap() {
                "ml-dsa-65" => Profile::MlDsa65,
                "ml-dsa-87" => Profile::MlDsa87,
                _ => panic!("unknown test profile"),
            };
            let mut alternate = decode(&case, "signing_key").unwrap();
            alternate[0] ^= 1;
            let server = MockServer::start().await;
            Mock::given(matchers::method("GET"))
                .respond_with(move |req: &wiremock::Request| {
                    let (_, challenge) = req.url.query_pairs().find(|(k, _)| k == "nonce").unwrap();
                    let reports =
                        [decode(&case, "signing_key").unwrap(), alternate.clone()].map(|key| {
                            json!({
                                "model_name": "m",
                                "key_mode": "ephemeral",
                                "signing_algo": profile.name(),
                                "signing_address": hex::encode(Sha512::digest(&key)),
                                "signing_public_key": hex::encode(key),
                                "encryption_public_key": case["public_key"],
                                "request_nonce": challenge,
                            })
                        });
                    ResponseTemplate::new(200).set_body_json(json!({"model_attestations": reports}))
                })
                .mount(&server)
                .await;

            // An ordinary retryable error permits one replay after the server delay.
            Mock::given(matchers::method("POST"))
                .respond_with(ResponseTemplate::new(503).insert_header("retry-after-ms", "1"))
                .up_to_n_times(1)
                .mount(&server)
                .await;

            let failures = [
                (429, "rate_limit_exceeded"),
                (503, ""),
                (429, "ephemeral_replica_unavailable"),
                (503, "ephemeral_replica_unavailable"),
                (409, "stale_model_key"),
                (503, ""),
            ];
            for (status, code) in failures {
                Mock::given(matchers::method("POST"))
                    .respond_with(
                        ResponseTemplate::new(status)
                            .insert_header(
                                "x-should-retry",
                                if status == 409 { "true" } else { "false" },
                            )
                            .set_body_json(json!({"error": {"code": code}})),
                    )
                    .up_to_n_times(1)
                    .mount(&server)
                    .await;
            }

            let client = exchange_client(&server, profile);
            for (_, code) in failures {
                let error = client
                    .test_exchange("m", None, 1, |report, nonce| async move {
                        let digest = Sha512::new_with_prefix(format!(
                            "nearai-ephemeral-xwing-{}-model-key-v1\0",
                            profile.name()
                        ))
                        .chain_update(decode(&report, "encryption_public_key")?)
                        .chain_update(decode(&report, "signing_public_key")?)
                        .chain_update([0, 0, 0, 1, b'm', 0])
                        .chain_update(nonce)
                        .finalize();
                        Ok(digest.into())
                    })
                    .await
                    .unwrap_err();

                let expected = if code == "stale_model_key" {
                    "api.stale_model_key"
                } else {
                    "api.http_status"
                };
                assert_eq!(error.code(), expected);
            }

            let requests = server.received_requests().await.unwrap();
            for request in &requests {
                if request.method == "POST" {
                    assert_eq!(request.headers["idempotency-key"], "once");
                    assert!(!request.headers.contains_key("authorization"));
                    assert!(!request.headers.contains_key("x-client-pub-key"));
                } else {
                    assert!(!request.headers.contains_key("idempotency-key"));
                }
            }

            let pins: Vec<_> = requests
                .iter()
                .filter_map(|r| r.headers.get("x-model-pub-key"))
                .collect();
            assert_eq!(pins.len(), 7);
            let (first, second) = (pins[0], pins[4]);
            assert_ne!(first, second);
            assert_eq!(pins, [first, first, first, first, second, first, second]);
            assert_eq!(requests.len(), 9);
        }
    }

    #[tokio::test]
    async fn fresh_and_cached_challenge() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../../../test-fixtures/pq-interop.json"))
                .unwrap();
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

            let client = exchange_client(&server, profile);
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
            let request = || client.test_exchange("m", None, 0, verify);

            assert_eq!(
                request().await.unwrap_err().code(),
                "e2ee.decryption_failed"
            );
            assert!(verified.borrow().is_empty());
            assert_eq!(server.received_requests().await.unwrap().len(), 1);

            assert_eq!(request().await.unwrap_err().code(), "api.http_status");
            assert_eq!(verified.borrow().len(), 1);
            assert_eq!(
                request().await.unwrap_err().code(),
                "e2ee.decryption_failed"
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

        let client = Client::new(server.uri().parse().unwrap(), Profile::MlDsa65).unwrap();
        let unpinned = client
            .test_exchange("model", Some(&[0; 32]), 0, |_, _| async { Ok([0; 64]) })
            .await;

        assert!(unpinned.is_err());
        assert!(server.received_requests().await.unwrap().is_empty());

        let result = client
            .test_exchange("model", None, 0, |_, _| async { Ok([0; 64]) })
            .await;

        assert_eq!(result.unwrap_err().code(), "e2ee.decryption_failed");
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}
