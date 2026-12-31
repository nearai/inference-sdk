//! Ephemeral model key selection and receipt verification on a verified Gateway session.
use super::*;
use crate::pq::e2ee_v4::{invalid, ModelKeys, Pending};
use rand::seq::SliceRandom;
use sha2::{Digest, Sha512};
use std::{collections::HashSet, future::Future};

type KeyId = [u8; 64];

fn key_id(report: &ModelAttestation) -> Result<KeyId, VerificationError> {
    let decode = |key: Option<&str>| hex::decode(key.ok_or_else(invalid)?).map_err(|_| invalid());
    Ok(
        Sha512::new_with_prefix(decode(report.encryption_public_key.as_deref())?)
            .chain_update(decode(report.signing_public_key.as_deref())?)
            .finalize()
            .into(),
    )
}

#[derive(Clone)]
pub(super) struct Selection {
    keys: ModelKeys,
    id: KeyId,
    pub(super) model: VerifiedModelAttestation,
}

#[derive(Clone)]
struct Evidence {
    started: Instant,
    fetched: Arc<FetchedModelAttestations>,
    verified: Vec<Arc<Selection>>,
    retired: HashSet<KeyId>,
}

impl Evidence {
    fn retire(&mut self, id: KeyId) {
        self.retired.insert(id);
        self.verified.retain(|candidate| candidate.id != id);
    }

    async fn verify_all<F, Fut>(&self, verify: &F) -> Result<Vec<Arc<Selection>>, VerificationError>
    where
        F: Fn(ModelAttestation, ModelClientBinding) -> Fut,
        Fut: Future<Output = Result<(ModelKeys, VerifiedModelAttestation), VerificationError>>,
    {
        let binding = &self.fetched.client_binding;
        let mut last_error = None;
        let mut verified = Vec::new();

        for report in &self.fetched.attestations {
            if Some(report.evidence.signer.signing_algo) != binding.signing_algo
                || report.model_name != binding.model_name
                || report.key_mode.as_deref() != Some("ephemeral")
                || report.evidence.nonce != binding.nonce
            {
                continue;
            }

            let Ok(id) = key_id(report) else {
                continue;
            };
            if self.retired.contains(&id) {
                continue;
            }

            match verify(report.clone(), binding.clone()).await {
                Ok((keys, model)) => verified.push(Arc::new(Selection { keys, model, id })),
                // Missing collateral must not hide a different verification failure.
                Err(VerificationError::QuoteCollateralUnavailable) if last_error.is_some() => {}
                Err(error) => last_error = Some(error),
            }
        }

        if verified.is_empty() {
            return Err(last_error.unwrap_or_else(invalid));
        }

        // Keep a random order for this session, including failover after retirement.
        verified.shuffle(&mut rand::thread_rng());
        Ok(verified)
    }
}

#[derive(Default)]
pub(super) struct EvidenceCache {
    evidence: StdMutex<Option<Evidence>>,
    attesting: Mutex<()>,
}

impl EvidenceCache {
    pub(super) async fn attest<F, Fut>(
        &self,
        api: &AttestationClient,
        model: &str,
        options: &InferenceClientOptions,
        refresh: bool,
        verify: F,
    ) -> Result<(Selection, bool), InferenceError>
    where
        F: Fn(ModelAttestation, ModelClientBinding) -> Fut,
        Fut: Future<Output = Result<(ModelKeys, VerifiedModelAttestation), VerificationError>>,
    {
        // Serialize fills for this model. Rejections can still retire a key during verification.
        let ttl = options.effective_attestation_ttl();
        let _guard = if ttl.is_zero() {
            None
        } else {
            Some(self.attesting.lock().await)
        };
        let snapshot = self.evidence.lock().map_err(|_| invalid())?.clone();
        if let Some(entry) = snapshot
            .as_ref()
            .filter(|e| !refresh && e.started.elapsed() < ttl)
        {
            if let Some(active) = entry.verified.first() {
                return Ok((active.as_ref().clone(), true));
            }
            // All verified replicas were retired. Request a fresh challenge.
        }

        let started = Instant::now();
        let fetched = api
            .fetch_model_attestations(model, Some(options.signing_algo), None)
            .await?;

        let mut entry = Evidence {
            started,
            fetched: Arc::new(fetched),
            verified: Vec::new(),
            retired: HashSet::new(),
        };

        entry.verified = entry.verify_all(&verify).await?;
        let keys = entry.verified[0].as_ref().clone();

        if !ttl.is_zero() {
            let mut cache = self.evidence.lock().map_err(|_| invalid())?;
            if let (Some(current), Some(prior)) = (cache.as_ref(), snapshot.as_ref()) {
                if current.retired != prior.retired {
                    if current.retired.contains(&keys.id) {
                        return Err(ApiError::StaleModelKey.into());
                    }
                    return Ok((keys, false));
                }
            }
            *cache = Some(entry);
        }
        Ok((keys, false))
    }
}

pub(super) async fn authenticate(
    report: ModelAttestation,
    binding: ModelClientBinding,
    model: &str,
    options: &InferenceClientOptions,
) -> Result<(ModelKeys, VerifiedModelAttestation), VerificationError> {
    let o = &options.model_verification;
    let policy = PolicyVerifier {
        model,
        original: o.deployment.as_deref(),
        policy: options.deployment_policy.as_deref(),
    };
    let verifiers = o.verifiers(Some(&policy)).resolved();

    let (verified, keys) =
        crate::model::verify_model(&report, &binding, o.policy.as_ref(), verifiers, None, None)
            .await?;
    Ok((keys.ok_or_else(invalid)?, verified))
}

impl ModelSession {
    pub(super) async fn start(
        &self,
        request: reqwest::Request,
        path: &'static str,
        payload: &Value,
        attempt: &mut crate::retry::Attempt,
    ) -> Result<(reqwest::Response, Pending), InferenceError> {
        let (request, pending) = self.selection.keys.prepare_at(request, path, payload)?;
        let selected = self.selection.id;
        if self
            .cache
            .evidence
            .lock()
            .map_err(|_| invalid())?
            .as_ref()
            .is_some_and(|entry| entry.retired.contains(&selected))
        {
            return Err(ApiError::StaleModelKey.into());
        }

        let response = execute_completion(&self.gateway.client, request, attempt).await?;
        let status = response.status();
        if status.is_success() {
            return Ok((response, pending));
        }

        let resource = ApiResource::Completion;
        let headers = response.headers().clone();
        let error = ApiError::HttpStatus {
            resource,
            status: status.as_u16(),
        };
        if matches!(status.as_u16(), 409 | 429 | 503) {
            let body = cloud_api::bounded_body(response, resource, 64 << 10).await?;
            let stale = status == StatusCode::CONFLICT && is_stale_model_key(&body);
            let unavailable = status != StatusCode::CONFLICT && replica_unavailable(&body);
            if stale || unavailable {
                if let Some(entry) = self.cache.evidence.lock().map_err(|_| invalid())?.as_mut() {
                    entry.retire(selected);
                }

                // Only a new caller-initiated request may try another replica.
                return Err(if stale {
                    ApiError::StaleModelKey
                } else {
                    error
                }
                .into());
            }
        }
        attempt.status(status, &headers);
        Err(error.into())
    }
}

pub(super) struct CachedModelReceipt {
    pub(super) gateway: Arc<GatewaySession>,
    pub(super) record: pq::e2ee_v4::Record,
    pub(super) model: VerifiedModelAttestation,
}

async fn lookup_receipt(
    api: &AttestationClient,
    id: &str,
    algorithm: SigningAlgo,
    pin_failed: &AtomicBool,
) -> Result<CompletionSignature, InferenceError> {
    for attempt in 0..3 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(50 * attempt)).await;
        }
        if pin_failed.load(Ordering::Acquire) {
            return Err(VerificationError::SpkiFingerprintMismatch.into());
        }

        let result = api.signature_response(id, Some(algorithm)).await;
        if pin_failed.load(Ordering::Acquire) {
            return Err(VerificationError::SpkiFingerprintMismatch.into());
        }

        let lookup = match result {
            Err(e) if e.retryable() => continue,
            other => other?,
        };
        if let Err(error) = &lookup.signature {
            let pending = matches!(error, ApiError::CompletionSignatureUnavailable { .. });
            if lookup.allow_retry && (pending || error.retryable()) {
                continue;
            }
        }
        return Ok(lookup.signature?);
    }

    Err(ApiError::CompletionSignatureUnavailable {
        provider_error_code: "receipt_unavailable".into(),
        provider_message: "Model receipt unavailable".into(),
    }
    .into())
}

impl CachedModelReceipt {
    pub(super) async fn verify(&self) -> Result<VerifiedCompletionResult, InferenceError> {
        let id = &self.record.id;
        let algorithm = self.model.evidence.signer.signing_algo;
        let signature =
            lookup_receipt(&self.gateway.api, id, algorithm, &self.gateway.pin_failed).await?;
        self.record.verify_signature(&signature, algorithm)?;

        #[allow(deprecated)]
        let attestation = VerifiedCompletionAttestation::Model(self.model.clone());
        Ok(VerifiedCompletionResult {
            id: id.clone(),
            signature,
            attestation,
            attestations: vec![self.model.clone()],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::golden_measurements::tests as fixtures;
    use crate::pq::Profile;
    use serde_json::json;
    use wiremock::{matchers, Mock, MockServer, ResponseTemplate};

    fn decode(value: &Value, field: &str) -> Result<Vec<u8>, VerificationError> {
        hex::decode(value[field].as_str().ok_or_else(invalid)?).map_err(|_| invalid())
    }

    fn api(server: &MockServer) -> AttestationClient {
        AttestationClient::with_base_url(None, &format!("{}/tenant/v1", server.uri())).unwrap()
    }

    fn verified_evidence(active: KeyId) -> Evidence {
        let (keys, _) = Profile::MlDsa65
            .model_keys("m", &[1; 1216], &[2; 1952])
            .unwrap();
        Evidence {
            started: Instant::now(),
            fetched: Arc::new(FetchedModelAttestations {
                attestations: vec![],
                client_binding: test_binding("m", SigningAlgo::MlDsa65, [1; 32]),
            }),
            verified: vec![Arc::new(Selection {
                keys,
                id: active,
                model: fixtures::model(),
            })],
            retired: Default::default(),
        }
    }

    #[test]
    fn retire_only_the_rejected_pair_on_current_evidence() {
        let active = [1; 64];
        let stale = [2; 64];
        let mut entry = verified_evidence(active);
        entry.retire(stale);
        assert_eq!(entry.verified.len(), 1);

        entry.retire(active);
        assert!(entry.verified.is_empty());
        assert_eq!(entry.retired, [active, stale].into());
    }

    #[tokio::test]
    async fn receipt_polling_stops_on_pin_failure() {
        let server = MockServer::start().await;
        let client = api(&server);
        let pin_failed = AtomicBool::new(true);

        let error = lookup_receipt(&client, "receipt", SigningAlgo::MlDsa65, &pin_failed)
            .await
            .unwrap_err();

        assert_eq!(error.code(), "binding.spki_fingerprint_mismatch");
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn receipt_polling_stops_on_denial_or_explicit_hint() {
        for (status, code) in [
            (403, "api.http_status"),
            (429, "api.http_status"),
            (200, "api.completion_signature_unavailable"),
        ] {
            let server = MockServer::start().await;
            let client = api(&server);
            Mock::given(matchers::method("GET"))
                .respond_with(
                    ResponseTemplate::new(status)
                        .insert_header("x-should-retry", "false")
                        .set_body_json(json!({"status":"unavailable"})),
                )
                .expect(1)
                .mount(&server)
                .await;

            let error = lookup_receipt(
                &client,
                "receipt",
                SigningAlgo::MlDsa65,
                &AtomicBool::new(false),
            )
            .await
            .unwrap_err();

            assert_eq!(error.code(), code);
        }
    }

    #[tokio::test]
    async fn receipt_polling_preserves_the_selected_signer() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../../test-fixtures/pq-interop.json")).unwrap();
        for case in cases {
            let server = MockServer::start().await;
            let algorithm: SigningAlgo = serde_json::from_value(case["algorithm"].clone()).unwrap();
            let lookup = || {
                Mock::given(matchers::method("GET"))
                    .and(matchers::path("/tenant/v1/signature/receipt"))
                    .and(matchers::query_param("signing_algo", algorithm.to_string()))
            };
            lookup()
                .respond_with(
                    ResponseTemplate::new(200).set_body_json(json!({"status": "unavailable"})),
                )
                .up_to_n_times(1)
                .expect(1)
                .mount(&server)
                .await;
            let mut receipt = case["receipt"].clone();
            receipt["signature_kind"] = json!("provider_tee");
            lookup()
                .respond_with(ResponseTemplate::new(200).set_body_json(receipt))
                .expect(1)
                .mount(&server)
                .await;

            let signature =
                lookup_receipt(&api(&server), "receipt", algorithm, &AtomicBool::new(false))
                    .await
                    .unwrap();

            assert_eq!(signature.signer.signing_algo, algorithm);
            assert_eq!(signature.kind, CompletionSignatureKind::ProviderTee);
            assert_eq!(signature.signed_text, case["receipt"]["text"]);
        }
    }

    fn test_binding(model: &str, algorithm: SigningAlgo, nonce: [u8; 32]) -> ModelClientBinding {
        ModelClientBinding {
            nonce: hex::encode(nonce),
            key_mode: Some(ModelKeyMode::Ephemeral),
            model_name: Some(model.to_owned()),
            signing_algo: Some(algorithm),
        }
    }

    #[tokio::test]
    async fn collateral_errors_do_not_mask_other_candidate_failures() {
        let binding = test_binding("m", SigningAlgo::MlDsa65, [1; 32]);
        let mut report = (*fixtures::model().report).clone();
        report.evidence.nonce = binding.nonce.clone();
        report.evidence.signer.signing_algo = SigningAlgo::MlDsa65;
        report.model_name = binding.model_name.clone();
        report.key_mode = Some("ephemeral".into());
        report.signing_public_key = Some(hex::encode([1; 1952]));
        report.encryption_public_key = Some(hex::encode([2; 1216]));

        let entry = Evidence {
            started: Instant::now(),
            fetched: Arc::new(FetchedModelAttestations {
                attestations: vec![report.clone(), report],
                client_binding: binding,
            }),
            verified: Vec::new(),
            retired: HashSet::new(),
        };

        let unavailable = VerificationError::QuoteCollateralUnavailable;
        let mismatch = VerificationError::ReportDataMismatch { binding: "model" };
        for (failures, expected) in [
            ([&unavailable, &unavailable], &unavailable),
            ([&unavailable, &mismatch], &mismatch),
            ([&mismatch, &unavailable], &mismatch),
        ] {
            let failures = std::cell::RefCell::new(failures.into_iter());

            let result = entry
                .verify_all(&|_, _| {
                    let error = failures.borrow_mut().next().unwrap().clone();
                    std::future::ready(Err(error))
                })
                .await;

            let error = result.err().expect("no candidate verified");
            assert_eq!(error.code(), expected.code());
            assert_eq!(error.retryable(), expected.retryable());
        }
    }

    #[tokio::test]
    async fn pq_snp_model_policy() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../../test-fixtures/pq-interop.json")).unwrap();
        let envelope = include_bytes!("../../../test-fixtures/turin-with-chain.scale");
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
            let algorithm = serde_json::from_value(case["algorithm"].clone()).unwrap();
            let binding = test_binding(model, algorithm, nonce);
            let decoded = cloud_api::decode_model_value(&report).unwrap();
            let result = authenticate(decoded, binding.clone(), model, &options).await;
            assert!(matches!(
                result,
                Err(VerificationError::TcbStatusNotAllowed { .. })
            ));

            report["dstack_attestation"] = json!(hex::encode(&envelope[..4]));
            report["intel_quote"] = json!("aa");
            let decoded = cloud_api::decode_model_value(&report).unwrap();
            let result = authenticate(decoded, binding, model, &options).await;
            assert_eq!(result.err().unwrap().code(), "quote.verification_failed");
        }
    }

    struct Exchange {
        client: InferenceClient,
        gateway: Arc<GatewaySession>,
        cache: Arc<EvidenceCache>,
        profile: Profile,
    }

    fn verified_gateway_session(
        server: &MockServer,
        options: &InferenceClientOptions,
    ) -> Arc<GatewaySession> {
        let client = ordinary_client().unwrap();
        Arc::new(GatewaySession {
            api: api(server)
                .with_headers(options.headers.clone())
                .with_http_client(client.clone()),
            client,
            gateway: fixtures::gateway("ab"),
            ohttp: None,
            pin_failed: Arc::default(),
        })
    }

    fn exchange_client(server: &MockServer, profile: Profile) -> Exchange {
        let mut options = InferenceClientOptions {
            base_url: format!("{}/tenant/v1", server.uri()),
            signing_algo: match profile {
                Profile::MlDsa65 => SigningAlgo::MlDsa65,
                Profile::MlDsa87 => SigningAlgo::MlDsa87,
            },
            e2ee: true,
            ..Default::default()
        };
        // Keep mock connection recycling from consuming a scripted retry.
        options
            .headers
            .insert("connection", "close".parse().unwrap());
        Exchange {
            gateway: verified_gateway_session(server, &options),
            client: InferenceClient::with_options(options).unwrap(),
            cache: Arc::default(),
            profile,
        }
    }

    impl Exchange {
        async fn test_exchange<F, Fut>(
            &self,
            model: &str,
            max_retries: u32,
            verify: F,
        ) -> Result<(), InferenceError>
        where
            F: Fn(ModelAttestation, [u8; 32]) -> Fut,
            Fut: Future<Output = Result<[u8; 64], VerificationError>>,
        {
            let mut retries = 0;
            loop {
                let (selection, _) = self
                    .cache
                    .attest(
                        &self.gateway.api,
                        model,
                        &self.client.inner.options,
                        false,
                        |report, binding| {
                            let mut nonce = [0; 32];
                            hex::decode_to_slice(&binding.nonce, &mut nonce).unwrap();
                            let verified = verify(report.clone(), nonce);
                            async move {
                                let data = verified.await?;
                                let keys = self.profile.verify_model_keys(
                                    &report,
                                    model,
                                    &binding.nonce,
                                    None,
                                    &data,
                                )?;
                                Ok((keys, fixtures::model()))
                            }
                        },
                    )
                    .await?;

                let session = ModelSession {
                    gateway: self.gateway.clone(),
                    cache: self.cache.clone(),
                    selection,
                    golden_measurements: None,
                };
                let mut headers = HeaderMap::new();
                headers.insert("idempotency-key", "once".parse().unwrap());
                headers.insert("authorization", "ignored".parse().unwrap());
                headers.insert("x-client-pub-key", "ignored".parse().unwrap());
                let payload = json!({"model": model});
                let request = self
                    .client
                    .model_request("chat/completions", &payload, &headers)?;
                assert_eq!(self.client.model_route(&request)?, "chat/completions");
                let mut attempt = retry::Attempt::default();
                let result = session
                    .start(request, "/v1/chat/completions", &payload, &mut attempt)
                    .await;
                if !attempt.wait_for_retry(retries, max_retries).await {
                    return result.map(|_| ());
                }
                retries += 1;
            }
        }
    }

    #[tokio::test]
    async fn cached_pq_evidence_does_not_bypass_golden_on_send() {
        let server = MockServer::start().await;
        let client = InferenceClient::with_options(InferenceClientOptions {
            base_url: format!("{}/tenant/v1", server.uri()),
            e2ee: true,
            signing_algo: SigningAlgo::MlDsa65,
            golden_measurements: Some(cache_tests::golden_policy_once()),
            ..Default::default()
        })
        .unwrap();
        {
            let mut state = client.inner.state.lock().await;
            let gateway = verified_gateway_session(&server, &client.inner.options);
            state.gateway = Some((Instant::now(), gateway));
            let cache = state
                .model_evidence
                .entry(("m".into(), Profile::MlDsa65.name()))
                .or_default();
            *cache.evidence.lock().unwrap() = Some(verified_evidence([1; 64]));
        }

        assert!(client
            .verify("m")
            .await
            .unwrap()
            .golden_measurements
            .is_some());
        let request = client.chat_request(json!({"model": "m"})).unwrap();
        assert!(matches!(
            client.send(request).await,
            Err(InferenceError::Verification(
                VerificationError::GoldenMeasurements { reason: "revoked" }
            ))
        ));
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn model_requests_are_confined_to_the_configured_root() {
        let server = MockServer::start().await;
        let exchange = exchange_client(&server, Profile::MlDsa65);
        let client = &exchange.client;
        let request = client.chat_request(json!({"model": "m"})).unwrap();
        assert_eq!(request.url().path(), "/tenant/v1/chat/completions");
        assert_eq!(client.model_route(&request).unwrap(), "chat/completions");

        for path in [
            "/v1/chat/completions",
            "/tenant/v1/other/chat/completions",
            "/tenant/v1/chat/completions?q=1",
        ] {
            let mut invalid = request.try_clone().unwrap();
            *invalid.url_mut() = request.url().join(path).unwrap();

            let error = client.send(invalid).await.err().unwrap();
            assert_eq!(error.code(), "api.invalid_input");
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn replica_recovery() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../../test-fixtures/pq-interop.json")).unwrap();
        for case in cases {
            let profile = match case["algorithm"].as_str().unwrap() {
                "ml-dsa-65" => Profile::MlDsa65,
                "ml-dsa-87" => Profile::MlDsa87,
                _ => panic!("unknown test profile"),
            };
            let mut alternate = decode(&case, "signing_key").unwrap();
            let mut rejected = alternate.clone();
            alternate[0] ^= 1;
            rejected[0] ^= 2;
            let rejected_key = hex::encode(&rejected);

            let server = MockServer::start().await;
            Mock::given(matchers::method("GET"))
                .respond_with(move |req: &wiremock::Request| {
                    let (_, challenge) = req.url.query_pairs().find(|(k, _)| k == "nonce").unwrap();
                    let reports = [
                        decode(&case, "signing_key").unwrap(),
                        rejected.clone(),
                        alternate.clone(),
                    ]
                    .map(|key| {
                        json!({
                            "model_name": "m",
                            "key_mode": "ephemeral",
                            "signing_algo": profile.name(),
                            "signing_address": hex::encode(Sha512::digest(&key)),
                            "signing_public_key": hex::encode(key),
                            "encryption_public_key": case["public_key"],
                            "request_nonce": challenge,
                            "info": {"tcb_info": {"app_compose": "{}"}},
                            "intel_quote": "",
                            "event_log": [],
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
            let checks = std::cell::Cell::new(0);
            for (index, (_, code)) in failures.into_iter().enumerate() {
                let error = client
                    .test_exchange("m", 1, |report, nonce| {
                        checks.set(checks.get() + 1);
                        let reject = report.signing_public_key.as_ref() == Some(&rejected_key);
                        async move {
                            if reject {
                                return Err(invalid());
                            }

                            let digest = Sha512::new_with_prefix(format!(
                                "nearai-ephemeral-xwing-{}-model-key-v1\0",
                                profile.name()
                            ))
                            .chain_update(
                                hex::decode(report.encryption_public_key.unwrap()).unwrap(),
                            )
                            .chain_update(hex::decode(report.signing_public_key.unwrap()).unwrap())
                            .chain_update([0, 0, 0, 1, b'm', 0])
                            .chain_update(nonce)
                            .finalize();
                            Ok(digest.into())
                        }
                    })
                    .await
                    .unwrap_err();

                // Check every report once, including the rejected key and the backup.
                assert_eq!(checks.get(), if index < 4 { 3 } else { 6 });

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
                    assert_eq!(request.url.path(), "/tenant/v1/chat/completions");
                    assert_eq!(request.headers["idempotency-key"], "once");
                    assert!(!request.headers.contains_key("authorization"));
                    assert!(!request.headers.contains_key("x-client-pub-key"));
                } else {
                    assert_eq!(request.url.path(), "/tenant/v1/attestation/report");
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
            assert_eq!(pins[..5], [first, first, first, first, second]);
            assert_ne!(pins[5], pins[6]);
            assert_eq!(requests.len(), 9);
        }
    }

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
                "info": {"tcb_info": {"app_compose": "{}"}},
                "intel_quote": "",
                "event_log": [],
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
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"model_attestations":[current]}))
                })
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(matchers::method("POST"))
                .respond_with(ResponseTemplate::new(503))
                .expect(2)
                .mount(&server)
                .await;

            let client = exchange_client(&server, profile);
            let verified = std::cell::RefCell::new(Vec::new());
            let verify = |report: ModelAttestation, nonce: [u8; 32]| {
                assert_eq!(report.evidence.nonce, hex::encode(nonce));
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
            let request = || client.test_exchange("m", 0, verify);

            assert_eq!(
                request().await.unwrap_err().code(),
                "e2ee.decryption_failed"
            );
            assert!(verified.borrow().is_empty());
            assert_eq!(server.received_requests().await.unwrap().len(), 1);

            assert_eq!(request().await.unwrap_err().code(), "api.http_status");
            assert_eq!(verified.borrow().len(), 1);

            // A cache hit reuses the verified selection without another challenge.
            assert_eq!(request().await.unwrap_err().code(), "api.http_status");
            assert_eq!(verified.borrow().len(), 1);

            // Rechecking the original report must use its original challenge.
            let entry = client.cache.evidence.lock().unwrap().clone().unwrap();
            let result = entry
                .verify_all(&|report, binding| {
                    let nonce = hex::decode(binding.nonce).unwrap().try_into().unwrap();
                    let checked = verify(report, nonce);
                    async move {
                        checked.await?;
                        unreachable!("the verifier rejects a repeated challenge")
                    }
                })
                .await;

            assert!(result.is_err());
            assert_eq!(verified.borrow().len(), 2);
            assert_eq!(server.received_requests().await.unwrap().len(), 4);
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
        let error = cloud_api::bounded_body(response, ApiResource::ModelAttestation, 4)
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
            "request_nonce": hex::encode([0; 32]),
            "info": {"tcb_info": {"app_compose": "{}"}},
            "intel_quote": "",
            "event_log": [],
            "key_mode": "ephemeral",
            "signing_algo": "ml-dsa-65",
            "signing_address": hex::encode(Sha512::digest(&signing)),
            "signing_public_key": hex::encode(signing),
            "encryption_public_key": hex::encode([0; 1216]),
        });
        Mock::given(matchers::method("GET"))
            .and(matchers::path("/tenant/v1/attestation/report"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"model_attestations":[report]})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = exchange_client(&server, Profile::MlDsa65);
        let result = client
            .test_exchange("model", 0, |_, _| async { Ok([0; 64]) })
            .await;

        assert_eq!(result.unwrap_err().code(), "e2ee.decryption_failed");
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }
}
