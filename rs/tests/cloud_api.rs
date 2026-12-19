mod support;
use nearai_inference_sdk::{
    find_model_attestations_for_signature, supports_near_model_attestation, ApiError, ApiResource,
    AttestationClient, CompletionSignature, CompletionSignatureKind,
    GatewayAttestationFetchOptions, InferenceClient, InferenceClientOptions, ModelCatalogEntry,
    ModelCatalogParams, ModelList, ModelMetadata, SigningAlgo, SigningIdentity,
};
use serde_json::json;
use std::sync::Once;
use wiremock::{
    matchers::{header, method, path, query_param, query_param_is_missing},
    Mock, MockServer, Request, Respond, ResponseTemplate,
};

fn model_catalog_fixture() -> serde_json::Value {
    serde_json::from_str(include_str!("../../test-fixtures/model-catalog.json")).unwrap()
}

#[tokio::test]
async fn list_and_retrieve_models_without_preflight() {
    let server = MockServer::start().await;
    let catalog = model_catalog_fixture();
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .and(header("authorization", "Bearer test"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(include_str!("../../test-fixtures/model-list.json")),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/model/list"))
        .and(query_param("limit", "1"))
        .and(query_param("offset", "0"))
        .and(header("authorization", "Bearer test"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&catalog))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/model/example%2Fmodel"))
        .and(header("authorization", "Bearer test"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&catalog["models"][0]))
        .expect(1)
        .mount(&server)
        .await;
    let client = InferenceClient::with_options(InferenceClientOptions {
        base_url: format!("{}/v1", server.uri()),
        api_key: Some("test".into()),
        e2ee: true,
        ..Default::default()
    })
    .unwrap();
    let models = client.list_models().await.unwrap();
    let model = &models.data[0];
    assert_eq!(model.id, "example/model");
    assert_eq!(model.pricing.as_ref().unwrap().prompt, "0.000001");
    assert_eq!(
        model.architecture.as_ref().unwrap().input_modalities,
        ["text"]
    );
    let page = client
        .list_model_catalog(ModelCatalogParams {
            limit: Some(1),
            offset: Some(0),
        })
        .await
        .unwrap();
    let entry = &page.models[0];
    assert_eq!(page.total, 2);
    assert_eq!(entry.model_id, model.id);
    assert!(entry.metadata.attestation_supported);
    assert_eq!(entry.pricing.input_cost_per_token.amount, 1000);

    let retrieved = client.retrieve_model(&model.id).await.unwrap();
    assert_eq!(retrieved.model_id, entry.model_id);
    assert_eq!(retrieved.metadata.context_length, 8192);
    assert_eq!(retrieved.pricing.output_cost_per_token.amount, 2000);
    assert_eq!(server.received_requests().await.unwrap().len(), 3);
}

#[test]
fn model_pricing_and_provider_config_require_objects() {
    let mut list: serde_json::Value =
        serde_json::from_str(include_str!("../../test-fixtures/model-list.json")).unwrap();
    list["data"][0]["textPricing"] = json!([]);
    assert!(serde_json::from_value::<ModelList>(list).is_err());

    let mut entry = model_catalog_fixture()["models"][0].take();
    entry["textPricing"] = json!(3);
    assert!(serde_json::from_value::<ModelCatalogEntry>(entry.clone()).is_err());
    entry["textPricing"] = json!({"tiers": []});
    entry["metadata"]["providerConfig"] = json!([]);
    assert!(serde_json::from_value::<ModelCatalogEntry>(entry.clone()).is_err());
    entry["metadata"]["providerConfig"] = json!({"region": null});
    let model = serde_json::from_value::<ModelCatalogEntry>(entry).unwrap();
    assert_eq!(model.pricing.text_pricing.unwrap()["tiers"], json!([]));
    assert!(model.metadata.provider_config.unwrap()["region"].is_null());
}

#[tokio::test]
async fn retrieve_model_rejects_invalid_ids_before_dispatch() {
    let server = MockServer::start().await;
    let client = InferenceClient::with_options(InferenceClientOptions {
        base_url: base_url(&server),
        ..Default::default()
    })
    .unwrap();
    for id in ["", ".", ".."] {
        assert_eq!(
            client.retrieve_model(id).await.unwrap_err().code(),
            "api.invalid_input"
        );
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn model_endpoints_reject_empty_response_ids() {
    let server = MockServer::start().await;
    let entry = model_catalog_fixture()["models"][0].to_string();
    for (route, body) in [
        (
            "/v1/models",
            include_str!("../../test-fixtures/model-list.json"),
        ),
        (
            "/v1/model/list",
            include_str!("../../test-fixtures/model-catalog.json"),
        ),
        ("/v1/model/example%2Fmodel", entry.as_str()),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(body.replace("example/model", "")),
            )
            .expect(1)
            .mount(&server)
            .await;
    }
    let client = InferenceClient::with_options(InferenceClientOptions {
        base_url: format!("{}/v1", server.uri()),
        api_key: Some("test".into()),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        client.list_models().await.unwrap_err().code(),
        "api.invalid_response"
    );
    assert_eq!(
        client
            .list_model_catalog(Default::default())
            .await
            .unwrap_err()
            .code(),
        "api.invalid_response"
    );
    assert_eq!(
        client
            .retrieve_model("example/model")
            .await
            .unwrap_err()
            .code(),
        "api.invalid_response"
    );
}

#[derive(Clone)]
struct ModelAttestationResponder;

impl Respond for ModelAttestationResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let nonce = request
            .url
            .query_pairs()
            .find(|(key, _)| key == "nonce")
            .map(|(_, value)| value.into_owned())
            .expect("request contains a nonce");
        ResponseTemplate::new(200).set_body_json(json!({
            "model_attestations": [{
                "request_nonce": nonce,
                "signing_algo": "ecdsa",
                "signing_address": "22".repeat(20),
                "intel_quote": "aa",
                "event_log": [],
                "info": {"tcb_info": {"app_compose": "{}"}},
                "nvidia_payload": null,
            }]
        }))
    }
}

#[derive(Clone)]
struct ModelAttestationsResponder {
    signing_addresses: Vec<String>,
    mismatch_second_nonce: bool,
}

impl Respond for ModelAttestationsResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let nonce = request
            .url
            .query_pairs()
            .find(|(key, _)| key == "nonce")
            .map(|(_, value)| value.into_owned())
            .expect("request contains a nonce");
        let model_attestations = self
            .signing_addresses
            .iter()
            .enumerate()
            .map(|(index, signing_address)| {
                let request_nonce = if self.mismatch_second_nonce && index == 1 {
                    "44".repeat(32)
                } else {
                    nonce.clone()
                };
                json!({
                    "request_nonce": request_nonce,
                    "signing_algo": "ecdsa",
                    "signing_address": signing_address,
                    "intel_quote": "aa",
                    "event_log": [],
                    "info": {"tcb_info": {"app_compose": "{}"}},
                    "nvidia_payload": null,
                })
            })
            .collect::<Vec<_>>();
        ResponseTemplate::new(200).set_body_json(json!({
            "model_attestations": model_attestations,
        }))
    }
}

#[derive(Clone)]
struct GatewayAttestationResponder;

impl Respond for GatewayAttestationResponder {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let nonce = request
            .url
            .query_pairs()
            .find(|(key, _)| key == "nonce")
            .map(|(_, value)| value.into_owned())
            .expect("request contains a nonce");
        let has_tls_fingerprint = request
            .url
            .query_pairs()
            .any(|(key, value)| key == "include_tls_fingerprint" && value == "true");
        let mut attestation = json!({
            "request_nonce": nonce,
            "signing_algo": "ed25519",
            "signing_address": "22".repeat(32),
            "intel_quote": "aa",
            "event_log": [],
            "report_data": "00".repeat(64),
            "info": {"tcb_info": {"app_compose": "{}"}},
        });
        if has_tls_fingerprint {
            attestation["tls_cert_fingerprint"] = json!("33".repeat(32));
        }
        ResponseTemplate::new(200).set_body_json(json!({
            "gateway_attestation": attestation,
        }))
    }
}

fn base_url(server: &MockServer) -> String {
    format!("{}/v1", server.uri())
}

fn test_api_key() -> &'static str {
    static CONFIGURE_LOCAL_REQUESTS: Once = Once::new();
    CONFIGURE_LOCAL_REQUESTS.call_once(|| {
        std::env::set_var("NO_PROXY", "127.0.0.1,localhost");
        std::env::set_var("no_proxy", "127.0.0.1,localhost");
    });
    "test-key"
}

fn client(server: &MockServer) -> AttestationClient {
    AttestationClient::with_base_url(test_api_key().to_owned(), &base_url(server)).unwrap()
}

#[tokio::test]
async fn unlisted_model_reports_use_configured_organization_keys() {
    test_api_key();
    let server = MockServer::start().await;
    Mock::given(path("/v1/attestation/report"))
        .respond_with(|request: &Request| {
            if !request.url.query_pairs().any(|(name, _)| name == "model") {
                assert!(request.headers.get("authorization").is_none());
                return GatewayAttestationResponder.respond(request);
            }
            assert!(request
                .url
                .query_pairs()
                .any(|(name, value)| name == "model" && value == "unlisted-model"));
            if request
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                != Some("Bearer allowed-org-key")
            {
                return ResponseTemplate::new(400).set_body_json(json!({"error": "Unknown model"}));
            }
            ModelAttestationResponder.respond(request)
        })
        .mount(&server)
        .await;
    for api_key in [None, Some("other-org-key"), Some("allowed-org-key")] {
        let client =
            AttestationClient::with_base_url(api_key.map(str::to_owned), &base_url(&server))
                .unwrap();
        client
            .fetch_gateway_attestation(GatewayAttestationFetchOptions {
                include_spki_fingerprint: false,
                ..Default::default()
            })
            .await
            .unwrap();
        let report = client
            .fetch_model_attestations("unlisted-model", None, None)
            .await;
        if api_key == Some("allowed-org-key") {
            assert_eq!(report.unwrap().attestations.len(), 1);
        } else {
            assert!(matches!(
                report,
                Err(ApiError::HttpStatus { status: 400, .. })
            ));
        }
    }
}

#[tokio::test]
async fn optional_keys_are_omitted_from_bootstrap_but_retained_for_model_reports_and_signatures() {
    test_api_key();
    let _ = AttestationClient::new(None);
    nearai_inference_sdk::InferenceClient::new(None).unwrap();
    for direct in [false, true] {
        for api_key in [None, Some("test-key".to_owned())] {
            for custom_headers in [false, true] {
                let server = MockServer::start().await;
                Mock::given(path("/v1/attestation/report"))
                    .respond_with(move |request: &Request| {
                        if direct {
                            let nonce = request
                                .url
                                .query_pairs()
                                .find(|(key, _)| key == "nonce")
                                .unwrap()
                                .1
                                .into_owned();
                            let report = json!({
                                "model_name": "test", "request_nonce": nonce,
                                "signing_algo": "ed25519", "signing_address": "22".repeat(32),
                                "intel_quote": "aa", "event_log": [],
                                "info": {"tcb_info": {"app_compose": "{}"}},
                            });
                            let mut payload = report.clone();
                            payload["all_attestations"] = json!([report]);
                            ResponseTemplate::new(200).set_body_json(payload)
                        } else if request.url.query_pairs().any(|(key, _)| key == "model") {
                            ModelAttestationResponder.respond(request)
                        } else {
                            GatewayAttestationResponder.respond(request)
                        }
                    })
                    .mount(&server)
                    .await;
                Mock::given(path("/v1/signature/test"))
                    .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                        "text": "request:response", "signature": "aa", "signature_kind": "provider_tee",
                        "signing_algo": "ed25519", "signing_address": "22".repeat(32),
                    })))
                    .mount(&server).await;
                let mut headers = reqwest::header::HeaderMap::new();
                if custom_headers {
                    for (name, value) in [
                        ("authorization", "Bearer custom"),
                        ("api-key", "api-key"),
                        ("x-api-key", "x-api-key"),
                        ("x-tenant", "tenant"),
                    ] {
                        headers.insert(name, value.parse().unwrap());
                    }
                }
                if direct {
                    let client = nearai_inference_sdk::DirectAttestationClient::new(
                        &base_url(&server),
                        api_key.clone(),
                    )
                    .unwrap()
                    .with_headers(headers);
                    client.fetch_model_attestations(None, None).await.unwrap();
                    client
                        .fetch_completion_signature("test", None)
                        .await
                        .unwrap();
                } else {
                    let client =
                        AttestationClient::with_base_url(api_key.clone(), &base_url(&server))
                            .unwrap()
                            .with_headers(headers);
                    client
                        .fetch_gateway_attestation(GatewayAttestationFetchOptions {
                            include_spki_fingerprint: false,
                            ..Default::default()
                        })
                        .await
                        .unwrap();
                    client
                        .fetch_model_attestations("test", None, None)
                        .await
                        .unwrap();
                    client
                        .fetch_completion_signature("test", None)
                        .await
                        .unwrap();
                }
                let requests = server.received_requests().await.unwrap();
                assert_eq!(requests.len(), if direct { 2 } else { 3 });
                for request in requests {
                    assert_eq!(
                        request.headers.get("x-tenant").map(|v| v.to_str().unwrap()),
                        custom_headers.then_some("tenant")
                    );
                    if request.url.path() == "/v1/attestation/report"
                        && (direct || !request.url.query_pairs().any(|(name, _)| name == "model"))
                    {
                        for name in ["authorization", "api-key", "x-api-key"] {
                            assert!(
                                request.headers.get(name).is_none(),
                                "attestation sent {name}"
                            );
                        }
                    } else {
                        let expected = if api_key.is_some() {
                            Some("Bearer test-key")
                        } else {
                            custom_headers.then_some("Bearer custom")
                        };
                        assert_eq!(
                            request
                                .headers
                                .get("authorization")
                                .map(|v| v.to_str().unwrap()),
                            expected
                        );
                    }
                }
            }
        }
    }
}

fn signature_for_evidence_selection(
    kind: CompletionSignatureKind,
    signer: SigningIdentity,
) -> CompletionSignature {
    CompletionSignature {
        kind,
        signer,
        signed_text: "not used when selecting evidence".to_owned(),
        signature: "00".repeat(64),
    }
}

#[test]
fn plural_selection_preserves_shared_signer_reports_and_excludes_other_keys() {
    for (signing_algo, bytes) in [(SigningAlgo::Ed25519, 32), (SigningAlgo::Ecdsa, 20)] {
        let signature = signature_for_evidence_selection(
            CompletionSignatureKind::ProviderTee,
            SigningIdentity {
                signing_algo,
                signing_address: "ab".repeat(bytes),
            },
        );
        let first = support::verified_model_attestation(signature.signer.clone());
        let mut second = first.clone();
        second.evidence.signer.signing_address = format!("0X{}", "AB".repeat(bytes));
        second.evidence.advisory_ids.push("second-report".into());
        let other = support::verified_model_attestation(SigningIdentity {
            signing_algo,
            signing_address: "cd".repeat(bytes),
        });
        let other_algo = support::verified_model_attestation(SigningIdentity {
            signing_algo: match signing_algo {
                SigningAlgo::Ed25519 => SigningAlgo::Ecdsa,
                SigningAlgo::Ecdsa => SigningAlgo::Ed25519,
            },
            signing_address: "ab".repeat(if bytes == 32 { 20 } else { 32 }),
        });
        let candidates = [other, first, other_algo, second.clone(), second];
        let matching_attestations =
            find_model_attestations_for_signature(&candidates, &signature).unwrap();
        assert_eq!(
            matching_attestations,
            vec![&candidates[1], &candidates[3], &candidates[4]]
        );
        assert!(matches!(
            find_model_attestations_for_signature(&[], &signature),
            Err(ApiError::ModelAttestationSignerNotFound)
        ));
    }
}

#[test]
#[allow(deprecated)]
fn legacy_selector_returns_the_first_report() {
    let signer = SigningIdentity {
        signing_algo: SigningAlgo::Ed25519,
        signing_address: "ab".repeat(32),
    };
    let signature =
        signature_for_evidence_selection(CompletionSignatureKind::ProviderTee, signer.clone());
    let report = support::verified_model_attestation(signer);
    let reports = [report.clone(), report];
    let first =
        nearai_inference_sdk::find_model_attestation_for_signature(&reports, &signature).unwrap();
    assert!(std::ptr::eq(first, &reports[0]));
}

#[test]
fn finds_a_signer_with_an_equivalent_hex_address() {
    let signature = signature_for_evidence_selection(
        CompletionSignatureKind::ProviderTee,
        SigningIdentity {
            signing_algo: SigningAlgo::Ecdsa,
            signing_address: format!("0X{}", "AB".repeat(20)),
        },
    );
    let candidate = support::verified_model_attestation(SigningIdentity {
        signing_algo: SigningAlgo::Ecdsa,
        signing_address: "ab".repeat(20),
    });
    let candidates = [candidate];

    let selected = find_model_attestations_for_signature(&candidates, &signature).unwrap();

    assert_eq!(selected[0].evidence.signer.signing_address, "ab".repeat(20));
}

#[test]
fn selection_rejects_a_non_provider_signature_as_api_input() {
    let signature = signature_for_evidence_selection(
        CompletionSignatureKind::Gateway,
        SigningIdentity {
            signing_algo: SigningAlgo::Ecdsa,
            signing_address: "22".repeat(20),
        },
    );

    let error = find_model_attestations_for_signature(&[], &signature).unwrap_err();

    assert!(matches!(
        error,
        ApiError::InvalidInput {
            ref field,
            ref reason,
            expected: Some(ref expected),
            actual: Some(ref actual),
        } if field == "signature.kind"
            && reason == "unsupported_value"
            && expected == "provider_tee"
            && actual == "gateway"
    ));
}

#[test]
fn selection_rejects_a_malformed_signer_as_api_input() {
    let signature = signature_for_evidence_selection(
        CompletionSignatureKind::ProviderTee,
        SigningIdentity {
            signing_algo: SigningAlgo::Ecdsa,
            signing_address: "not hexadecimal".to_owned(),
        },
    );

    let error = find_model_attestations_for_signature(&[], &signature).unwrap_err();

    assert!(matches!(
        error,
        ApiError::InvalidInput {
            ref field,
            ref reason,
            expected: None,
            actual: None,
        } if field == "signature.signer.signing_address"
            && reason == "invalid_hex"
    ));
}

#[test]
fn selection_rejects_a_malformed_candidate_signer_as_api_input() {
    let signature = signature_for_evidence_selection(
        CompletionSignatureKind::ProviderTee,
        SigningIdentity {
            signing_algo: SigningAlgo::Ecdsa,
            signing_address: "22".repeat(20),
        },
    );
    let candidates = [support::verified_model_attestation(SigningIdentity {
        signing_algo: SigningAlgo::Ecdsa,
        signing_address: "not hexadecimal".to_owned(),
    })];

    let error = find_model_attestations_for_signature(&candidates, &signature).unwrap_err();

    assert!(matches!(
        error,
        ApiError::InvalidInput {
            ref field,
            ref reason,
            expected: None,
            actual: None,
        } if field == "attestations[0].signer.signing_address" && reason == "invalid_hex"
    ));
}

#[test]
fn client_rejects_an_invalid_base_url_as_api_input() {
    for base_url in ["://invalid", "/v1", "ftp://cloud.example/v1"] {
        let result = AttestationClient::with_base_url("test-key".to_owned(), base_url);

        assert!(matches!(
            result,
            Err(ApiError::InvalidInput {
                ref field,
                ref reason,
                expected: Some(_),
                actual: None,
            }) if field == "base_url" && reason == "invalid_url"
        ));
    }
}

#[tokio::test]
async fn client_rejects_an_invalid_api_key_as_api_input() {
    let server = MockServer::start().await;
    let client = AttestationClient::with_base_url("bad\nkey".to_owned(), &base_url(&server))
        .expect("the mock server URL is valid");

    let error = client
        .fetch_completion_signature("completion", None)
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        ApiError::InvalidInput {
            ref field,
            ref reason,
            expected: Some(ref expected),
            actual: None,
        } if field == "api_key"
            && reason == "invalid_header_value"
            && expected == "an HTTP header value"
    ));
}

#[tokio::test]
async fn client_preserves_a_missing_model_candidate_list_as_empty() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/attestation/report"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(&server)
        .await;

    let fetched = client(&server)
        .fetch_model_attestations("glm-5.3-flash", None, None)
        .await
        .unwrap();

    assert!(fetched.attestations.is_empty());
}

#[tokio::test]
async fn client_rejects_an_invalid_model_signing_address_before_request() {
    let server = MockServer::start().await;
    let client = client(&server);

    let error = client
        .fetch_model_attestations("glm-5.3-flash", None, Some("not hexadecimal"))
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        ApiError::InvalidInput {
            ref field,
            ref reason,
            expected: None,
            actual: None,
        } if field == "signing_address" && reason == "invalid_hex"
    ));
}

#[tokio::test]
async fn client_fetches_model_attestations_with_a_fresh_nonce() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/attestation/report"))
        .and(query_param("model", "glm-5.3-flash"))
        .and(query_param("provider", "near"))
        .and(query_param("include_tls_fingerprint", "false"))
        .and(query_param_is_missing("signing_algo"))
        .and(query_param_is_missing("signing_address"))
        .and(header("x-no-aliasing", "true"))
        .respond_with(ModelAttestationResponder)
        .mount(&server)
        .await;

    let fetched = client(&server)
        .fetch_model_attestations("glm-5.3-flash", None, None)
        .await
        .unwrap();

    assert_eq!(fetched.attestations.len(), 1);
    assert_eq!(
        fetched.attestations[0].evidence.nonce,
        fetched.client_binding.nonce
    );
    assert_eq!(fetched.attestations[0].nvidia_payload, None);
}

#[tokio::test]
async fn client_preserves_every_model_attestation_candidate() {
    let server = MockServer::start().await;
    let signing_addresses = vec!["22".repeat(20), "33".repeat(20)];
    Mock::given(method("GET"))
        .and(path("/v1/attestation/report"))
        .respond_with(ModelAttestationsResponder {
            signing_addresses: signing_addresses.clone(),
            mismatch_second_nonce: false,
        })
        .mount(&server)
        .await;

    let fetched = client(&server)
        .fetch_model_attestations("glm-5.3-flash", None, None)
        .await
        .unwrap();

    assert_eq!(fetched.attestations.len(), signing_addresses.len());
    assert_eq!(
        fetched
            .attestations
            .iter()
            .map(|attestation| attestation.evidence.signer.signing_address.as_str())
            .collect::<Vec<_>>(),
        signing_addresses
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
    );
    assert!(fetched
        .attestations
        .iter()
        .all(|attestation| attestation.evidence.nonce == fetched.client_binding.nonce));
}

#[tokio::test]
async fn client_checks_every_model_attestation_nonce() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/attestation/report"))
        .respond_with(ModelAttestationsResponder {
            signing_addresses: vec!["22".repeat(20), "33".repeat(20)],
            mismatch_second_nonce: true,
        })
        .mount(&server)
        .await;

    let error = client(&server)
        .fetch_model_attestations("glm-5.3-flash", None, None)
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        ApiError::NonceMismatch {
            resource: ApiResource::ModelAttestation,
            ..
        }
    ));
}

#[tokio::test]
async fn client_fetches_tls_bound_gateway_attestation() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/attestation/report"))
        .and(query_param("include_tls_fingerprint", "true"))
        .and(query_param_is_missing("signing_algo"))
        .respond_with(GatewayAttestationResponder)
        .mount(&server)
        .await;

    let fetched = client(&server)
        .fetch_gateway_attestation(Default::default())
        .await
        .unwrap();

    assert_eq!(
        fetched.attestation.evidence.nonce,
        fetched.client_binding.nonce
    );
    assert_eq!(fetched.attestation.spki_fingerprint, Some("33".repeat(32)));
    assert_eq!(fetched.client_binding.spki_fingerprint, None);
}

#[tokio::test]
async fn client_can_fetch_gateway_attestation_without_an_spki_fingerprint() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/attestation/report"))
        .and(query_param("include_tls_fingerprint", "false"))
        .respond_with(GatewayAttestationResponder)
        .mount(&server)
        .await;
    let options = GatewayAttestationFetchOptions {
        include_spki_fingerprint: false,
        ..Default::default()
    };

    let fetched = client(&server)
        .fetch_gateway_attestation(options)
        .await
        .unwrap();

    assert_eq!(fetched.attestation.spki_fingerprint, None);
    assert_eq!(fetched.client_binding.spki_fingerprint, None);
}

#[tokio::test]
async fn client_rejects_gateway_attestation_missing_requested_tls_fingerprint() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/attestation/report"))
        .and(query_param("include_tls_fingerprint", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "gateway_attestation": {
                "request_nonce": "00".repeat(32),
                "signing_algo": "ed25519",
                "signing_address": "22".repeat(32),
                "intel_quote": "aa",
                "event_log": [],
                "report_data": "00".repeat(64),
                "info": {"tcb_info": {"app_compose": "{}"}},
            }
        })))
        .mount(&server)
        .await;

    let error = client(&server)
        .fetch_gateway_attestation(Default::default())
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        ApiError::InvalidResponse {
            ref path,
            ref expected,
            ref actual,
        } if path == "gateway_attestation.tls_cert_fingerprint"
            && expected == "present"
            && actual == "missing"
    ));
}

#[tokio::test]
async fn client_rejects_an_unrequested_gateway_spki_fingerprint() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/attestation/report"))
        .and(query_param("include_tls_fingerprint", "false"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "gateway_attestation": {
                "request_nonce": "00".repeat(32),
                "signing_algo": "ed25519",
                "signing_address": "22".repeat(32),
                "intel_quote": "aa",
                "event_log": [],
                "report_data": "00".repeat(64),
                "tls_cert_fingerprint": "33".repeat(32),
                "info": {"tcb_info": {"app_compose": "{}"}},
            }
        })))
        .mount(&server)
        .await;

    let options = GatewayAttestationFetchOptions {
        include_spki_fingerprint: false,
        ..Default::default()
    };
    let error = client(&server)
        .fetch_gateway_attestation(options)
        .await
        .unwrap_err();

    assert!(matches!(
        error,
        ApiError::InvalidResponse {
            ref path,
            ref expected,
            ref actual,
        } if path == "gateway_attestation.tls_cert_fingerprint"
            && expected == "missing"
            && actual == "present"
    ));
}

#[tokio::test]
async fn client_applies_a_gateway_signing_algorithm_filter() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/attestation/report"))
        .and(query_param("signing_algo", "ed25519"))
        .and(query_param("include_tls_fingerprint", "true"))
        .respond_with(GatewayAttestationResponder)
        .mount(&server)
        .await;

    client(&server)
        .fetch_gateway_attestation(GatewayAttestationFetchOptions {
            signing_algo: Some(SigningAlgo::Ed25519),
            ..Default::default()
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn client_fetches_a_completion_signature_and_reports_an_unavailable_response() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/signature/found"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "text": "signed",
            "signature": "aa",
            "signing_address": "22".repeat(32),
            "signing_algo": "ed25519",
            "signature_kind": "gateway",
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/signature/unavailable"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "error_code": "SIGNATURE_UNSUPPORTED",
            "message": "the provider does not support completion signatures",
        })))
        .mount(&server)
        .await;

    let client = client(&server);
    let found = client
        .fetch_completion_signature("found", None)
        .await
        .unwrap();
    assert!(matches!(
        found,
        CompletionSignature {
            kind: CompletionSignatureKind::Gateway,
            ..
        }
    ));

    let error = client
        .fetch_completion_signature("unavailable", None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "api.completion_signature_unavailable");
    assert!(!error.retryable());
    assert!(matches!(
        error,
        ApiError::CompletionSignatureUnavailable {
            ref provider_error_code,
            ref provider_message,
        } if provider_error_code == "SIGNATURE_UNSUPPORTED"
            && provider_message == "the provider does not support completion signatures"
    ));
}

#[tokio::test]
async fn client_marks_a_completion_signature_404_as_retryable() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/signature/missing"))
        .and(header("authorization", "Bearer test-key"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;

    let error = client(&server)
        .fetch_completion_signature("missing", None)
        .await
        .unwrap_err();

    assert_eq!(error.code(), "api.http_status");
    assert!(error.retryable());
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn client_applies_a_completion_signature_algorithm_filter() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/signature/found"))
        .and(query_param("signing_algo", "ed25519"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "text": "signed",
            "signature": "aa",
            "signing_address": "22".repeat(32),
            "signing_algo": "ed25519",
            "signature_kind": "gateway",
        })))
        .mount(&server)
        .await;

    client(&server)
        .fetch_completion_signature("found", Some(SigningAlgo::Ed25519))
        .await
        .unwrap();
}

#[test]
fn supports_near_model_attestation_matches_inference_client_gate() {
    assert!(!supports_near_model_attestation(&ModelMetadata {
        provider_type: "external".into(),
        attestation_supported: false,
    }));
    assert!(!supports_near_model_attestation(&ModelMetadata {
        provider_type: "tinfoil".into(),
        attestation_supported: true,
    }));
    assert!(supports_near_model_attestation(&ModelMetadata {
        provider_type: "vllm".into(),
        attestation_supported: true,
    }));
}

#[tokio::test]
async fn client_keeps_provider_503_from_attestation_reports_retryable() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/attestation/report"))
        .and(query_param("model", "openai/gpt-5"))
        .respond_with(ResponseTemplate::new(503).set_body_json(json!({
            "error": {
                "message": "Provider error: No provider found that supports attestation reports for model: openai/gpt-5",
                "type": "provider_error",
            }
        })))
        .mount(&server)
        .await;

    let error = AttestationClient::with_base_url(None, &base_url(&server))
        .unwrap()
        .fetch_model_attestations("openai/gpt-5", None, None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), "api.http_status");
    assert!(matches!(
        error,
        ApiError::HttpStatus {
            resource: ApiResource::ModelAttestation,
            status: 503,
        }
    ));
    assert!(error.retryable());
}
