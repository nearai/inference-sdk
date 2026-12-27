use super::*;
use hpke::{kem::XWing, Kem, Serializable};
use ml_dsa::{Keypair, MlDsa65, Signer, SigningKey};
use sha2::{Digest, Sha256, Sha512};
use wiremock::{matchers::path, Request};

const ALGO: SigningAlgo = SigningAlgo::MlDsa65;
const MODEL: &str = "vendor/model";
const CHAT: &str = "/v1/chat/completions";

// Two X-Wing keys deliberately share a signing key. Only the bundle identifies a route.
async fn server() -> (MockServer, InferenceClientOptions) {
    server_with_replicas(["valid", "valid"]).await
}

async fn server_with_replicas(replicas: [&'static str; 2]) -> (MockServer, InferenceClientOptions) {
    let (server, _, mut options) = fixture::setup_with_default_version(Fixture::default()).await;
    options.signing_algo = ALGO;
    let signing = SigningKey::<MlDsa65>::from_seed(&[7; 32].into())
        .verifying_key()
        .encode();
    let encryption = [
        XWing::gen_keypair().1.to_bytes(),
        XWing::gen_keypair().1.to_bytes(),
    ];
    Mock::given(path("/v1/attestation/report"))
        .respond_with(move |r: &Request| {
            let q: std::collections::HashMap<_, _> = r.url.query_pairs().collect();
            assert_eq!(q["signing_algo"], ALGO.to_string());
            let nonce = hex::decode(q["nonce"].as_bytes()).unwrap();
            let report = |hash: Sha512| {
                let data = hex::encode(hash.chain_update([0]).chain_update(&nonce).finalize());
                json!({
                    "signing_algo": ALGO,
                    "signing_address": hex::encode(Sha512::digest(signing.as_slice())),
                    "signing_public_key": hex::encode(signing.as_slice()),
                    "request_nonce": q["nonce"],
                    "report_data": data, "intel_quote": data,
                    "event_log": support::boot_events(),
                    "info": {"tcb_info":{"app_compose": support::APP_COMPOSE}}
                })
            };
            let response = if q.contains_key("model") {
                assert_eq!(q["key_mode"], "ephemeral");
                let models: Vec<_> = encryption
                    .iter()
                    .zip(replicas)
                    .map(|(public, state)| {
                        let hash = Sha512::new_with_prefix(
                            b"nearai-ephemeral-xwing-ml-dsa-65-model-key-v1\0",
                        )
                        .chain_update(public.as_slice())
                        .chain_update(signing.as_slice())
                        .chain_update((MODEL.len() as u32).to_be_bytes())
                        .chain_update(MODEL);
                        let mut value = report(hash);
                        match state {
                            "mismatch" => value["signing_address"] = json!("00".repeat(64)),
                            "unavailable" => value["intel_quote"] = json!("unavailable"),
                            "valid" => {}
                            _ => panic!("unknown replica state {state}"),
                        }
                        value["model_name"] = json!(MODEL);
                        value["key_mode"] = json!("ephemeral");
                        value["encryption_public_key"] = json!(hex::encode(public.as_slice()));
                        value
                    })
                    .collect();
                json!({"model_attestations": models})
            } else {
                let hash = Sha512::new_with_prefix(b"nearai-gateway-key-v1\0ml-dsa-65\0")
                    .chain_update(signing.as_slice());
                json!({"gateway_attestation": report(hash)})
            };
            ResponseTemplate::new(200).set_body_json(response)
        })
        .with_priority(2)
        .mount(&server)
        .await;
    (server, options)
}

#[tokio::test]
async fn pq_replica_selection() {
    #[derive(serde::Deserialize)]
    struct Case {
        replicas: [&'static str; 2],
        code: Option<&'static str>,
        retryable: Option<bool>,
    }
    struct ReplicaQuote;
    #[async_trait]
    impl IntelCpuVerifier for ReplicaQuote {
        async fn verify(
            &self,
            quote: &str,
        ) -> Result<TdxQuoteVerificationResult, VerificationError> {
            if quote == "unavailable" {
                return Err(VerificationError::QuoteCollateralUnavailable);
            }
            Quote.verify(quote).await
        }
    }
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../../test-fixtures/pq-replicas.json")).unwrap();
    for case in cases {
        let (_server, mut options) = server_with_replicas(case.replicas).await;
        options.e2ee = true;
        options.model_verification.cpu.intel = Some(Arc::new(ReplicaQuote));
        let client = InferenceClient::with_options(options).unwrap();
        let result = client.verify_deployment(MODEL).await;
        if let Some(code) = case.code {
            let error = result.expect_err("no valid replica");
            assert_eq!(error.code(), code, "{:?}", case.replicas);
            assert_eq!(Some(error.retryable()), case.retryable);
        } else {
            assert_eq!(result.unwrap().models.len(), 1);
        }
    }
}

#[tokio::test]
async fn plaintext_gateway_receipts_use_endpoint_specific_ids_and_original_bytes() {
    let (server, options) = server().await;
    let client = InferenceClient::with_options(options.clone()).unwrap();
    let deployment = client.verify_deployment(MODEL).await.unwrap();
    assert!(deployment.models.is_empty() && deployment.model_key.is_none());
    let signer = SigningKey::<MlDsa65>::from_seed(&[7; 32].into());
    let mut input = body();
    input["stream"] = json!(false);
    for route in [
        "chat/completions",
        "completions",
        "messages",
        "responses",
        "embeddings",
        "images/generations",
    ] {
        let path_name = format!("/v1/{route}");
        let raw = post_json(&client, route, &input);
        let id = route.replace('/', "-");
        let from_header = matches!(route, "embeddings" | "images/generations");
        let response = match route {
            "embeddings" => json!({"id": "ignore", "data": [{"embedding": [1]}]}),
            "images/generations" => json!({"id": "ignore", "data": [{"b64_json": "YQ=="}]}),
            _ => json!({"id":id}),
        }
        .to_string();
        let header = if from_header { id.as_str() } else { "ignore" };
        Mock::given(path(path_name))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("inference-id", header)
                    .set_body_raw(response.clone(), "application/json"),
            )
            .with_priority(2)
            .mount(&server)
            .await;
        let identity = &deployment.gateway.evidence.signer;
        let signed_text = json!([
            "nearai-gateway-receipt-v1",
            ALGO,
            identity.signing_address,
            id,
            hex::encode(Sha256::digest(raw.body().unwrap().as_bytes().unwrap())),
            hex::encode(Sha256::digest(response.as_bytes()))
        ])
        .to_string();
        let signature = CompletionSignature {
            kind: CompletionSignatureKind::Gateway,
            signer: identity.clone(),
            signature: hex::encode(signer.sign(signed_text.as_bytes()).encode()),
            signed_text,
        };
        Mock::given(path(format!("/v1/signature/{id}"))).respond_with(ResponseTemplate::new(200)
            .set_body_json(json!({"signature_kind":"gateway", "signing_algo": ALGO, "signing_address":identity.signing_address,
              "signature":signature.signature, "text":signature.signed_text}))).with_priority(2).expect(1).mount(&server).await;
        assert_eq!(
            client.send(raw).await.unwrap().bytes().await.unwrap(),
            response.as_bytes()
        );
        assert_eq!(
            client.verify_response(&id).await.unwrap().signature,
            signature
        );
        if from_header {
            let receipt = ResponseReceipt::new();
            let opts = EmbeddingOptions {
                connection: CloudApiOptions {
                    base_url: options.base_url.clone(),
                    ..Default::default()
                },
                signing_algo: Some(ALGO),
                ..Default::default()
            }
            .with_receipt(&receipt);
            let result = if route == "embeddings" {
                create_embedding(input.clone(), opts).await.unwrap()
            } else {
                generate_image(input.clone(), opts).await.unwrap()
            };
            assert_eq!(result["id"], id);
            assert_eq!(receipt.id().unwrap(), id);
            let verified = verify_response(
                &receipt,
                VerifyResponseOptions {
                    gateway: &deployment.gateway,
                    models: &[],
                    signature: SignatureSource::Offline(&signature),
                },
            )
            .await
            .unwrap();
            assert_eq!(verified.signature, signature);
        }
    }
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.url.path().ends_with("report"))
            .count(),
        1
    );
    for request in requests.into_iter().filter(|r| r.method == "POST") {
        assert_eq!(request.headers["x-signing-algo"], ALGO.to_string());
        assert!(!request.headers.contains_key("x-model-pub-key"));
    }
}

#[tokio::test]
async fn an_inference_id_does_not_make_a_malformed_image_response_verifiable() {
    let (server, options) = server().await;
    let client = InferenceClient::with_options(options).unwrap();
    Mock::given(path("/v1/images/generations"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("inference-id", "image")
                .set_body_json(json!([])),
        )
        .with_priority(2)
        .mount(&server)
        .await;
    let request = post_json(
        &client,
        "images/generations",
        &json!({"model": MODEL, "prompt": "boat"}),
    );
    let response = client.send(request).await.unwrap();
    assert_eq!(
        response.bytes().await.unwrap_err().code(),
        "api.invalid_response"
    );
    assert_eq!(
        client.verify_response("image").await.unwrap_err().code(),
        "api.completion_not_found"
    );
}

#[tokio::test]
async fn encrypted_rejections_rotate_only_matching_bundles_and_recheck_golden() {
    #[derive(Default)]
    struct Golden(Mutex<Vec<String>>);
    #[async_trait]
    impl GoldenMeasurementsVerifier for Golden {
        async fn verify(
            &self,
            _: &VerifiedGatewayAttestation,
            models: &[VerifiedModelAttestation],
        ) -> Result<GoldenMeasurementsResult, VerificationError> {
            assert_eq!(models.len(), 1);
            let pin = models[0].model_key_id.clone().unwrap();
            let mut pins = self.0.lock().unwrap();
            pins.push(pin.clone());
            if pins[0] != pin {
                return Err(VerificationError::GoldenMeasurements { reason: "denied" });
            }
            let report = GoldenMeasurementsReport {
                boot: "ok",
                mr_kms: "ok",
                compose_manager: None,
                compose_files: vec![],
            };
            Ok(GoldenMeasurementsResult {
                schema_version: 1,
                digest: "test".into(),
                published_at: Default::default(),
                gateway: report.clone(),
                models: vec![report],
            })
        }
    }
    let (server, mut options) = server().await;
    let golden = Arc::<Golden>::default();
    options.golden_measurements = Some(golden.clone());
    options.e2ee = true;
    let client = InferenceClient::with_options(options)
        .unwrap()
        .with_max_retries(1);
    let deployment = client.verify_deployment(MODEL).await.unwrap();
    assert_eq!(deployment.models.len(), 1);
    let pin = deployment.models[0].model_key_id.as_ref().unwrap();
    for (status, code) in [
        (409, "ephemeral_replica_unavailable"),
        (429, "stale_model_key"),
        (409, "stale_model_key"),
    ] {
        Mock::given(path(CHAT))
            .respond_with(
                ResponseTemplate::new(status)
                    .insert_header(
                        "x-should-retry",
                        if status == 409 && code == "stale_model_key" {
                            "true"
                        } else {
                            "false"
                        },
                    )
                    .set_body_json(json!({"error":{"code":code}})),
            )
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        let response = client
            .send(post_json(&client, "chat/completions", &body()))
            .await
            .unwrap();
        assert_eq!(response.status, status);
    }
    let error = client.create_chat_completion(body()).await.unwrap_err();
    assert_eq!(error.code(), "policy.golden_measurements");
    let reports = &error.partial_result().unwrap().models;
    assert_eq!(reports.len(), 1);
    assert_ne!(reports[0].model_key_id.as_ref(), Some(pin));
    let requests = server.received_requests().await.unwrap();
    let posts: Vec<_> = requests.iter().filter(|r| r.method == "POST").collect();
    assert_eq!(posts.len(), 3);
    for post in posts {
        assert_eq!(&post.headers["x-model-pub-key"], pin);
        assert_eq!(post.headers["x-key-mode"], "ephemeral");
    }
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.url.query_pairs().any(|(k, _)| k == "model"))
            .count(),
        1
    );
    assert_eq!(requests.len(), 9); // Five fresh Gateway challenges, one model challenge, three sends.
    assert_eq!(golden.0.lock().unwrap().len(), 5);
}

#[tokio::test]
async fn unsupported_modes_fail_before_any_network_request() {
    let (server, mut options) = server().await;
    for bad in [
        InferenceClientOptions {
            ohttp: true,
            ..options.clone()
        },
        InferenceClientOptions {
            e2ee_version: E2eeVersion::V3,
            ..options.clone()
        },
        InferenceClientOptions {
            model_verification: ModelVerificationOptions {
                policy: Some(ModelVerificationPolicy::default()),
                ..Default::default()
            },
            ..options.clone()
        },
    ] {
        assert!(InferenceClient::with_options(bad).is_err());
    }
    options.e2ee = true;
    let client = InferenceClient::with_options(options).unwrap();
    for endpoint in [
        "systemone",
        "completions",
        "responses",
        "messages",
        "chat/completions?q=1",
    ] {
        let raw = post_json(&client, endpoint, &body());
        assert_eq!(
            client.send(raw).await.err().unwrap().code(),
            "api.invalid_input"
        );
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}
