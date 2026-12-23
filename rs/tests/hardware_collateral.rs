mod support;

use nearai_inference_sdk::{
    fetch_gateway_collateral, fetch_model_collateral, verify_model_attestation,
    DefaultNvidiaGpuVerifier, GatewayClientBinding, HardwareSources, ModelAttestationVerifiers,
    ModelClientBinding, NvidiaGpuVerifier, TcbStatus, VerificationError,
};
use serde_json::json;
use support::{
    gateway_attestation, model_attestation, model_quote, FixtureIntelCpuVerifier, NONCE,
};
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

const TDX: &[u8] = include_bytes!("../../test-fixtures/dcap/tdx_quote");
const SNP: &[u8] = include_bytes!("../../test-fixtures/turin-with-chain.scale");

fn sources(server: &MockServer) -> HardwareSources {
    HardwareSources {
        pccs_url: Some(server.uri()),
        kds_url: Some(server.uri()),
        nras_url: Some(format!("{}/nras", server.uri())),
        jwks_url: Some(format!("{}/trusted-keys", server.uri())),
    }
}

fn binding() -> ModelClientBinding {
    ModelClientBinding {
        nonce: NONCE.into(),
        key_mode: None,
        model_name: None,
        signing_algo: None,
    }
}

fn manager(nonce: &str) -> nearai_inference_sdk::ComposeManagerAttestation {
    serde_json::from_value(json!({
        "nonce":nonce, "actions":[], "actions_hash":"", "quote": hex::encode(TDX), "event_log":[],
    }))
    .unwrap()
}

#[tokio::test]
async fn rejects_every_nonce_mismatch_before_contacting_any_vendor() {
    let server = MockServer::start().await;
    let sources = sources(&server);
    let wrong = "ff".repeat(32);
    let mut gateway = gateway_attestation();
    gateway.evidence.intel_quote = hex::encode(TDX);
    let gateway_binding = GatewayClientBinding {
        nonce: wrong.clone(),
        spki_fingerprint: None,
    };
    let error = fetch_gateway_collateral(&gateway, &gateway_binding, &sources)
        .await
        .unwrap_err();
    assert!(matches!(
        error,
        VerificationError::NonceMismatch {
            binding: "attestation_nonce"
        }
    ));
    for (target, expected) in [
        ("model", "attestation_nonce"),
        ("manager", "compose_manager_attestation"),
        ("gpu", "nvidia_payload"),
    ] {
        let nonce = |role| {
            if target == role {
                wrong.as_str()
            } else {
                NONCE
            }
        };
        let payload = json!({"nonce": nonce("gpu")}).to_string();
        let mut report = model_attestation(Some(&payload));
        report.evidence.nonce = nonce("model").into();
        report.dstack_attestation = Some(hex::encode(SNP));
        report.compose_manager_attestation = Some(manager(nonce("manager")));
        let error = fetch_model_collateral(&report, &binding(), &sources)
            .await
            .unwrap_err();
        assert!(
            matches!(error, VerificationError::NonceMismatch { binding } if binding == expected)
        );
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn incomplete_material_and_redirects_are_not_retried_or_archived() {
    for status in [204, 206, 307] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(status)
                    .insert_header("location", format!("{}/elsewhere", server.uri())),
            )
            .expect(2)
            .mount(&server)
            .await;
        let sources = sources(&server);
        let mut gateway = gateway_attestation();
        gateway.evidence.intel_quote = hex::encode(TDX);
        let gateway_binding = GatewayClientBinding {
            nonce: NONCE.into(),
            spki_fingerprint: None,
        };
        let mut report = model_attestation(None);
        report.dstack_attestation = Some(hex::encode(SNP));
        for error in [
            fetch_gateway_collateral(&gateway, &gateway_binding, &sources)
                .await
                .unwrap_err(),
            fetch_model_collateral(&report, &binding(), &sources)
                .await
                .unwrap_err(),
        ] {
            assert_eq!(error.code(), "quote.collateral_unavailable");
            assert!(error.retryable());
        }
        let calls = server.received_requests().await.unwrap();
        assert!(calls[0].url.path().ends_with("/pckcrl"));
        assert!(calls[1].url.path().ends_with("/Turin/crl"));
    }
}

#[tokio::test]
async fn amd_model_propagates_intel_manager_failure_without_repeating_kds() {
    let server = MockServer::start().await;
    Mock::given(path("/sgx/certification/v4/pckcrl"))
        .respond_with(ResponseTemplate::new(503).insert_header("retry-after-ms", "1"))
        .expect(3)
        .mount(&server)
        .await;
    Mock::given(path("/vcek/v1/Turin/crl"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(include_bytes!("../../test-fixtures/turin.crl")),
        )
        .expect(1)
        .mount(&server)
        .await;
    let mut report = model_attestation(None);
    report.dstack_attestation = Some(hex::encode(SNP));
    report.compose_manager_attestation = Some(manager(NONCE));
    let error = fetch_model_collateral(&report, &binding(), &sources(&server))
        .await
        .unwrap_err();
    assert_eq!(error.code(), "quote.collateral_unavailable");
    let calls = server.received_requests().await.unwrap();
    assert_eq!(calls.len(), 4);
    assert!(calls
        .iter()
        .all(|req| !req.headers.contains_key("authorization")));
}

#[tokio::test]
async fn malformed_gpu_payloads_fail_before_any_vendor_request() {
    #[derive(serde::Deserialize)]
    struct Case {
        payload: String,
        code: String,
        reason: String,
    }
    let cases: Vec<Case> = serde_json::from_str(include_str!(
        "../../test-fixtures/nvidia-payload-errors.json"
    ))
    .unwrap();
    let server = MockServer::start().await;
    let sources = sources(&server);
    let nvidia = DefaultNvidiaGpuVerifier::new(sources.nras_url.as_ref().unwrap())
        .with_jwks_url(sources.jwks_url.as_ref().unwrap());
    let intel = FixtureIntelCpuVerifier(model_quote(TcbStatus::UpToDate));
    let mut verifiers = ModelAttestationVerifiers::default();
    verifiers.cpu.intel = Some(&intel);
    verifiers.gpu.nvidia = Some(&nvidia);
    for case in cases {
        let mut report = model_attestation(Some(&case.payload));
        report.evidence.intel_quote = hex::encode(TDX);
        for error in [
            nvidia.verify(&case.payload).await.unwrap_err(),
            verify_model_attestation(&report, &binding(), None, verifiers)
                .await
                .unwrap_err(),
            fetch_model_collateral(&report, &binding(), &sources)
                .await
                .unwrap_err(),
        ] {
            assert_eq!(error.code(), case.code);
            assert!(!error.retryable());
            match error {
                VerificationError::InvalidInput { field, reason } => {
                    assert_eq!(field, "nvidia_payload.nonce");
                    assert_eq!(reason, case.reason);
                }
                VerificationError::GpuPayloadInvalid { reason } => assert_eq!(reason, case.reason),
                other => panic!("unexpected payload error {other}"),
            }
        }
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}
