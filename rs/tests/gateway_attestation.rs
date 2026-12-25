mod support;

use async_trait::async_trait;
use nearai_inference_sdk::{
    verify_gateway_attestation, AttestationEventLog, AttestationPolicy, AttestationVerifiers,
    CpuVerifiers, DeploymentProvenanceStatus, DeploymentVerifier, GatewayClientBinding,
    GatewayTlsBinding, MeasuredDeployment, TcbStatus, VerificationError,
};
use support::{
    gateway_attestation, gateway_attestation_without_tls_binding, gateway_tls_quote, model_quote,
    FixtureIntelCpuVerifier, APP_COMPOSE, NONCE, TLS_FINGERPRINT,
};

fn client_binding(spki_fingerprint: Option<String>) -> GatewayClientBinding {
    GatewayClientBinding {
        nonce: NONCE.to_owned(),
        spki_fingerprint,
    }
}

struct ExpectedDeploymentVerifier;

#[async_trait]
impl DeploymentVerifier for ExpectedDeploymentVerifier {
    async fn verify(&self, deployment: &MeasuredDeployment) -> Result<(), VerificationError> {
        if deployment.app_compose == APP_COMPOSE {
            Ok(())
        } else {
            Err(VerificationError::DeploymentProvenanceRejected)
        }
    }
}

struct RejectingDeploymentVerifier;

#[async_trait]
impl DeploymentVerifier for RejectingDeploymentVerifier {
    async fn verify(&self, _deployment: &MeasuredDeployment) -> Result<(), VerificationError> {
        Err(VerificationError::DeploymentProvenanceRejected)
    }
}

#[tokio::test]
async fn gateway_boot_measurements() {
    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        duplicate: bool,
        rtmr3: String,
        events: Vec<serde_json::Value>,
    }
    let cases: Vec<Case> =
        serde_json::from_str(include_str!("../../test-fixtures/boot-events.json")).unwrap();
    for case in cases {
        let mut attestation = gateway_attestation();
        attestation.evidence.event_log = AttestationEventLog::Entries(case.events);
        let mut quote = gateway_tls_quote(TcbStatus::UpToDate);
        quote.rt_mr3 = hex::decode(case.rtmr3).unwrap();
        let result = verify_gateway_attestation(
            &attestation,
            &client_binding(Some(TLS_FINGERPRINT.to_owned())),
            None,
            AttestationVerifiers {
                cpu: CpuVerifiers {
                    intel: Some(&FixtureIntelCpuVerifier(quote)),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await;
        if case.duplicate {
            assert!(
                matches!(
                    result,
                    Err(VerificationError::EventLogInvalid {
                        reason: "duplicate_boot_measurement",
                        ..
                    })
                ),
                "{}",
                case.name
            );
        } else {
            let measured = result.unwrap().evidence.deployment.runtime_measurements;
            assert_eq!(measured.app_id, Some("11".repeat(20)));
            assert_eq!(measured.mr_kms, Some("22".repeat(32)));
        }
    }
}

#[tokio::test]
async fn binds_the_observed_tls_peer_when_gateway_attestation_reports_an_spki_fingerprint() {
    let tdx_quote = FixtureIntelCpuVerifier(gateway_tls_quote(TcbStatus::UpToDate));
    let attestation = gateway_attestation();

    let verified = verify_gateway_attestation(
        &attestation,
        &client_binding(Some(TLS_FINGERPRINT.to_owned())),
        None,
        AttestationVerifiers {
            cpu: CpuVerifiers {
                intel: Some(&tdx_quote),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(
        verified.evidence.boot_measurements,
        Some(tdx_quote.0.boot_measurements)
    );
    assert_eq!(
        verified.tls_binding,
        GatewayTlsBinding::Attested {
            spki_fingerprint: TLS_FINGERPRINT.to_owned(),
        }
    );
}

#[tokio::test]
async fn requires_an_observed_spki_fingerprint_when_gateway_attestation_reports_one() {
    let tdx_quote = FixtureIntelCpuVerifier(gateway_tls_quote(TcbStatus::UpToDate));
    let attestation = gateway_attestation();

    let error = verify_gateway_attestation(
        &attestation,
        &client_binding(None),
        None,
        AttestationVerifiers {
            cpu: CpuVerifiers {
                intel: Some(&tdx_quote),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .unwrap_err();

    assert!(matches!(error, VerificationError::SpkiFingerprintRequired));
    assert_eq!(error.code(), "binding.spki_fingerprint_required");
}

#[tokio::test]
async fn rejects_another_tls_peer() {
    let tdx_quote = FixtureIntelCpuVerifier(gateway_tls_quote(TcbStatus::UpToDate));
    let attestation = gateway_attestation();

    let error = verify_gateway_attestation(
        &attestation,
        &client_binding(Some("44".repeat(32))),
        None,
        AttestationVerifiers {
            cpu: CpuVerifiers {
                intel: Some(&tdx_quote),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .unwrap_err();

    assert!(matches!(error, VerificationError::SpkiFingerprintMismatch));
}

#[tokio::test]
async fn uses_signer_and_nonce_binding_when_gateway_attestation_has_no_spki_fingerprint() {
    let tdx_quote = FixtureIntelCpuVerifier(model_quote(TcbStatus::UpToDate));
    let attestation = gateway_attestation_without_tls_binding();

    let verified = verify_gateway_attestation(
        &attestation,
        &client_binding(Some("44".repeat(32))),
        None,
        AttestationVerifiers {
            cpu: CpuVerifiers {
                intel: Some(&tdx_quote),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(verified.tls_binding, GatewayTlsBinding::None);
}

#[tokio::test]
async fn rejects_an_invalid_tls_fingerprint() {
    let tdx_quote = FixtureIntelCpuVerifier(gateway_tls_quote(TcbStatus::UpToDate));
    let mut attestation = gateway_attestation();
    attestation.spki_fingerprint = Some(String::new());

    let error = verify_gateway_attestation(
        &attestation,
        &client_binding(Some(TLS_FINGERPRINT.to_owned())),
        None,
        AttestationVerifiers {
            cpu: CpuVerifiers {
                intel: Some(&tdx_quote),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .unwrap_err();

    assert!(
        matches!(error, VerificationError::InvalidInput { ref field, .. } if field == "attestation.spki_fingerprint")
    );
}

#[tokio::test]
async fn applies_an_explicit_gateway_tcb_policy() {
    let tdx_quote = FixtureIntelCpuVerifier(gateway_tls_quote(TcbStatus::UpToDate));
    let attestation = gateway_attestation();
    let policy = AttestationPolicy {
        accepted_tcb_statuses: Some(vec![TcbStatus::OutOfDate]),
    };

    let error = verify_gateway_attestation(
        &attestation,
        &client_binding(Some(TLS_FINGERPRINT.to_owned())),
        Some(&policy),
        AttestationVerifiers {
            cpu: CpuVerifiers {
                intel: Some(&tdx_quote),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .unwrap_err();

    assert!(matches!(
        error,
        VerificationError::TcbStatusNotAllowed {
            actual: TcbStatus::UpToDate,
            accepted,
            ..
        } if accepted == vec![TcbStatus::OutOfDate]
    ));
}

#[tokio::test]
async fn runs_gateway_deployment_verifiers() {
    let tdx_quote = FixtureIntelCpuVerifier(gateway_tls_quote(TcbStatus::UpToDate));
    let attestation = gateway_attestation();
    let deployment = ExpectedDeploymentVerifier;

    let verified = verify_gateway_attestation(
        &attestation,
        &client_binding(Some(TLS_FINGERPRINT.to_owned())),
        None,
        AttestationVerifiers {
            cpu: CpuVerifiers {
                intel: Some(&tdx_quote),
                ..Default::default()
            },
            deployment: Some(&deployment),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(
        verified.evidence.deployment_provenance,
        DeploymentProvenanceStatus::Verified
    );
}

#[tokio::test]
async fn propagates_a_rejected_gateway_deployment_verifier() {
    let tdx_quote = FixtureIntelCpuVerifier(gateway_tls_quote(TcbStatus::UpToDate));
    let attestation = gateway_attestation();
    let deployment = RejectingDeploymentVerifier;

    let error = verify_gateway_attestation(
        &attestation,
        &client_binding(Some(TLS_FINGERPRINT.to_owned())),
        None,
        AttestationVerifiers {
            cpu: CpuVerifiers {
                intel: Some(&tdx_quote),
                ..Default::default()
            },
            deployment: Some(&deployment),
            ..Default::default()
        },
    )
    .await
    .unwrap_err();

    assert!(matches!(
        error,
        VerificationError::DeploymentProvenanceRejected
    ));
}

#[tokio::test]
async fn local_gateway_checks_pck_tcb_before_verifying_the_quote() {
    use nearai_inference_sdk::{
        AttestationOptions, CpuCollateral, GatewayCollateral, IntelPcsResponse, IntelTdxCollateral,
    };
    let mut report = gateway_attestation();
    report.evidence.intel_quote = hex::encode(include_bytes!(
        "../../test-fixtures/tdx-quote-encrypted-ppid"
    ));
    let response = |name: &str, body: &[u8]| IntelPcsResponse {
        headers: [(name.to_owned(), "issuer".into())].into(),
        body: body.to_vec(),
    };
    let matched = "000102030405060708090a0b0c0d0e0f1234";
    for level in [
        matched,
        &format!("ff{}", &matched[2..]),
        &format!("{}ffff", &matched[..32]),
        "xx",
        "00",
    ] {
        let mut pck = response("SGX-PCK-Certificate-Issuer-Chain", b"leaf");
        pck.headers.insert("sgx-tcbm".into(), level.into());
        let collateral = GatewayCollateral {
            cpu: CpuCollateral::Intel(IntelTdxCollateral {
                pck_certificate: Some(pck),
                pck_crl: response("SGX-PCK-CRL-Issuer-Chain", b"00"),
                tcb_info: response(
                    "TCB-Info-Issuer-Chain",
                    br#"{"tcbInfo":{},"signature":"00"}"#,
                ),
                qe_identity: response(
                    "SGX-Enclave-Identity-Issuer-Chain",
                    br#"{"enclaveIdentity":{},"signature":"00"}"#,
                ),
                root_ca_crl: vec![0x30],
            }),
        };
        if level == matched {
            let intel = FixtureIntelCpuVerifier(gateway_tls_quote(TcbStatus::UpToDate));
            let mut verifiers = AttestationVerifiers::default();
            verifiers.cpu.intel = Some(&intel);
            let error = verify_gateway_attestation(
                &report,
                &client_binding(None),
                AttestationOptions {
                    policy: None,
                    collateral: Some(&collateral),
                },
                verifiers,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(error, VerificationError::InvalidInput { field, .. } if field == "collateral")
            );
        }
        let error = verify_gateway_attestation(
            &report,
            &client_binding(None),
            AttestationOptions {
                policy: None,
                collateral: Some(&collateral),
            },
            AttestationVerifiers {
                deployment: Some(&ExpectedDeploymentVerifier),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(
            error.code(),
            if level == matched {
                "quote.verification_failed"
            } else {
                "input.invalid"
            }
        );
    }
}

#[tokio::test]
async fn verifies_mldsa_gateway_receipts_with_original_id_and_bytes() {
    use nearai_inference_sdk::{
        verify_gateway_response, CompletionSignature, CompletionSignatureKind, SigningIdentity,
    };

    let cases: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../test-fixtures/pq-gateway.json")).unwrap();

    for case in cases {
        let mut report = gateway_attestation_without_tls_binding();
        let mut quote = model_quote(TcbStatus::UpToDate);
        let data = case["report_data"].as_str().unwrap();
        quote.report_data = hex::decode(data).unwrap();
        report.reported_quote_data = data.into();
        report.evidence.nonce = case["nonce"].as_str().unwrap().into();
        report.evidence.signer = SigningIdentity {
            signing_algo: serde_json::from_value(case["algorithm"].clone()).unwrap(),
            signing_address: case["report"]["signing_address"].as_str().unwrap().into(),
        };
        report.signing_public_key = case["report"]["signing_public_key"]
            .as_str()
            .map(str::to_owned);
        report.spki_fingerprint = case["tls"].as_str().map(str::to_owned);

        let binding = GatewayClientBinding {
            nonce: report.evidence.nonce.clone(),
            spki_fingerprint: report.spki_fingerprint.clone(),
        };
        let verifier = FixtureIntelCpuVerifier(quote);
        let verifiers = || AttestationVerifiers {
            cpu: CpuVerifiers {
                intel: Some(&verifier),
                ..Default::default()
            },
            ..Default::default()
        };
        let verified = verify_gateway_attestation(&report, &binding, None, verifiers())
            .await
            .unwrap();

        report.signing_public_key = Some("00".into());
        assert!(
            verify_gateway_attestation(&report, &binding, None, verifiers())
                .await
                .is_err()
        );

        let mut receipt = CompletionSignature {
            signer: report.evidence.signer,
            kind: CompletionSignatureKind::Gateway,
            signed_text: case["receipt"]["text"].as_str().unwrap().into(),
            signature: case["receipt"]["signature"].as_str().unwrap().into(),
        };
        verify_gateway_response(&[1], &[2], (&receipt, "id"), &verified).unwrap();
        assert!(verify_gateway_response(&[1], &[2], &receipt, &verified).is_err());
        assert!(verify_gateway_response(&[1], &[2], (&receipt, "other"), &verified).is_err());
        assert!(verify_gateway_response(&[1], &[3], (&receipt, "id"), &verified).is_err());

        receipt.kind = CompletionSignatureKind::ProviderTee;
        assert!(verify_gateway_response(&[1], &[2], (&receipt, "id"), &verified).is_err());
    }
}
