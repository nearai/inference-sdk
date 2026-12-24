mod support;

use async_trait::async_trait;
use nearai_inference_sdk::{
    verify_model_attestation, AttestationEventLog, CpuVerifiers, DeploymentProvenanceStatus,
    DeploymentVerifier, GpuEvidenceRequirement, GpuEvidenceStatus, GpuVerifiers,
    MeasuredDeployment, ModelAttestation, ModelAttestationPolicy, ModelAttestationVerifiers,
    ModelClientBinding, NvidiaGpuVerifier, SigningAlgo, TcbStatus, VerificationError,
};
use sha2::Digest as _;
use support::{
    gateway_tls_quote, model_attestation, model_quote, FixtureGpuVerifier, FixtureIntelCpuVerifier,
    APP_COMPOSE, NONCE,
};

#[test]
fn model_intel_quote_for_collateral() {
    use nearai_inference_sdk::{
        model_intel_quote, parse_intel_collateral_params, parse_model_collateral_params,
        parse_model_cpu_collateral_params, ComposeManagerAttestation, CpuCollateralParams,
    };
    let mut report = model_attestation(None);
    let quote = hex::encode(include_bytes!("../../go/internal/dcap/testdata/tdx_quote"));
    report.evidence.intel_quote = quote.clone();
    assert_eq!(model_intel_quote(&report).unwrap(), quote);
    report.evidence.intel_quote.clear();
    report.dstack_attestation = Some(hex::encode(include_bytes!(
        "../../test-fixtures/tdx-quote.scale"
    )));
    let embedded = model_intel_quote(&report).unwrap();
    assert_eq!(embedded, quote);
    let intel = parse_intel_collateral_params(&embedded).unwrap();
    let params = parse_model_collateral_params(&report).unwrap();
    assert!(
        matches!(params.cpu, CpuCollateralParams::Intel(p) if p.fmspc==intel.fmspc && p.ca==intel.ca)
    );
    assert!(params.compose_manager.is_none());
    report.dstack_attestation = Some(hex::encode(include_bytes!(
        "../../test-fixtures/turin-with-chain.scale"
    )));
    report.compose_manager_attestation = Some(ComposeManagerAttestation {
        actions: vec![],
        actions_hash: String::new(),
        nonce: NONCE.into(),
        intel_quote: quote,
        event_log: AttestationEventLog::Entries(vec![]),
        reported_quote_data: None,
    });
    let params = parse_model_collateral_params(&report).unwrap();
    let CpuCollateralParams::Amd(paths) = params.cpu else {
        panic!("expected AMD")
    };
    assert_eq!(paths.crl_path, "/vcek/v1/Turin/crl");
    assert!(paths.vcek_path.is_none() && paths.chain_path.is_none());
    let manager = params.compose_manager.unwrap();
    assert_eq!(manager.fmspc, intel.fmspc);
    assert_eq!(manager.ca, intel.ca);
    report
        .compose_manager_attestation
        .as_mut()
        .unwrap()
        .intel_quote = hex::encode(include_bytes!(
        "../../test-fixtures/tdx-quote-encrypted-ppid"
    ));
    assert!(
        matches!(parse_model_cpu_collateral_params(&report).unwrap(), CpuCollateralParams::Amd(cpu) if cpu.crl_path == paths.crl_path)
    );
    assert!(parse_model_collateral_params(&report).is_err());
}

fn client_binding() -> ModelClientBinding {
    ModelClientBinding {
        key_mode: None,
        model_name: None,
        signing_algo: None,
        nonce: NONCE.to_owned(),
    }
}

#[tokio::test]
async fn model_collateral_rejects_platform_mismatch_conflicts_and_missing_manager_report() {
    use nearai_inference_sdk::{
        AttestationOptions, CpuCollateral, IntelPcsResponse, IntelTdxCollateral, ModelCollateral,
    };
    let empty = IntelPcsResponse {
        body: vec![],
        headers: Default::default(),
    };
    let cpu = CpuCollateral::Intel(IntelTdxCollateral {
        pck_certificate: None,
        pck_crl: empty.clone(),
        tcb_info: empty.clone(),
        qe_identity: empty,
        root_ca_crl: vec![],
    });
    let mut snp = model_attestation(None);
    snp.dstack_attestation = Some(hex::encode(include_bytes!(
        "../src/dstack/fixtures/turin.scale"
    )));
    let intel = ModelCollateral {
        cpu: cpu.clone(),
        gpu: None,
        compose_manager: None,
    };
    let err = verify_model_attestation(
        &snp,
        &client_binding(),
        AttestationOptions {
            policy: None,
            collateral: Some(&intel),
        },
        ModelAttestationVerifiers::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, VerificationError::InvalidInput {field,..} if field=="collateral.cpu"));
    let verifier = FixtureIntelCpuVerifier(model_quote(TcbStatus::UpToDate));
    let amd = nearai_inference_sdk::DefaultAmdCpuVerifier::default();
    for (intel_verifier, amd_verifier, nvidia_verifier) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (false, false, true),
    ] {
        let conflict = intel_verifier || amd_verifier || nvidia_verifier;
        let collateral = ModelCollateral {
            cpu: cpu.clone(),
            gpu: None,
            compose_manager: (!conflict).then(|| cpu.clone()),
        };
        let err = verify_model_attestation(
            &model_attestation(None),
            &client_binding(),
            AttestationOptions {
                policy: None,
                collateral: Some(&collateral),
            },
            ModelAttestationVerifiers {
                cpu: CpuVerifiers {
                    intel: intel_verifier.then_some(&verifier),
                    amd: amd_verifier.then_some(&amd),
                },
                gpu: GpuVerifiers {
                    nvidia: nvidia_verifier.then_some(&FixtureGpuVerifier),
                },
                deployment: Some(&ExpectedDeploymentVerifier),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        let expected = if conflict {
            "collateral"
        } else {
            "attestation.compose_manager_attestation"
        };
        assert!(matches!(err, VerificationError::InvalidInput { field, .. } if field == expected));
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

#[tokio::test]
async fn accepts_missing_gpu_evidence() {
    let tdx_quote = FixtureIntelCpuVerifier(model_quote(TcbStatus::OutOfDate));
    let attestation = model_attestation(None);
    let client_binding = client_binding();

    let verified = verify_model_attestation(
        &attestation,
        &client_binding,
        None,
        ModelAttestationVerifiers {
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
    assert_eq!(*verified.report, attestation);
    assert_eq!(verified.evidence.tcb_status, TcbStatus::OutOfDate);
    assert_eq!(verified.gpu_evidence, GpuEvidenceStatus::NotProvided);
    assert_eq!(
        verified.evidence.deployment_provenance,
        DeploymentProvenanceStatus::NotChecked
    );
}

#[tokio::test]
async fn runs_a_model_deployment_verifier() {
    let tdx_quote = FixtureIntelCpuVerifier(model_quote(TcbStatus::UpToDate));
    let attestation = model_attestation(None);
    let client_binding = client_binding();
    let deployment = ExpectedDeploymentVerifier;

    let verified = verify_model_attestation(
        &attestation,
        &client_binding,
        None,
        ModelAttestationVerifiers {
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
async fn enforces_the_model_tcb_policy() {
    let attestation = model_attestation(None);
    let client_binding = client_binding();
    for (status, accepted_by_default) in [
        (TcbStatus::OutOfDate, true),
        (TcbStatus::TdRelaunchAdvised, true),
        (TcbStatus::TdRelaunchAdvisedConfigurationNeeded, false),
        (TcbStatus::Unknown, false),
    ] {
        let tdx_quote = FixtureIntelCpuVerifier(model_quote(status));
        for (accepted, should_accept) in [
            (None, accepted_by_default),
            (Some(vec![status]), true),
            (Some(vec![TcbStatus::UpToDate]), false),
        ] {
            let policy = ModelAttestationPolicy {
                accepted_tcb_statuses: accepted,
                ..Default::default()
            };
            let result = verify_model_attestation(
                &attestation,
                &client_binding,
                Some(&policy),
                ModelAttestationVerifiers {
                    cpu: CpuVerifiers {
                        intel: Some(&tdx_quote),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await;
            if should_accept {
                assert_eq!(result.unwrap().evidence.tcb_status, status);
            } else {
                assert!(matches!(
                    result,
                    Err(VerificationError::TcbStatusNotAllowed { actual, .. })
                        if actual == status
                ));
            }
        }
    }
}

#[tokio::test]
async fn rejects_tls_bound_report_data_for_cloud_model_evidence() {
    let tdx_quote = FixtureIntelCpuVerifier(gateway_tls_quote(TcbStatus::UpToDate));
    let mut attestation = model_attestation(None);
    let client_binding = client_binding();
    attestation.reported_quote_data = None;

    let error = verify_model_attestation(
        &attestation,
        &client_binding,
        None,
        ModelAttestationVerifiers {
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
        VerificationError::ReportDataMismatch {
            binding: "signer_binding"
        }
    ));
}

#[tokio::test]
async fn rejects_an_empty_gpu_payload() {
    let tdx_quote = FixtureIntelCpuVerifier(model_quote(TcbStatus::UpToDate));
    let attestation = model_attestation(Some(""));
    let client_binding = client_binding();

    let error = verify_model_attestation(
        &attestation,
        &client_binding,
        None,
        ModelAttestationVerifiers {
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
        VerificationError::GpuPayloadInvalid {
            reason: "invalid_json"
        }
    ));
}

fn manager_report() -> nearai_inference_sdk::ComposeManagerAttestation {
    nearai_inference_sdk::ComposeManagerAttestation {
        actions: vec![],
        actions_hash: hex::encode(sha2::Sha256::digest(b"[]")),
        nonce: NONCE.into(),
        intel_quote: "manager".into(),
        event_log: model_attestation(None).evidence.event_log,
        reported_quote_data: None,
    }
}

#[tokio::test]
async fn checks_manager_boot_measurements_against_the_tdx_model() {
    struct Quotes(nearai_inference_sdk::TdxQuoteVerificationResult);
    #[async_trait]
    impl nearai_inference_sdk::IntelCpuVerifier for Quotes {
        async fn verify(
            &self,
            quote: &str,
        ) -> Result<nearai_inference_sdk::TdxQuoteVerificationResult, VerificationError> {
            Ok(if quote == "manager" {
                self.0.clone()
            } else {
                model_quote(TcbStatus::UpToDate)
            })
        }
    }
    for (field, payload) in [
        ("mrtd", ""),
        ("rtmr0", ""),
        ("rtmr1", ""),
        ("rtmr2", ""),
        ("app-id", "ab"),
        ("os-image-hash", "ab"),
        ("mr-kms", "ab"),
        ("app-id", ""),
        ("os-image-hash", ""),
        ("mr-kms", ""),
    ] {
        let mut quote = model_quote(TcbStatus::UpToDate);
        quote.report_data[..32].copy_from_slice(&sha2::Sha256::digest(b"[]"));
        let mut manager = manager_report();
        match field {
            "mrtd" => quote.boot_measurements.mr_td[0] ^= 1,
            "rtmr0" => quote.boot_measurements.rt_mr0[0] ^= 1,
            "rtmr1" => quote.boot_measurements.rt_mr1[0] ^= 1,
            "rtmr2" => quote.boot_measurements.rt_mr2[0] ^= 1,
            _ => {
                let (events, replay) =
                    support::runtime_events(&[(field, payload), ("system-ready", "")]);
                manager.event_log = AttestationEventLog::Entries(events);
                quote.rt_mr3 = replay;
            }
        }
        let mut model = model_attestation(None);
        model.compose_manager_attestation = Some(manager);
        let quotes = Quotes(quote);
        let mut verifiers = ModelAttestationVerifiers::default();
        verifiers.cpu.intel = Some(&quotes);
        let error = verify_model_attestation(&model, &client_binding(), None, verifiers)
            .await
            .unwrap_err();
        assert_eq!(
            error.code(),
            "binding.compose_manager_boot_mismatch",
            "{field} {payload:?}"
        );
    }
}

#[tokio::test]
async fn custom_amd_verifier_replaces_hardware_checks_and_preserves_sdk_bindings() {
    use nearai_inference_sdk::{AmdCpuVerifier, SnpReportEvidence, SnpReportVerificationResult};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CustomAmd {
        calls: AtomicUsize,
        claims: SnpReportVerificationResult,
    }

    #[async_trait]
    impl AmdCpuVerifier for CustomAmd {
        async fn verify(
            &self,
            evidence: &SnpReportEvidence,
        ) -> Result<SnpReportVerificationResult, VerificationError> {
            assert_eq!(evidence.report, [1, 2, 3]);
            assert_eq!(evidence.cert_chain, [vec![0xaa, 0xbb], vec![0xcc]]);
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.claims.clone())
        }
    }

    let mut model = ModelAttestation::from_dstack(
        NONCE.into(),
        model_attestation(None).evidence.signer,
        "{}".into(),
        hex::encode(include_bytes!("../../test-fixtures/custom-snp.scale")),
    );
    // The synthetic report has no KDS lookup parameters or built-in platform support.
    assert!(nearai_inference_sdk::parse_model_cpu_collateral_params(&model).is_err());
    let error = verify_model_attestation(&model, &client_binding(), None, Default::default())
        .await
        .unwrap_err();
    assert_eq!(error.code(), "quote.verification_failed");

    // Even for an AMD model, the manager has its own Intel quote.
    let actions_hash = sha2::Sha256::digest(b"[]");
    let mut quote = model_quote(TcbStatus::UpToDate);
    quote.mr_config_id[1..33].copy_from_slice(&sha2::Sha256::digest(b"{}"));
    quote.report_data[..32].copy_from_slice(&actions_hash);
    let intel = FixtureIntelCpuVerifier(quote);
    model.compose_manager_attestation = Some(manager_report());
    let mut amd = CustomAmd {
        calls: AtomicUsize::new(0),
        claims: SnpReportVerificationResult {
            report_data: model_quote(TcbStatus::UpToDate)
                .report_data
                .try_into()
                .unwrap(),
            host_data: hex::decode(
                "6d00cf01d35d97b0f842f5332daa76e58b4ecb353b85be06935ed204db5d9ad6",
            )
            .unwrap()
            .try_into()
            .unwrap(),
            measurement: [0x42; 48],
        },
    };
    let verify = async |amd: &CustomAmd, policy: Option<&ModelAttestationPolicy>| {
        let mut verifiers = ModelAttestationVerifiers::default();
        verifiers.cpu.amd = Some(amd);
        verifiers.cpu.intel = Some(&intel);
        verify_model_attestation(&model, &client_binding(), policy, verifiers).await
    };
    let mut direct_verifiers = ModelAttestationVerifiers::default();
    direct_verifiers.cpu.amd = Some(&amd);
    direct_verifiers.cpu.intel = Some(&intel);
    let direct = nearai_inference_sdk::DirectModelAttestation {
        attestation: model.clone(),
        model_name: "test".into(),
        instance_id: None,
        spki_fingerprint: None,
    };
    let direct = nearai_inference_sdk::verify_direct_model_attestation(
        &direct,
        &client_binding(),
        None,
        direct_verifiers,
    )
    .await
    .unwrap();
    for verified in [verify(&amd, None).await.unwrap(), direct.attestation] {
        assert_eq!(verified.evidence.tcb_status, TcbStatus::UpToDate);
        let deployment = verified.evidence.deployment;
        assert!(deployment.compose_manager.is_some());
        assert_eq!(
            deployment.runtime_measurements.snp_launch_measurement,
            Some("42".repeat(48))
        );
    }
    assert_eq!(amd.calls.load(Ordering::SeqCst), 2);
    let policy = ModelAttestationPolicy {
        accepted_tcb_statuses: Some(vec![TcbStatus::OutOfDate]),
        ..Default::default()
    };
    assert_eq!(
        verify(&amd, Some(&policy)).await.unwrap_err().code(),
        "policy.tcb_status_not_allowed"
    );
    assert_eq!(amd.calls.load(Ordering::SeqCst), 2);
    amd.claims.report_data[0] ^= 1;
    assert_eq!(
        verify(&amd, None).await.unwrap_err().code(),
        "binding.report_data_mismatch"
    );
    amd.claims.report_data[0] ^= 1;
    amd.claims.host_data[0] ^= 1;
    assert_eq!(
        verify(&amd, None).await.unwrap_err().code(),
        "quote.verification_failed"
    );
    amd.claims.host_data[0] ^= 1;
    amd.claims.measurement = [0; 48];
    assert_eq!(
        verify(&amd, None).await.unwrap_err().code(),
        "quote.verification_failed"
    );
}

#[tokio::test]
async fn amd_rejects_unsupported_report_or_cpu() {
    let mut evidence = include_bytes!("../../test-fixtures/milan.scale").to_vec();
    for version in [3u32, 5] {
        // Changing the version does not make the Milan CPU an approved Turin stepping.
        evidence[4..8].copy_from_slice(&version.to_le_bytes());
        let model = ModelAttestation::from_dstack(
            NONCE.to_owned(),
            model_attestation(None).evidence.signer,
            APP_COMPOSE.to_owned(),
            hex::encode(&evidence),
        );
        let error = verify_model_attestation(&model, &client_binding(), None, Default::default())
            .await
            .unwrap_err();
        assert_eq!(error.code(), "quote.verification_failed");
    }
}

#[tokio::test]
async fn invalid_dstack_evidence_cannot_use_a_valid_intel_quote() {
    let mut model = model_attestation(None);
    model.dstack_attestation = Some("ff".into());
    let verifier = FixtureIntelCpuVerifier(model_quote(TcbStatus::UpToDate));
    let error = verify_model_attestation(
        &model,
        &client_binding(),
        None,
        ModelAttestationVerifiers {
            cpu: CpuVerifiers {
                intel: Some(&verifier),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(error.code(), "quote.verification_failed");
}

#[tokio::test]
async fn verifies_ephemeral_key_from_dstack_tdx_envelope() {
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("../../test-fixtures/ephemeral-model-key.json")).unwrap();
    let key = vector["signer"].as_str().unwrap();
    let nonce = vector["nonce"].as_str().unwrap();
    let model_name = vector["model"].as_str().unwrap();
    let mut model = model_attestation(None);
    model.evidence.nonce = nonce.into();
    model.evidence.signer.signing_algo = SigningAlgo::Ed25519;
    model.evidence.signer.signing_address = key.into();
    model.evidence.intel_quote.clear();
    model.signing_public_key = Some(key.into());
    model.model_name = Some(model_name.into());
    model.key_mode = Some("ephemeral".into());
    model.reported_quote_data = Some(vector["report_data"].as_str().unwrap().into());
    let mut quote = model_quote(TcbStatus::UpToDate);
    quote.report_data = hex::decode(model.reported_quote_data.as_ref().unwrap()).unwrap();
    // SCALE envelope v0: TDX quote and platform events, then dstack runtime evidence.
    let report_data: [u8; 64] = quote.report_data.as_slice().try_into().unwrap();
    let envelope = parity_scale_codec::Encode::encode(&(
        0u8,
        0u8,
        vec![0xaau8],
        Vec::<()>::new(),
        vec![("system-ready", Vec::<u8>::new())],
        report_data,
        "",
    ));
    model.dstack_attestation = Some(hex::encode(envelope));
    let binding = ModelClientBinding {
        nonce: nonce.into(),
        key_mode: Some(nearai_inference_sdk::ModelKeyMode::Ephemeral),
        model_name: model.model_name.clone(),
        signing_algo: Some(SigningAlgo::Ed25519),
    };
    let verifier = FixtureIntelCpuVerifier(quote);
    let verified = verify_model_attestation(
        &model,
        &binding,
        None,
        ModelAttestationVerifiers {
            cpu: CpuVerifiers {
                intel: Some(&verifier),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(verified.signing_public_key.as_deref(), Some(key));
}

#[tokio::test]
async fn enforces_required_gpu_policy() {
    let tdx_quote = FixtureIntelCpuVerifier(model_quote(TcbStatus::UpToDate));
    let attestation = model_attestation(None);
    let client_binding = client_binding();
    let policy = ModelAttestationPolicy {
        gpu_evidence: GpuEvidenceRequirement::Required,
        ..Default::default()
    };

    let error = verify_model_attestation(
        &attestation,
        &client_binding,
        Some(&policy),
        ModelAttestationVerifiers {
            cpu: CpuVerifiers {
                intel: Some(&tdx_quote),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .unwrap_err();

    assert!(matches!(error, VerificationError::GpuEvidenceRequired));
}

#[tokio::test]
async fn verifies_supplied_gpu_evidence_with_a_custom_verifier() {
    let tdx_quote = FixtureIntelCpuVerifier(model_quote(TcbStatus::UpToDate));
    let gpu_evidence = FixtureGpuVerifier;
    let payload = format!(r#"{{"nonce":"{NONCE}"}}"#);
    let attestation = model_attestation(Some(&payload));
    let client_binding = client_binding();

    let verified = verify_model_attestation(
        &attestation,
        &client_binding,
        None,
        ModelAttestationVerifiers {
            cpu: CpuVerifiers {
                intel: Some(&tdx_quote),
                ..Default::default()
            },
            gpu: GpuVerifiers {
                nvidia: Some(&gpu_evidence),
            },
            ..Default::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(verified.gpu_evidence, GpuEvidenceStatus::Verified);
}

#[tokio::test]
async fn checks_the_client_nonce_before_calling_a_custom_gpu_verifier() {
    struct UnreachableGpuVerifier;

    #[async_trait]
    impl NvidiaGpuVerifier for UnreachableGpuVerifier {
        async fn verify(&self, _payload: &str) -> Result<(), VerificationError> {
            panic!("invalid payload nonces must be rejected before the override runs");
        }
    }

    let tdx_quote = FixtureIntelCpuVerifier(model_quote(TcbStatus::UpToDate));
    for nonce in ["22".repeat(32), "11".repeat(31), "gg".repeat(32)] {
        let payload = serde_json::json!({"nonce": nonce}).to_string();
        let error = verify_model_attestation(
            &model_attestation(Some(&payload)),
            &client_binding(),
            None,
            ModelAttestationVerifiers {
                cpu: CpuVerifiers {
                    intel: Some(&tdx_quote),
                    ..Default::default()
                },
                gpu: GpuVerifiers {
                    nvidia: Some(&UnreachableGpuVerifier),
                },
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        match error {
            VerificationError::NonceMismatch {
                binding: "nvidia_payload",
            } => {}
            VerificationError::InvalidInput { field, .. } if field == "nvidia_payload.nonce" => {}
            error => panic!("unexpected error: {error}"),
        }
    }
}

#[tokio::test]
async fn rejects_unbound_evidence_before_running_deployment_policy() {
    struct UnreachableDeploymentVerifier;
    #[async_trait]
    impl DeploymentVerifier for UnreachableDeploymentVerifier {
        async fn verify(&self, _: &MeasuredDeployment) -> Result<(), VerificationError> {
            panic!("invalid base evidence must not reach deployment policy");
        }
    }
    for (case, expected_code, expected_detail) in [
        (
            "echoed nonce",
            "binding.nonce_mismatch",
            "attestation_nonce",
        ),
        ("debug quote", "policy.debug_enabled", ""),
        (
            "reported quote data",
            "binding.report_data_mismatch",
            "reported_quote_data",
        ),
        (
            "short reported quote data",
            "binding.report_data_invalid",
            "reported_quote_data",
        ),
        (
            "short quoted report",
            "binding.report_data_invalid",
            "quote_report_data",
        ),
        (
            "quoted nonce",
            "binding.nonce_mismatch",
            "quote_report_data",
        ),
        (
            "quoted signer",
            "binding.report_data_mismatch",
            "signer_binding",
        ),
        (
            "signer padding",
            "binding.report_data_mismatch",
            "signer_binding",
        ),
        (
            "rtmr replay",
            "measurement.rtmr3_mismatch",
            "replay_mismatch",
        ),
        ("short rtmr", "measurement.rtmr3_mismatch", "wrong_length"),
        ("no rtmr events", "measurement.rtmr3_mismatch", "no_events"),
        (
            "no system-ready",
            "measurement.rtmr3_mismatch",
            "missing_system_ready",
        ),
        (
            "absent type",
            "measurement.event_log_invalid",
            "invalid_event_type",
        ),
        (
            "zero type",
            "measurement.event_log_invalid",
            "invalid_event_type",
        ),
        (
            "event name",
            "measurement.event_log_invalid",
            "invalid_event_name",
        ),
        (
            "invalid event JSON",
            "measurement.event_log_invalid",
            "invalid_json",
        ),
        (
            "missing event digest",
            "measurement.event_log_invalid",
            "invalid_type",
        ),
        (
            "compose hash",
            "measurement.app_compose_mrconfigid_mismatch",
            "",
        ),
        (
            "short mrconfigid",
            "measurement.mrconfigid_invalid",
            "wrong_length",
        ),
        (
            "mrconfigid version",
            "measurement.mrconfigid_invalid",
            "unsupported_version",
        ),
    ] {
        let mut quote = model_quote(TcbStatus::UpToDate);
        let mut model_attestation = model_attestation(None);
        // Reach each independent quote binding instead of only comparing the echo.
        model_attestation.reported_quote_data = None;
        match case {
            "echoed nonce" => model_attestation.evidence.nonce = "22".repeat(32),
            "debug quote" => quote.debug_enabled = true,
            "reported quote data" => model_attestation.reported_quote_data = Some("00".repeat(64)),
            "short reported quote data" => {
                model_attestation.reported_quote_data = Some("00".repeat(63))
            }
            "short quoted report" => {
                quote.report_data.pop();
            }
            "quoted nonce" => quote.report_data[32] ^= 1,
            "quoted signer" => quote.report_data[0] ^= 1,
            "signer padding" => quote.report_data[20] = 1,
            "rtmr replay" => quote.rt_mr3[0] ^= 1,
            "short rtmr" => {
                quote.rt_mr3.pop();
            }
            "no rtmr events" => {
                model_attestation.evidence.event_log = AttestationEventLog::Entries(vec![])
            }
            "absent type" | "zero type" | "event name" | "no system-ready" => {
                let event = match case {
                    "event name" => "name:value",
                    "no system-ready" => "other",
                    _ => "system-ready",
                };
                let (mut events, replay) = support::runtime_events(&[(event, "")]);
                quote.rt_mr3 = replay;
                if case == "absent type" {
                    events[0].as_object_mut().unwrap().remove("event_type");
                } else if case == "zero type" {
                    events[0]["event_type"] = 0.into();
                }
                model_attestation.evidence.event_log = AttestationEventLog::Entries(events);
            }
            "invalid event JSON" => {
                model_attestation.evidence.event_log = AttestationEventLog::Json("[".into())
            }
            "missing event digest" => {
                model_attestation.evidence.event_log = AttestationEventLog::Json("[{}]".into())
            }
            "compose hash" => quote.mr_config_id[1] ^= 1,
            "short mrconfigid" => quote.mr_config_id.truncate(32),
            "mrconfigid version" => quote.mr_config_id[0] = 2,
            _ => unreachable!(),
        }
        let tdx_quote = FixtureIntelCpuVerifier(quote);
        let error = verify_model_attestation(
            &model_attestation,
            &client_binding(),
            None,
            ModelAttestationVerifiers {
                cpu: CpuVerifiers {
                    intel: Some(&tdx_quote),
                    ..Default::default()
                },
                deployment: Some(&UnreachableDeploymentVerifier),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), expected_code, "{case}");
        let detail = match error {
            VerificationError::NonceMismatch { binding }
            | VerificationError::ReportDataMismatch { binding } => binding,
            VerificationError::ReportDataInvalid { reason }
            | VerificationError::Rtmr3Mismatch { reason }
            | VerificationError::MrConfigIdInvalid { reason }
            | VerificationError::EventLogInvalid { reason, .. } => reason,
            _ => "",
        };
        assert_eq!(detail, expected_detail, "{case}");
    }
}

#[tokio::test]
async fn authenticates_runtime_metadata_by_recomputing_event_payload_hashes() {
    let compose_hash = hex::encode_upper(sha2::Sha256::digest(APP_COMPOSE));
    let (mut entries, replayed) = support::runtime_events(&[
        ("os-image-hash", "aabb"),
        ("compose-hash", compose_hash.as_str()),
        ("system-ready", ""),
    ]);
    entries.push(serde_json::json!({"imr": 2, "event_type": 0x0800_0001_u32,
        "event": "os-image-hash", "event_payload": "ffff", "digest": ""}));
    let mut quote = model_quote(TcbStatus::UpToDate);
    quote.rt_mr3 = replayed;
    for serialized in [false, true] {
        for mutation in ["none", "omitted digest", "payload", "digest", "compose"] {
            let mut model_attestation = model_attestation(None);
            let mut quote = quote.clone();
            let mut entries = entries.clone();
            match mutation {
                "omitted digest" => entries[0]["digest"] = "".into(),
                "payload" => entries[0]["event_payload"] = "eeee".into(),
                "digest" => entries[0]["digest"] = "00".repeat(48).into(),
                "compose" => {
                    model_attestation.evidence.app_compose.push(' ');
                    quote.mr_config_id[1..33].copy_from_slice(&sha2::Sha256::digest(
                        &model_attestation.evidence.app_compose,
                    ));
                }
                _ => {}
            }
            let tdx_quote = FixtureIntelCpuVerifier(quote);
            model_attestation.evidence.event_log = if serialized {
                AttestationEventLog::Json(serde_json::to_string(&entries).unwrap())
            } else {
                AttestationEventLog::Entries(entries)
            };
            let result = verify_model_attestation(
                &model_attestation,
                &client_binding(),
                None,
                ModelAttestationVerifiers {
                    cpu: CpuVerifiers {
                        intel: Some(&tdx_quote),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await;
            if mutation == "none" || mutation == "omitted digest" {
                let measurements = result.unwrap().evidence.deployment.runtime_measurements;
                assert_eq!(measurements.os_image_hash.as_deref(), Some("aabb"));
                assert_eq!(
                    measurements.compose_hash.as_deref(),
                    Some(compose_hash.as_str())
                );
            } else if mutation == "compose" {
                assert!(matches!(
                    result,
                    Err(VerificationError::AppComposeMrConfigIdMismatch)
                ));
            } else {
                assert!(
                    matches!(
                        result,
                        Err(VerificationError::EventLogInvalid {
                            reason: "digest_mismatch",
                            ..
                        })
                    ),
                    "{mutation}, serialized={serialized}"
                );
            }
        }
    }
}

#[tokio::test]
async fn binds_normalized_public_keys_to_both_attested_signing_algorithms() {
    for algo in [SigningAlgo::Ed25519, SigningAlgo::Ecdsa] {
        let (address, public_key) = match algo {
            SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => unreachable!("classical fixture"),
            SigningAlgo::Ed25519 => {
                let key = hex::encode(
                    ed25519_dalek::SigningKey::from_bytes(&[7; 32])
                        .verifying_key()
                        .as_bytes(),
                );
                (key.clone(), key)
            }
            SigningAlgo::Ecdsa => {
                let key = k256::ecdsa::SigningKey::from_bytes((&[7; 32]).into()).unwrap();
                let point = key.verifying_key().to_sec1_point(false);
                let public = &point.as_bytes()[1..];
                (
                    hex::encode(&sha3::Keccak256::digest(public)[12..]),
                    hex::encode(public),
                )
            }
        };
        let mut quote = model_quote(TcbStatus::UpToDate);
        quote.report_data[..32].fill(0);
        let address_bytes = hex::decode(&address).unwrap();
        quote.report_data[..address_bytes.len()].copy_from_slice(&address_bytes);
        let tdx_quote = FixtureIntelCpuVerifier(quote.clone());
        let mut valid_keys = vec![
            public_key.clone(),
            format!("0X{}", public_key.to_uppercase()),
        ];
        if algo == SigningAlgo::Ecdsa {
            valid_keys.push(format!("04{public_key}"));
        }
        for (supplied, valid) in valid_keys.into_iter().map(|key| (key, true)).chain(
            ["00".repeat(public_key.len() / 2), "00".into(), "zz".into()]
                .into_iter()
                .map(|key| (key, false)),
        ) {
            let mut model_attestation = model_attestation(None);
            model_attestation.evidence.signer.signing_algo = algo;
            model_attestation.evidence.signer.signing_address =
                format!("0X{}", address.to_uppercase());
            model_attestation.reported_quote_data = Some(hex::encode(&quote.report_data));
            model_attestation.signing_public_key = Some(supplied);
            let result = verify_model_attestation(
                &model_attestation,
                &client_binding(),
                None,
                ModelAttestationVerifiers {
                    cpu: CpuVerifiers {
                        intel: Some(&tdx_quote),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await;
            if valid {
                assert_eq!(
                    result.unwrap().signing_public_key.as_deref(),
                    Some(public_key.as_str())
                );
            } else {
                assert_eq!(
                    result.unwrap_err().code(),
                    "binding.model_public_key_mismatch"
                );
            }
        }
    }
}

#[tokio::test]
async fn encrypted_model_keys_are_bound_to_custom_amd_evidence() {
    use nearai_inference_sdk::{AmdCpuVerifier, SnpReportEvidence, SnpReportVerificationResult};

    struct FixtureAmd([u8; 64]);

    #[async_trait]
    impl AmdCpuVerifier for FixtureAmd {
        async fn verify(
            &self,
            evidence: &SnpReportEvidence,
        ) -> Result<SnpReportVerificationResult, VerificationError> {
            assert_eq!(evidence.report, [1, 2, 3]);

            Ok(SnpReportVerificationResult {
                report_data: self.0,
                host_data: hex::decode(
                    "6d00cf01d35d97b0f842f5332daa76e58b4ecb353b85be06935ed204db5d9ad6",
                )
                .unwrap()
                .try_into()
                .unwrap(),
                measurement: [0x42; 48],
            })
        }
    }

    let vectors: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../test-fixtures/pq-v4.json")).unwrap();
    for case in vectors.iter().filter(|value| value["tls"] == false) {
        let algo = serde_json::from_value(case["algorithm"].clone()).unwrap();
        let signing = vec![0x22; case["signing_size"].as_u64().unwrap() as usize];
        let signer = nearai_inference_sdk::SigningIdentity {
            signing_algo: algo,
            signing_address: hex::encode(sha2::Sha512::digest(&signing)),
        };
        let binding = ModelClientBinding {
            nonce: "33".repeat(32),
            model_name: Some(case["model"].as_str().unwrap().into()),
            key_mode: Some(nearai_inference_sdk::ModelKeyMode::Ephemeral),
            signing_algo: Some(algo),
        };
        // Match the synthetic envelope to the authenticated report data.
        let data = hex::decode(case["report_data"].as_str().unwrap()).unwrap();
        let mut envelope = *include_bytes!("../../test-fixtures/custom-snp.scale");
        let end = envelope.len() - 1;
        envelope[end - 64..end].copy_from_slice(&data);

        let mut report = ModelAttestation::from_dstack(
            binding.nonce.clone(),
            signer,
            "{}".into(),
            hex::encode(envelope),
        );
        report.model_name = binding.model_name.clone();
        report.key_mode = Some("ephemeral".into());
        report.signing_public_key = Some(hex::encode(signing));
        report.encryption_public_key = Some("11".repeat(1216));

        let amd = FixtureAmd(data.try_into().unwrap());
        let verifiers = || {
            let mut options = ModelAttestationVerifiers::default();
            options.cpu.amd = Some(&amd);
            options
        };
        let verified = verify_model_attestation(&report, &binding, None, verifiers())
            .await
            .unwrap();

        assert_eq!(verified.model_key_id.as_deref(), case["pin"].as_str());

        report.encryption_public_key = Some("00".repeat(1216));
        let err = verify_model_attestation(&report, &binding, None, verifiers())
            .await
            .unwrap_err();

        assert_eq!(err.code(), "binding.report_data_mismatch");
    }
}
