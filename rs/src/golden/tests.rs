use super::compose::{
    index_compose, visit_compose_images, visit_images, ComposeEntry, ComposeFile, COMMENT,
};
use super::policy::Decision;
use super::*;
use crate::{
    AttestationEventLog, AttestationEvidence, ComposeManagerAction, GatewayAttestation,
    GatewayTlsBinding, GpuEvidenceStatus, ModelAttestation, RuntimeMeasurements, SigningAlgo,
    SigningIdentity, TcbStatus, VerifiedComposeManagerAttestation,
};
use crate::{MeasuredDeployment, TdxBootMeasurements, VerifiedAttestationEvidence};
use futures_util::future::Shared;
use serde_json::json;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::Arc;

const TEST_BUNDLE: &str = "test-only bundle";
const FIRST: &[u8] = include_bytes!("../../../test-fixtures/golden-managed-build.yaml");
const SECOND: &[u8] = b"services: {}\r\n";
const MIXED: &[u8] = include_bytes!("../../../test-fixtures/golden-mixed-images.yaml");
const TDX_VM: &str = r#"{"cpu_count":4,"memory_size":8589934592,"qemu_version":"9","num_gpus":1}"#;
const SNP_VM: &str = include_str!("../../../test-fixtures/golden-snp-vm.json");

impl GoldenMeasurementsCatalog {
    pub(crate) fn fixture() -> Self {
        Self::fixture_with_files(Vec::new())
    }

    fn fixture_with_files(files: Vec<Vec<u8>>) -> Self {
        let bytes = include_bytes!("../../../test-fixtures/golden-boot.json");
        Self::from_verified(bytes, TEST_BUNDLE, files, PRODUCTION_CERTIFICATE_IDENTITY).unwrap()
    }
}

impl DefaultGoldenMeasurementsVerifier {
    pub(crate) async fn queue_catalog(
        &self,
        catalog: GoldenMeasurementsCatalog,
    ) -> Shared<CatalogDownload> {
        let download = std::future::ready(Ok(catalog)).boxed().shared();
        self.state.lock().await.pending = download.downgrade();
        download
    }
}

pub(crate) fn gateway(image: &str) -> VerifiedGatewayAttestation {
    let signer = SigningIdentity {
        signing_algo: SigningAlgo::Ed25519,
        signing_address: "77".repeat(32),
    };
    let app_compose = json!({
        "docker_compose_file": format!("image: demo@sha256:{}", image.repeat(32))
    })
    .to_string();
    VerifiedGatewayAttestation {
        report: Arc::new(GatewayAttestation {
            signing_public_key: None,
            evidence: AttestationEvidence {
                vm_config: Some(TDX_VM.into()),
                nonce: String::new(),
                signer: signer.clone(),
                intel_quote: String::new(),
                event_log: AttestationEventLog::Entries(Vec::new()),
                app_compose: app_compose.clone(),
            },
            spki_fingerprint: None,
            reported_quote_data: String::new(),
        }),
        evidence: VerifiedAttestationEvidence {
            boot_measurements: Some(TdxBootMeasurements {
                mr_td: [1; 48],
                rt_mr0: [2; 48],
                rt_mr1: [3; 48],
                rt_mr2: [4; 48],
            }),
            signer,
            tcb_status: TcbStatus::UpToDate,
            advisory_ids: Vec::new(),
            deployment: MeasuredDeployment {
                compose_manager: None,
                app_compose,
                runtime_measurements: RuntimeMeasurements {
                    app_id: Some("22".repeat(20)),
                    mr_kms: Some("33".repeat(32)),
                    os_image_hash: Some("66".repeat(32)),
                    ..Default::default()
                },
            },
        },
        tls_binding: GatewayTlsBinding::None,
    }
}

pub(crate) fn model() -> VerifiedModelAttestation {
    let VerifiedGatewayAttestation {
        report,
        mut evidence,
        ..
    } = gateway("ab");
    let runtime = &mut evidence.deployment.runtime_measurements;
    runtime.app_id = Some("11".repeat(20));
    runtime.os_image_hash = Some("55".repeat(32));
    runtime.instance_id = Some("44".repeat(20));
    VerifiedModelAttestation {
        model_key_id: None,
        report: Arc::new(ModelAttestation {
            encryption_public_key: None,
            evidence: report.evidence.clone(),
            signing_public_key: None,
            compose_manager_attestation: None,
            reported_quote_data: None,
            nvidia_payload: None,
            dstack_attestation: None,
            key_mode: None,
            model_name: None,
        }),
        signing_public_key: None,
        evidence,
        gpu_evidence: GpuEvidenceStatus::NotProvided,
    }
}

fn snp_model() -> VerifiedModelAttestation {
    let mut model = model();
    model.evidence.boot_measurements = None;
    model.evidence.deployment.runtime_measurements = RuntimeMeasurements {
        app_id: Some("11".repeat(20)),
        snp_launch_measurement: Some("01".repeat(48)),
        ..Default::default()
    };
    Arc::make_mut(&mut model.report).evidence.vm_config = Some(SNP_VM.into());
    model
}

fn digest(file: &[u8]) -> String {
    hex::encode(Sha256::digest(file))
}

fn expected_digests() -> [String; 2] {
    let mut hashes = [digest(FIRST), digest(SECOND)];
    hashes.sort();
    hashes
}

fn compose_up(path: &str, file: &[u8]) -> ComposeManagerAction {
    serde_json::from_value(json!({
        "action": "compose_up", "timestamp": "2025-01-31T00:00:00Z",
        "file": path, "file_sha256": digest(file)
    }))
    .unwrap()
}

fn manager() -> VerifiedComposeManagerAttestation {
    VerifiedComposeManagerAttestation {
        actions: vec![
            compose_up("prod/0.yaml", FIRST),
            compose_up("prod/1.yaml", SECOND),
        ],
        tcb_status: TcbStatus::UpToDate,
        advisory_ids: vec![],
        runtime_measurements: RuntimeMeasurements {
            instance_id: Some("44".repeat(20)),
            ..Default::default()
        },
    }
}

fn managed_model(manager: VerifiedComposeManagerAttestation) -> VerifiedModelAttestation {
    let mut model = model();
    model.evidence.deployment.compose_manager = Some(manager);
    model
}

fn offline_catalog() -> GoldenMeasurementsCatalog {
    GoldenMeasurementsCatalog::fixture_with_files(vec![
        SECOND.to_vec(),
        vec![0xff],
        FIRST.to_vec(),
        SECOND.to_vec(),
    ])
}

fn reason(err: VerificationError) -> &'static str {
    match err {
        VerificationError::GoldenMeasurements { reason } => reason,
        _ => panic!("{err}"),
    }
}

async fn verify_models(
    models: &[VerifiedModelAttestation],
    catalog: &GoldenMeasurementsCatalog,
) -> Result<GoldenMeasurementsResult, &'static str> {
    verify_golden_measurements(&gateway("ab"), models, Some(catalog))
        .await
        .map_err(reason)
}

struct Reject;

#[async_trait]
impl GoldenMeasurementsVerifier for Reject {
    async fn verify(
        &self,
        gateway: &VerifiedGatewayAttestation,
        models: &[VerifiedModelAttestation],
    ) -> Result<GoldenMeasurementsResult, VerificationError> {
        assert_eq!(gateway.evidence.signer, models[0].evidence.signer);
        Err(error("custom"))
    }
}

fn check_model(
    model: &VerifiedModelAttestation,
    decision: &mut Decision,
) -> Result<(), &'static str> {
    GoldenMeasurementsCatalog::fixture()
        .check(
            decision,
            "inference",
            model.evidence.boot_measurements.as_ref(),
            &model.evidence.deployment,
            model.report.evidence.vm_config.as_deref(),
        )
        .map_err(reason)
}

fn local_compose_entry() -> ComposeFile {
    serde_json::from_value(json!({
        "valid_from":"2025-01-01T00:00:00Z", "repo":"", "path":"", "commit":""
    }))
    .unwrap()
}

#[test]
fn rejects_invalid_signature_before_reading_the_schema_version() {
    assert!(matches!(
        GoldenMeasurementsCatalog::from_signed(br#"{"schema_version":2}"#, "{}", vec![]),
        Err(VerificationError::GoldenMeasurements {
            reason: "signature"
        })
    ));
}

#[test]
fn checks_the_signed_schema_before_decoding_v1_fields() {
    let parse = |doc: &[u8]| {
        GoldenMeasurementsCatalog::from_verified(
            doc,
            TEST_BUNDLE,
            vec![],
            PRODUCTION_CERTIFICATE_IDENTITY,
        )
        .unwrap_err()
    };
    for newer in [
        r#"{"schema_version":2,"published_at":{}}"#,
        r#"{"schema_version":2.0,"published_at":{}}"#,
    ] {
        let err = parse(newer.as_bytes());
        assert_eq!(err.code(), "policy.golden_measurements");
        assert!(!refresh_inputs(&err).catalog);
        assert!(matches!(
            err,
            VerificationError::UnsupportedGoldenSchemaVersion {
                actual: 2,
                supported: &[1]
            }
        ));
    }
    for doc in [
        r#"{}"#,
        r#"{"schema_version":1.5}"#,
        r#"{"schema_version":9007199254740992}"#,
        r#"{"schema_version":"2"}"#,
        r#"{"schema_version":0}"#,
        r#"{"schema_version":1}"#,
    ] {
        assert!(matches!(
            parse(doc.as_bytes()),
            VerificationError::GoldenMeasurements { reason: "snapshot" }
        ));
    }
}

#[test]
fn signed_metadata_must_match_the_configured_identity() {
    let other = "https://example.org/publish";
    let doc = include_str!("../../../test-fixtures/golden-boot.json")
        .replace(PRODUCTION_CERTIFICATE_IDENTITY, other);
    let parse = |identity| {
        GoldenMeasurementsCatalog::from_verified(doc.as_bytes(), TEST_BUNDLE, vec![], identity)
    };
    parse(other).unwrap();
    assert!(matches!(
        parse(PRODUCTION_CERTIFICATE_IDENTITY),
        Err(VerificationError::GoldenMeasurements { reason: "snapshot" })
    ));
    let cache = DefaultGoldenMeasurementsVerifier::from_url_with_identity(
        PRODUCTION_CATALOG_URL,
        Duration::ZERO,
        other,
    )
    .unwrap();
    assert!(
        matches!(cache.source, CatalogSource::Online { certificate_identity, .. } if certificate_identity == other)
    );
}

#[test]
fn rejects_invalid_catalog_urls_at_construction() {
    let invalid: Vec<String> = serde_json::from_str(include_str!(
        "../../../test-fixtures/golden-invalid-urls.json"
    ))
    .unwrap();
    for url in invalid.iter().map(String::as_str).chain([""]) {
        assert!(matches!(
            DefaultGoldenMeasurementsVerifier::from_url(url, Duration::ZERO),
            Err(ApiError::InvalidInput { field, .. })
                if field == "golden_measurements.url"
        ));
    }
}

#[tokio::test]
async fn zero_catalog_ttl_fetches_the_custom_catalog_on_each_check() {
    let cache = DefaultGoldenMeasurementsVerifier::from_url(
        "https://example.org/catalog.json",
        Duration::ZERO,
    )
    .unwrap();
    for _ in 0..2 {
        let download = cache
            .queue_catalog(GoldenMeasurementsCatalog::fixture())
            .await;
        assert!(!cache.get(false).await.unwrap().1);
        assert!(download.peek().is_some());
    }
}

#[tokio::test]
async fn concurrent_refreshes_share_a_new_download_after_cancellation() {
    use wiremock::{matchers::method, Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    let cache = DefaultGoldenMeasurementsVerifier::from_url(server.uri(), Duration::ZERO).unwrap();
    let first = Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503).set_delay(Duration::from_secs(2)))
        .expect(2)
        .mount_as_scoped(&server)
        .await;
    // Drop the only waiter once both requests are in flight.
    tokio::select! {
        _ = first.wait_until_satisfied() => {}
        result = cache.get(false) => panic!("download completed early: {result:?}"),
    }
    drop(first);

    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .expect(2)
        .mount(&server)
        .await;
    let (forced, normal) = tokio::join!(cache.get(true), cache.get(false));
    for result in [forced, normal] {
        assert!(matches!(
            result,
            Err(VerificationError::GoldenMeasurements {
                reason: "signature"
            })
        ));
    }
}

#[tokio::test]
async fn custom_url_refresh_preserves_query_and_checks_signature() {
    use wiremock::{matchers::method, Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .expect(2)
        .mount(&server)
        .await;
    let query = "v=42&part=a%2Fb&part=c+d";
    let url = format!("{}/a%20b/catalog?{query}", server.uri());
    let cache = DefaultGoldenMeasurementsVerifier::from_url(url, Duration::from_secs(60)).unwrap();
    let _queued = cache
        .queue_catalog(GoldenMeasurementsCatalog::fixture())
        .await;
    assert!(!cache.get(false).await.unwrap().1);
    assert!(cache.get(false).await.unwrap().1);
    assert!(matches!(
        cache.get(true).await,
        Err(VerificationError::GoldenMeasurements {
            reason: "signature"
        })
    ));
    let requests = server.received_requests().await.unwrap();
    let mut paths = Vec::new();
    for req in &requests {
        assert_eq!(req.url.query(), Some(query));
        assert!(!req.headers.contains_key("authorization"));
        paths.push(req.url.path());
    }
    paths.sort();
    assert_eq!(paths, ["/a%20b/catalog", "/a%20b/catalog.sigstore.json"]);
}

#[test]
fn tdx_checks_the_digest_of_a_tagged_docker_hub_image() {
    for (digest, expected) in [("ab", Ok(())), ("cd", Err("image"))] {
        let mut model = model();
        model.evidence.deployment.app_compose = json!({
                "docker_compose_file": format!("image: ${{IMAGE:-docker.io/library/Demo:tag@sha256:{}}}", digest.repeat(32))
            }).to_string();
        assert_eq!(check_model(&model, &mut Decision::new()), expected);
    }
}

#[test]
fn tdx_rejects_unpinned_images_in_app_compose() {
    let mut model = model();
    model.evidence.deployment.app_compose = json!({
        "docker_compose_file": std::str::from_utf8(MIXED).unwrap()
    })
    .to_string();
    assert_eq!(check_model(&model, &mut Decision::new()), Err("image"));
}

#[tokio::test]
async fn only_manager_service_images_require_manager_evidence() {
    let cases: Vec<Value> = serde_json::from_str(include_str!(
        "../../../test-fixtures/golden-boot-services.json"
    ))
    .unwrap();
    let catalog = GoldenMeasurementsCatalog::fixture();
    for case in cases {
        let mut model = model();
        model.evidence.deployment.app_compose =
            json!({ "docker_compose_file": case["compose"] }).to_string();
        let expected = case["requires_manager"]
            .as_bool()
            .unwrap()
            .then_some("missing_manager");
        assert_eq!(
            verify_models(&[model], &catalog).await.err(),
            expected,
            "{}",
            case["name"]
        );
    }
}

#[test]
fn tdx_rejects_an_altered_boot_register() {
    let mut model = model();
    model.evidence.boot_measurements.as_mut().unwrap().rt_mr0[0] = 0;
    assert_eq!(check_model(&model, &mut Decision::new()), Err("shape"));
}

#[test]
fn snp_requires_an_active_shape() {
    let model = snp_model();
    let mut decision = Decision::new();
    decision.now = "2025-01-14T23:59:59Z".parse().unwrap();
    assert_eq!(check_model(&model, &mut decision), Err("shape"));
    decision.now = "2025-01-15T00:00:00Z".parse().unwrap();
    check_model(&model, &mut decision).unwrap();
}

#[test]
fn snp_rejects_mixed_tdx_and_snp_measurements() {
    let mut snp = snp_model();
    snp.evidence.boot_measurements = model().evidence.boot_measurements;
    assert_eq!(check_model(&snp, &mut Decision::new()), Err("shape"));
}

#[test]
fn snp_requires_the_model_app_id() {
    let mut model = snp_model();
    model.evidence.deployment.runtime_measurements.app_id = None;
    assert_eq!(check_model(&model, &mut Decision::new()), Err("keys"));
}

#[test]
fn snp_rejects_a_different_launch_digest() {
    let mut model = snp_model();
    let runtime = &mut model.evidence.deployment.runtime_measurements;
    runtime.snp_launch_measurement = Some("02".repeat(48));
    assert_eq!(check_model(&model, &mut Decision::new()), Err("shape"));
}

#[test]
fn snp_rejects_a_gateway_os_image_for_a_model() {
    let mut model = snp_model();
    let mut vm: Value = serde_json::from_str(SNP_VM).unwrap();
    vm["os_image_hash"] = "66".repeat(32).into();
    Arc::make_mut(&mut model.report).evidence.vm_config = Some(vm.to_string());
    assert_eq!(check_model(&model, &mut Decision::new()), Err("os_image"));
}

#[test]
fn snp_requires_matching_nested_launch_inputs_even_when_top_level_fields_match() {
    let mut model = snp_model();
    let mut vm: Value = serde_json::from_str(SNP_VM).unwrap();
    vm["vcpu_type"] = "EPYC-v4".into();
    vm["guest_features"] = 1.into();
    vm.as_object_mut().unwrap().remove("sev_snp_measurement");
    for input in [
        None,
        Some("{"),
        Some(r#"{"guest_features":1}"#),
        Some(r#"{"vcpu_type":"EPYC-v4"}"#),
        Some(r#"{"vcpu_type":"EPYC-v4","guest_features":true}"#),
        Some(r#"{"vcpu_type":"EPYC-v4","guest_features":2}"#),
        Some(r#"{"vcpu_type":"EPYC-v3","guest_features":1}"#),
    ] {
        if let Some(input) = input {
            vm["sev_snp_measurement"] = input.into();
        }
        Arc::make_mut(&mut model.report).evidence.vm_config = Some(vm.to_string());
        assert_eq!(
            check_model(&model, &mut Decision::new()),
            Err("shape"),
            "{input:?}"
        );
    }
}

#[tokio::test]
async fn snp_rejects_compose_manager_even_with_matching_instances() {
    let mut snp = snp_model();
    let mut manager = manager();
    manager.actions.clear();
    snp.evidence.deployment.runtime_measurements.instance_id =
        manager.runtime_measurements.instance_id.clone();
    snp.evidence.deployment.compose_manager = Some(manager);
    let verifier = DefaultGoldenMeasurementsVerifier::default();
    let _initial = verifier
        .queue_catalog(GoldenMeasurementsCatalog::fixture())
        .await;
    verifier.get(false).await.unwrap();
    let unavailable: Shared<CatalogDownload> = std::future::ready(Err(error("unavailable")))
        .boxed()
        .shared();
    verifier.state.lock().await.pending = unavailable.downgrade();
    let err = verifier.verify(&gateway("ab"), &[snp]).await.unwrap_err();
    assert_eq!(reason(err), "unsupported_snp_manager");
    assert!(unavailable.peek().is_none());
}

#[test]
fn refreshes_only_inputs_that_can_change_the_failure() {
    #[derive(serde::Deserialize)]
    struct Case<'a> {
        reason: &'a str,
        catalog: bool,
    }
    let cases: Vec<Case<'static>> =
        serde_json::from_str(include_str!("../../../test-fixtures/golden-retries.json")).unwrap();
    for case in cases {
        assert_eq!(
            refresh_inputs(&error(case.reason)).catalog,
            case.catalog,
            "{}",
            case.reason
        );
    }
}

#[test]
fn compose_url_uses_the_signed_github_repository() {
    let cases: Vec<Value> = serde_json::from_str(include_str!(
        "../../../test-fixtures/golden-compose-repos.json"
    ))
    .unwrap();
    let mut file = local_compose_entry();
    file.commit = "a".repeat(40);
    file.path = "prod/test.yaml".into();
    for case in cases {
        file.repo = case["repo"].as_str().unwrap().into();
        match case["slug"].as_str() {
            Some(slug) => assert_eq!(
                file.download_url().unwrap(),
                format!(
                    "https://raw.githubusercontent.com/{slug}/{}/prod/test.yaml",
                    file.commit
                )
            ),
            None => assert!(
                matches!(
                    file.download_url(),
                    Err(VerificationError::GoldenMeasurements {
                        reason: "compose_file"
                    })
                ),
                "{case}"
            ),
        }
    }
}

#[test]
fn image_names_strip_library_only_for_docker_hub() {
    let catalog = GoldenMeasurementsCatalog::fixture();
    let reference = format!("library/demo@sha256:{}", "ab".repeat(32));
    let check = |text: &str| {
        visit_images(text, false, |name, digest| {
            catalog.check_image(&mut Decision::new(), name, digest)
        })
    };
    check(&format!("docker.io/{reference}")).unwrap();
    assert!(matches!(
        check(&reference),
        Err(VerificationError::GoldenMeasurements { reason: "image" })
    ));
}

#[test]
fn compose_comments_follow_the_shared_prefix_cases() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../../../test-fixtures/golden-compose.json")).unwrap();
    let reference = format!("library/demo@sha256:{}", "ab".repeat(32));
    for case in cases {
        let text = format!("{}# {reference}", case["prefix"].as_str().unwrap());
        assert_eq!(
            !COMMENT.replace_all(&text, " ").contains(&reference),
            case["comment"],
            "{case}"
        );
    }
}

#[tokio::test]
async fn cached_compose_images_follow_current_catalog_and_revocations() {
    let raw = format!("image: demo@sha256:{}", "cd".repeat(32)).into_bytes();
    let hash = hex::encode(Sha256::digest(&raw));
    let file = local_compose_entry();
    let catalog = GoldenMeasurementsCatalog::fixture_with_files(vec![raw]);
    let until = "2025-02-01T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
    let mut decision = Decision {
        now: until - Duration::from_secs(1),
        revoked: None,
    };
    catalog
        .check_compose(&mut decision, &hash, &file, ComposeSource::Fixed)
        .await
        .unwrap();
    let mut changed = catalog.clone();
    changed.snapshot = GoldenMeasurementsCatalog::fixture().snapshot;
    Arc::get_mut(&mut changed.snapshot).unwrap().images.clear();
    let error = changed
        .check_compose(&mut decision, &hash, &file, ComposeSource::Fixed)
        .await
        .unwrap_err();
    assert_eq!(reason(error), "image");
    assert_eq!(reason(decision.finish(until).unwrap_err()), "image");
    let mut decision = Decision {
        now: until,
        revoked: None,
    };
    let error = catalog
        .check_compose(&mut decision, &hash, &file, ComposeSource::Fixed)
        .await
        .unwrap_err();
    assert_eq!(reason(error), "image");
}

#[tokio::test]
async fn offline_compose_files_are_selected_by_content_and_reported_in_digest_order() {
    let models = [model(), managed_model(manager())];
    let catalog = offline_catalog();
    assert_eq!(
        catalog.export_materials().compose_files,
        [SECOND, &[0xff], FIRST]
    );
    for catalog in [catalog.clone(), catalog] {
        let result = verify_models(&models, &catalog).await.unwrap();
        assert_eq!(result.models.len(), 2);
        assert_eq!(result.models[0].compose_manager, None);
        assert_eq!(result.models[1].compose_manager, Some("verified"));
        assert_eq!(result.models[1].compose_files, expected_digests());
    }
}

#[tokio::test]
async fn offline_compose_requires_exact_bytes_for_each_active_file() {
    for files in [
        vec![],
        vec![SECOND.to_vec()],
        vec![FIRST.to_vec(), b"services: {}\n".to_vec()],
    ] {
        let catalog = GoldenMeasurementsCatalog::fixture_with_files(files);
        let err = verify_models(&[managed_model(manager())], &catalog)
            .await
            .unwrap_err();
        assert_eq!(err, "missing_compose_file");
    }
}

#[tokio::test]
async fn compose_manager_requires_a_matching_instance_id() {
    for id in [None, Some(String::new()), Some("55".repeat(20))] {
        let mut manager = manager();
        manager.runtime_measurements.instance_id = id;
        let err = verify_models(&[managed_model(manager)], &offline_catalog())
            .await
            .unwrap_err();
        assert_eq!(err, "instance_binding");
    }
}

#[tokio::test]
async fn compose_manager_uses_nanoseconds_to_pick_the_latest_action_per_path() {
    let mut manager = manager();
    manager.actions[0].timestamp = "2025-01-31T00:00:00.000000900Z".into();
    let mut down = manager.actions[0].clone();
    down.action = "compose_down".into();
    down.timestamp = "2025-01-31T00:00:00.000000100Z".into();
    manager.actions.insert(1, down);
    let catalog = offline_catalog();
    for _ in 0..2 {
        let result = verify_models(&[managed_model(manager.clone())], &catalog)
            .await
            .unwrap();
        assert_eq!(result.models[0].compose_files, expected_digests());
        manager.actions.swap(0, 1);
    }
}

#[test]
fn managed_compose_checks_pull_policy_and_image_digests() {
    let cases: Vec<Value> = serde_json::from_str(include_str!(
        "../../../test-fixtures/golden-managed-pull.json"
    ))
    .unwrap();
    let catalog = GoldenMeasurementsCatalog::fixture();
    for case in cases {
        let mut decision = Decision::new();
        let result =
            visit_compose_images(case["compose"].as_str().unwrap(), true, |name, digest| {
                catalog.check_image(&mut decision, name, digest)
            });
        let expected = (!case["accepted"].as_bool().unwrap()).then_some("image");
        assert_eq!(result.err().map(reason), expected, "{}", case["name"]);
    }
}

#[tokio::test]
async fn managed_compose_rejects_an_unpinned_image_alongside_an_approved_image() {
    let mut manager = manager();
    manager.actions = vec![compose_up("prod/mixed.yaml", MIXED)];
    let catalog = GoldenMeasurementsCatalog::fixture_with_files(vec![MIXED.to_vec()]);
    let err = verify_models(&[managed_model(manager)], &catalog)
        .await
        .unwrap_err();
    assert_eq!(err, "image");
}

#[tokio::test]
async fn empty_models_fail_before_catalog_download_or_custom_verification() {
    let gateway = gateway("ab");
    let catalog = GoldenMeasurementsCatalog::fixture();
    let verifier = DefaultGoldenMeasurementsVerifier::default();
    let download = verifier.queue_catalog(catalog.clone()).await;
    for result in [
        verify_golden_measurements(&gateway, &[], Some(&Reject)).await,
        catalog.verify(&gateway, &[]).await,
        verifier.verify(&gateway, &[]).await,
    ] {
        let error = result.unwrap_err();
        assert_eq!(error.code(), "policy.model_attestation_required");
        assert!(!refresh_inputs(&error).catalog);
    }
    assert!(download.peek().is_none());
}

#[tokio::test]
async fn standalone_rejects_revoked_gateway() {
    let catalog = GoldenMeasurementsCatalog::fixture();
    let err = verify_golden_measurements(&gateway("cd"), &[model()], Some(&catalog))
        .await
        .unwrap_err();
    assert_eq!(reason(err), "image");
}

#[tokio::test]
async fn standalone_checks_gateway_before_loading_model_compose_files() {
    let catalog = GoldenMeasurementsCatalog::fixture();
    let err =
        verify_golden_measurements(&gateway("cd"), &[managed_model(manager())], Some(&catalog))
            .await
            .unwrap_err();
    assert_eq!(reason(err), "image");
}

#[tokio::test]
async fn standalone_checks_the_second_model_boot() {
    let mut second = model();
    second.evidence.boot_measurements = None;
    let err = verify_models(&[model(), second], &GoldenMeasurementsCatalog::fixture())
        .await
        .unwrap_err();
    assert_eq!(err, "shape");
}

#[tokio::test]
async fn standalone_checks_each_model_app_id() {
    for app_id in [None, Some("00".repeat(20))] {
        let mut second = model();
        second.evidence.deployment.runtime_measurements.app_id = app_id;
        let err = verify_models(&[model(), second], &GoldenMeasurementsCatalog::fixture())
            .await
            .unwrap_err();
        assert_eq!(err, "keys");
    }
}

#[tokio::test]
async fn standalone_uses_the_custom_verifier() {
    let err = verify_golden_measurements(&gateway("ab"), &[model()], Some(&Reject))
        .await
        .unwrap_err();
    assert_eq!(reason(err), "custom");
}

#[tokio::test]
async fn standalone_reuses_the_online_catalog() {
    let verifier = DefaultGoldenMeasurementsVerifier::default();
    let catalog = GoldenMeasurementsCatalog::fixture();
    let first = verifier.queue_catalog(catalog.clone()).await;
    let gateway = gateway("ab");
    let result = verify_golden_measurements(&gateway, &[model()], Some(&verifier))
        .await
        .unwrap();
    assert_eq!(result.digest, catalog.digest());
    assert_eq!(result.gateway.boot, "verified");
    assert_eq!(result.models.len(), 1);
    assert!(first.peek().is_some());

    let refresh = verifier.queue_catalog(catalog).await;
    verify_golden_measurements(&gateway, &[model()], Some(&verifier))
        .await
        .unwrap();
    assert!(refresh.peek().is_none());
}

#[tokio::test]
async fn standalone_refreshes_the_online_catalog_on_mismatch() {
    let verifier = DefaultGoldenMeasurementsVerifier::default();
    let catalog = GoldenMeasurementsCatalog::fixture();
    let _first = verifier.queue_catalog(catalog.clone()).await;
    verifier.get(false).await.unwrap();
    let refresh = verifier.queue_catalog(catalog).await;
    let err = verify_golden_measurements(&gateway("cd"), &[model()], Some(&verifier))
        .await
        .unwrap_err();
    assert_eq!(reason(err), "image");
    assert!(refresh.peek().is_some());
}

#[tokio::test]
async fn shape_metadata_is_ignored_but_vm_constraints_apply_to_intel_and_amd() {
    let catalog_with_revision = |field: &str| {
        let mut document = snapshot();
        let shapes = &mut document["os_images"]["55".repeat(32)]["shapes"];
        for shape in shapes.as_array_mut().unwrap() {
            shape[field]["revision"] = json!(2);
        }
        parse_snapshot(&document).unwrap()
    };
    let mut models = [model(), snp_model()];
    let catalog = catalog_with_revision("metadata");
    let result = verify_models(&models, &catalog).await.unwrap();
    assert_eq!(result.gateway.mr_kms, "verified");
    assert_eq!(result.models[0].mr_kms, "verified");
    assert_eq!(result.models[1].mr_kms, "unavailable");

    let constrained = catalog_with_revision("vm_config");
    for (model, vm) in models.iter_mut().zip([TDX_VM, SNP_VM]) {
        let missing = verify_models(std::slice::from_ref(model), &constrained).await;
        assert_eq!(missing.unwrap_err(), "shape");
        let mut config: Value = serde_json::from_str(vm).unwrap();
        config["revision"] = json!(2);
        Arc::make_mut(&mut model.report).evidence.vm_config = Some(config.to_string());
    }
    let matched = verify_models(&models, &constrained).await.unwrap();
    assert_eq!(matched.models[0].mr_kms, result.models[0].mr_kms);
    assert_eq!(matched.models[1].mr_kms, result.models[1].mr_kms);
}

fn snapshot() -> Value {
    serde_json::from_str(include_str!("../../../test-fixtures/golden-boot.json")).unwrap()
}

fn parse_snapshot(document: &Value) -> Result<GoldenMeasurementsCatalog, VerificationError> {
    GoldenMeasurementsCatalog::from_verified(
        &serde_json::to_vec(document).unwrap(),
        TEST_BUNDLE,
        vec![],
        PRODUCTION_CERTIFICATE_IDENTITY,
    )
}

#[test]
fn rejects_malformed_signed_fields_and_mixed_platform_shapes() {
    let original = snapshot();
    let model_os = "55".repeat(32);
    let image = format!("sha256:{}", "cd".repeat(32));
    let file = digest(FIRST);
    let cases: Vec<Value> = serde_json::from_str(include_str!(
        "../../../test-fixtures/golden-invalid-snapshots.json"
    ))
    .unwrap();
    for case in cases {
        let field = case["field"].as_str().unwrap();
        let mut bad = original.clone();
        let parent = match field {
            "cloud_api" | "inference" => &mut bad["keys"]["app_ids"],
            "accepted_mr_kms" => &mut bad["keys"],
            "oidc_issuer" => &mut bad["signing"],
            "kind" => &mut bad["os_images"][&model_os],
            "valid_from" | "revoked_at" => &mut bad["images"]["demo"][&image],
            "repo" | "commit" | "path" => &mut bad["compose_files"][&file],
            _ => &mut bad,
        };
        *parent.get_mut(field).unwrap() = case["replace"].clone();
        assert_eq!(
            reason(parse_snapshot(&bad).unwrap_err()),
            "snapshot",
            "{case}"
        );
    }
    let shapes: Vec<Value> = serde_json::from_str(include_str!(
        "../../../test-fixtures/golden-invalid-shapes.json"
    ))
    .unwrap();
    for case in shapes {
        let mut bad = original.clone();
        bad["os_images"][&model_os]["shapes"][0] = case["shape"].clone();
        assert_eq!(
            reason(parse_snapshot(&bad).unwrap_err()),
            "snapshot",
            "{case}"
        );
    }
}

#[tokio::test]
async fn manager_action_times_use_offsets_nanoseconds_and_last_event_for_ties() {
    let cases: Vec<Value> = serde_json::from_str(include_str!(
        "../../../test-fixtures/golden-action-times.json"
    ))
    .unwrap();
    let catalog = offline_catalog();
    for case in cases {
        let mut manager = manager();
        let mut down = manager.actions[0].clone();
        down.action = "compose_down".into();
        down.timestamp = case["timestamp"].as_str().unwrap().into();
        manager.actions.push(down);
        let result = verify_models(&[managed_model(manager)], &catalog).await;
        if case["invalid"] == true {
            assert_eq!(result.unwrap_err(), "invalid_evidence", "{case}");
        } else {
            let hashes = &result.unwrap().models[0].compose_files;
            assert_eq!(hashes.contains(&digest(FIRST)), case["active"], "{case}");
            assert!(hashes.contains(&digest(SECOND)));
        }
    }
}

#[tokio::test]
async fn retry_uses_the_current_catalog_and_force_bypasses_it() {
    struct Wrapper(DefaultGoldenMeasurementsVerifier);
    #[async_trait]
    impl GoldenMeasurementsVerifier for Wrapper {
        async fn verify(
            &self,
            _: &VerifiedGatewayAttestation,
            _: &[VerifiedModelAttestation],
        ) -> Result<GoldenMeasurementsResult, VerificationError> {
            panic!("SDK must forward options to wrappers")
        }
        async fn verify_with_options(
            &self,
            g: &VerifiedGatewayAttestation,
            m: &[VerifiedModelAttestation],
            o: GoldenVerificationOptions,
        ) -> Result<GoldenMeasurementsResult, VerificationError> {
            self.0.verify_with_options(g, m, o).await
        }
    }
    let verifier = Wrapper(DefaultGoldenMeasurementsVerifier::default());
    let initial = verifier
        .0
        .queue_catalog(GoldenMeasurementsCatalog::fixture())
        .await;
    verify_golden_measurements(&gateway("ab"), &[model()], Some(&verifier))
        .await
        .unwrap();
    assert!(initial.peek().is_some());
    let refresh = verifier
        .0
        .queue_catalog(GoldenMeasurementsCatalog::fixture())
        .await;
    let result = verify_golden_measurements_with_options(
        &gateway("cd"),
        &[model()],
        Some(&verifier),
        GoldenVerificationOptions::retry(),
    )
    .await;
    assert_eq!(reason(result.unwrap_err()), "image");
    assert!(refresh.peek().is_none());
    verify_golden_measurements_with_options(
        &gateway("ab"),
        &[model()],
        Some(&verifier),
        GoldenVerificationOptions::refresh(),
    )
    .await
    .unwrap();
    assert!(refresh.peek().is_some());
    let fixed = offline_catalog();
    verify_golden_measurements_with_options(
        &gateway("ab"),
        &[managed_model(manager())],
        Some(&fixed),
        GoldenVerificationOptions::refresh(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn fetch_collects_active_files_once_and_defers_deployment_checks_until_offline_replay() {
    let mut manager = manager();
    let mut removed = compose_up("prod/mixed.yaml", MIXED);
    manager.actions.push(removed.clone());
    removed.action = "compose_down".into();
    manager.actions.push(removed);
    let mut models = [managed_model(manager.clone()), managed_model(manager)];
    models[0].evidence.deployment.runtime_measurements.app_id = Some("99".repeat(20));
    let mut downloads = [FIRST, SECOND].into_iter().enumerate();
    let catalog = GoldenMeasurementsCatalog::fixture()
        .fetch_compose_files(&gateway("ab"), &models, |url| {
            let (index, bytes) = downloads.next().expect("unexpected download");
            assert!(url.ends_with(&format!("/prod/{index}.yaml")));
            std::future::ready(Ok(bytes::Bytes::from_static(bytes)))
        })
        .await
        .unwrap();
    assert_eq!(verify_models(&models, &catalog).await.unwrap_err(), "keys");
    models[0] = models[1].clone();
    let result = verify_models(&models, &catalog).await.unwrap();
    assert_eq!(result.models[0].compose_files, expected_digests());

    let archive = catalog.export_materials();
    assert_eq!(archive.compose_files, [FIRST, SECOND]);
    assert_eq!(
        archive.catalog_json,
        include_bytes!("../../../test-fixtures/golden-boot.json")
    );
    assert_eq!(archive.signature_bundle, TEST_BUNDLE);
    let bytes = serde_json::to_vec(&archive).unwrap();
    let replay: GoldenMeasurementsMaterials = serde_json::from_slice(&bytes).unwrap();
    let fixed = GoldenMeasurementsCatalog::from_verified(
        &replay.catalog_json,
        &replay.signature_bundle,
        replay.compose_files,
        PRODUCTION_CERTIFICATE_IDENTITY,
    )
    .unwrap();
    let replayed = verify_models(&models, &fixed).await.unwrap();
    assert_eq!(replayed.digest, result.digest);
    assert_eq!(replayed.models[1].compose_files, expected_digests());
}

#[tokio::test]
async fn fetching_compose_files_defers_revocation_and_image_checks() {
    let mut manager = manager();
    manager.actions = vec![compose_up("prod/mixed.yaml", MIXED)];
    let models = [managed_model(manager)];
    let mut doc = snapshot();
    for expected in ["image", "compose_file"] {
        let catalog = parse_snapshot(&doc)
            .unwrap()
            .fetch_compose_files(&gateway("ab"), &models, |_| async {
                Ok(bytes::Bytes::from_static(MIXED))
            })
            .await
            .unwrap();
        assert_eq!(
            verify_models(&models, &catalog).await.unwrap_err(),
            expected
        );
        doc["compose_files"][digest(MIXED)]["revoked_at"] = json!("2025-02-01T00:00:00Z");
    }
}

#[tokio::test]
async fn malformed_evidence_and_source_fail_before_download_or_custom_checks() {
    let mut invalid = gateway("ab");
    invalid.evidence.signer.signing_address.clear();
    let source = GoldenMeasurementsSource {
        url: Some("relative".into()),
        ..Default::default()
    };
    assert_eq!(
        reason(
            verify_golden_measurements(&invalid, &[model()], Some(&Reject))
                .await
                .unwrap_err()
        ),
        "invalid_evidence"
    );
    let failure = |result: Result<_, crate::InferenceError>| result.unwrap_err().code();
    assert_eq!(
        failure(fetch_golden_measurements_catalog(&invalid, &[model()], &source).await),
        "policy.golden_measurements"
    );
    assert_eq!(
        failure(fetch_golden_measurements_catalog(&gateway("ab"), &[], &source).await),
        "policy.model_attestation_required"
    );
    assert_eq!(
        failure(fetch_golden_measurements_catalog(&gateway("ab"), &[model()], &source).await),
        "api.invalid_input"
    );
}

#[tokio::test]
async fn all_active_files_are_validated_before_reading_the_first_one() {
    let mut invalid = manager();
    invalid.actions[1].file_sha256 = Some("00".repeat(32));
    let models = [managed_model(manager()), managed_model(invalid)];
    let catalog = GoldenMeasurementsCatalog::fixture();
    let error = verify_models(&models[1..], &catalog).await.unwrap_err();
    assert_eq!(error, "compose_file");
    let error = catalog
        .fetch_compose_files(&gateway("ab"), &models, |_| async {
            panic!("unexpected download")
        })
        .await
        .unwrap_err();
    assert_eq!(reason(error), "compose_file");
}

#[tokio::test]
async fn an_online_refresh_starts_empty_even_for_identical_catalog_bytes() {
    let v = DefaultGoldenMeasurementsVerifier::default();
    let loaded = v.queue_catalog(GoldenMeasurementsCatalog::fixture()).await;
    let first = v.get(false).await.unwrap().0;
    assert!(loaded.peek().is_some());
    first.indexed.lock().await.insert(
        digest(FIRST),
        ComposeEntry::Ready(index_compose(FIRST).unwrap()),
    );
    let cached = v.get(false).await.unwrap().0;
    assert_eq!(cached.indexed.lock().await.len(), 1);
    let forced = v.queue_catalog(GoldenMeasurementsCatalog::fixture()).await;
    let second = v.get(true).await.unwrap().0;
    assert!(forced.peek().is_some());
    assert_eq!(first.digest(), second.digest());
    assert!(second.indexed.lock().await.is_empty());
    assert_eq!(first.indexed.lock().await.len(), 1);
}

#[test]
fn numeric_vm_constraints_allow_equivalent_numbers_but_keep_boolean_and_string_types_distinct() {
    let mut m = model();
    for (count, expected) in [
        ("4.0", Ok(())),
        ("4.5", Err("shape")),
        ("\"4\"", Err("shape")),
        ("true", Err("shape")),
    ] {
        Arc::make_mut(&mut m.report).evidence.vm_config =
            Some(TDX_VM.replace("\"cpu_count\":4", &format!("\"cpu_count\":{count}")));
        assert_eq!(check_model(&m, &mut Decision::new()), expected, "{count}");
    }
}

#[tokio::test(start_paused = true)]
async fn failed_force_refresh_never_extends_the_cached_catalog_lifetime() {
    let verifier = DefaultGoldenMeasurementsVerifier::from_url(
        "https://example.org/catalog",
        Duration::from_secs(60),
    )
    .unwrap();
    let _initial = verifier
        .queue_catalog(GoldenMeasurementsCatalog::fixture())
        .await;
    verifier.get(false).await.unwrap();
    tokio::time::advance(Duration::from_secs(45)).await;
    let unavailable: Shared<CatalogDownload> = std::future::ready(Err(error("unavailable")))
        .boxed()
        .shared();
    verifier.state.lock().await.pending = unavailable.downgrade();
    assert_eq!(reason(verifier.get(true).await.unwrap_err()), "unavailable");
    let next = verifier
        .queue_catalog(GoldenMeasurementsCatalog::fixture())
        .await;
    assert!(verifier.get(false).await.unwrap().1);
    assert!(next.peek().is_none());
    tokio::time::advance(Duration::from_secs(15)).await;
    assert!(!verifier.get(false).await.unwrap().1);
    assert!(next.peek().is_some());
}

#[tokio::test]
async fn a_retriable_material_status_retries_download_but_a_bad_digest_never_does() {
    use wiremock::{matchers::path, Mock, MockServer, ResponseTemplate};
    let server = MockServer::start().await;
    Mock::given(path("/compose"))
        .respond_with(ResponseTemplate::new(503).insert_header("retry-after-ms", "0"))
        .with_priority(1)
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(path("/compose"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(SECOND))
        .expect(1)
        .mount(&server)
        .await;
    let downloaded = source::download(format!("{}/compose", server.uri()))
        .await
        .unwrap();
    let err = compose::verify_download(&digest(FIRST), &downloaded).unwrap_err();
    assert!(!refresh_inputs(&err).catalog);
    assert_eq!(reason(err), "compose_digest");
}
