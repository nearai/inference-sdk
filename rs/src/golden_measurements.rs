use crate::{
    inference::input, ApiError, VerifiedAttestationEvidence, VerifiedGatewayAttestation,
    VerifiedModelAttestation,
};
use async_trait::async_trait;
use futures_util::{
    future::{BoxFuture, WeakShared},
    FutureExt,
};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, OnceCell};

use crate::{MeasuredDeployment, TdxBootMeasurements, VerificationError};
use chrono::{DateTime, Utc};
use regex::Regex;
use reqwest::Url;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sigstore_verify::{
    trust_root::{TrustedRoot, SIGSTORE_PRODUCTION_TRUSTED_ROOT},
    types::{Bundle, SignatureContent},
    VerificationPolicy, Verifier,
};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, LazyLock},
    time::SystemTime,
};

const SCHEMA_VERSION: u32 = 1;
const PRODUCTION_CATALOG_URL: &str = "https://github.com/nearai/golden-measurements/releases/latest/download/golden-measurements.json";
const PRODUCTION_CERTIFICATE_IDENTITY: &str =
    "https://github.com/nearai/golden-measurements/.github/workflows/publish.yml@refs/heads/main";
const ISSUER: &str = "https://token.actions.githubusercontent.com";

#[derive(Debug, Deserialize)]
struct Window {
    valid_from: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
}
struct Decision {
    now: DateTime<Utc>,
    revoked: Option<(DateTime<Utc>, &'static str)>,
}
impl Decision {
    fn new() -> Self {
        Self {
            now: SystemTime::now().into(),
            revoked: None,
        }
    }
    fn active(&mut self, window: &Window, reason: &'static str) -> bool {
        if let Some(end) = window.revoked_at {
            if self.revoked.is_none_or(|(previous, _)| end < previous) {
                self.revoked = Some((end, reason));
            }
            if self.now >= end {
                return false;
            }
        }
        window.valid_from <= self.now
    }
    fn finish(self, now: DateTime<Utc>) -> Result<(), VerificationError> {
        if let Some((end, reason)) = self.revoked {
            if now >= end {
                return Err(error(reason));
            }
        }
        Ok(())
    }
}
#[derive(Debug, Deserialize, PartialEq)]
#[serde(untagged, deny_unknown_fields)]
enum BootMeasurements {
    Tdx {
        mrtd: String,
        rtmr0: String,
        rtmr1: String,
        rtmr2: String,
    },
    Snp {
        measurement: String,
    },
}
#[derive(Debug, Deserialize)]
struct Shape {
    #[serde(flatten)]
    boot: BootMeasurements,
    vm_config: Option<HashMap<String, Value>>,
    valid_from: Option<DateTime<Utc>>,
}
impl Shape {
    fn matches(&self, vm: &Value, boot: &BootMeasurements, now: DateTime<Utc>) -> bool {
        let Some(cfg) = self.vm_config.as_ref() else {
            return false;
        };
        self.valid_from.is_none_or(|start| start <= now)
            && &self.boot == boot
            && ["vcpus", "memory_bytes", "qemu", "gpus"]
                .iter()
                .all(|k| cfg.contains_key(*k))
            && cfg.iter().all(|(k, v)| {
                let key = match k.as_str() {
                    "vcpus" => "cpu_count",
                    "memory_bytes" => "memory_size",
                    "qemu" => "qemu_version",
                    "gpus" => "num_gpus",
                    "nvswitches" => "num_nvswitches",
                    name => name,
                };
                vm.get(key) == Some(v)
            })
    }
}
#[derive(Debug, Deserialize)]
struct Os {
    #[serde(flatten)]
    window: Window,
    kind: String,
    shapes: Vec<Shape>,
}
#[derive(Debug, Deserialize)]
struct Keys {
    app_ids: HashMap<String, String>,
    accepted_mr_kms: Vec<String>,
}
#[derive(Debug, Deserialize)]
struct App {
    #[serde(flatten)]
    window: Window,
    kind: String,
    platforms: Vec<String>,
    kms_root: String,
}
#[derive(Debug, Deserialize)]
struct KmsRoot {
    #[serde(flatten)]
    window: Window,
    accepted_mr_kms: Vec<String>,
}
#[derive(Debug, Deserialize)]
struct Signing {
    certificate_identity: String,
    oidc_issuer: String,
}
#[derive(Debug, Deserialize)]
struct Snapshot {
    published_at: DateTime<Utc>,
    compose_files: HashMap<String, ComposeFile>,
    environment: String,
    signing: Signing,
    keys: Keys,
    os_images: HashMap<String, Os>,
    images: HashMap<String, HashMap<String, Window>>,
    apps: Option<HashMap<String, App>>,
    kms_roots: Option<HashMap<String, KmsRoot>>,
}

fn error(reason: &'static str) -> VerificationError {
    VerificationError::GoldenMeasurements { reason }
}

/// A verified production snapshot, cheaply cloned across Gateway and model policies.
#[derive(Clone, Debug)]
pub struct GoldenMeasurementsCatalog {
    snapshot: Arc<Snapshot>,
    digest: Arc<str>,
    files: Arc<HashMap<String, Vec<u8>>>,
}

impl GoldenMeasurementsCatalog {
    /// Verify the release and index the supplied Compose files by their original SHA-256.
    pub fn from_signed(
        catalog_json: &[u8],
        signature_bundle: &str,
        compose_files: Vec<Vec<u8>>,
    ) -> Result<Self, VerificationError> {
        Self::from_signed_with_identity(
            catalog_json,
            signature_bundle,
            compose_files,
            PRODUCTION_CERTIFICATE_IDENTITY,
        )
    }

    /// Require this exact certificate identity in both the signature and the catalog.
    pub fn from_signed_with_identity(
        catalog_json: &[u8],
        signature_bundle: &str,
        compose_files: Vec<Vec<u8>>,
        certificate_identity: &str,
    ) -> Result<Self, VerificationError> {
        let root = TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT)
            .map_err(|_| error("signature"))?;
        let bundle = Bundle::from_json(signature_bundle).map_err(|_| error("signature"))?;
        if matches!(&bundle.content, SignatureContent::DsseEnvelope(_)) {
            return Err(error("signature"));
        }
        let result = Verifier::new(&root)
            .verify(catalog_json, &bundle, &VerificationPolicy::default())
            .map_err(|_| error("signature"))?;
        if result.identity.as_deref() != Some(certificate_identity)
            || result.issuer.as_deref() != Some(ISSUER)
        {
            return Err(error("signature"));
        }
        Self::from_verified(catalog_json, compose_files, certificate_identity)
    }

    fn from_verified(
        catalog_json: &[u8],
        compose_files: Vec<Vec<u8>>,
        certificate_identity: &str,
    ) -> Result<Self, VerificationError> {
        #[derive(Deserialize)]
        struct Header {
            schema_version: u32,
        }
        let Header { schema_version } =
            serde_json::from_slice(catalog_json).map_err(|_| error("snapshot"))?;
        if schema_version == 0 {
            return Err(error("snapshot"));
        }
        if schema_version != SCHEMA_VERSION {
            return Err(VerificationError::UnsupportedGoldenSchemaVersion {
                actual: schema_version,
                supported: &[SCHEMA_VERSION],
            });
        }
        let s: Snapshot = serde_json::from_slice(catalog_json).map_err(|_| error("snapshot"))?;
        if s.environment != "prod"
            || s.signing.certificate_identity != certificate_identity
            || s.signing.oidc_issuer != ISSUER
            || (s.apps.is_some() && s.kms_roots.is_none())
        {
            return Err(error("snapshot"));
        }
        Ok(Self::new(s, catalog_json, compose_files))
    }

    fn new(s: Snapshot, catalog_json: &[u8], compose_files: Vec<Vec<u8>>) -> Self {
        let files = compose_files
            .into_iter()
            .map(|bytes| (hex::encode(Sha256::digest(&bytes)), bytes))
            .collect();
        Self {
            snapshot: Arc::new(s),
            digest: hex::encode(Sha256::digest(catalog_json)).into(),
            files: Arc::new(files),
        }
    }

    /// SHA-256 of the original signed bytes, in lowercase hex.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    fn check(
        &self,
        decision: &mut Decision,
        kind: &str,
        boot: Option<&TdxBootMeasurements>,
        d: &MeasuredDeployment,
        config: Option<&str>,
    ) -> Result<(), VerificationError> {
        let s = &self.snapshot;
        let m = &d.runtime_measurements;
        let now = decision.now;
        let tdx = m.snp_launch_measurement.is_none();
        let accepted = match &s.apps {
            // Catalogs published before the app table list one app ID per role.
            None => {
                if m.app_id.is_none() || m.app_id.as_ref() != s.keys.app_ids.get(kind) {
                    return Err(error("keys"));
                }
                &s.keys.accepted_mr_kms
            }
            // An app counts only for its role, on its platforms and with its KMS root.
            Some(apps) => {
                let platform = if tdx { "tdx" } else { "snp" };
                let app = m
                    .app_id
                    .as_ref()
                    .and_then(|id| apps.get(id))
                    .filter(|app| decision.active(&app.window, "keys"))
                    .filter(|app| app.kind == kind && app.platforms.iter().any(|p| p == platform))
                    .ok_or_else(|| error("keys"))?;
                let root = s
                    .kms_roots
                    .as_ref()
                    .and_then(|roots| roots.get(&app.kms_root))
                    .filter(|root| decision.active(&root.window, "keys"))
                    .ok_or_else(|| error("keys"))?;
                &root.accepted_mr_kms
            }
        };
        if tdx && !m.mr_kms.as_ref().is_some_and(|k| accepted.contains(k)) {
            return Err(error("keys"));
        }
        let mut vm: Value =
            serde_json::from_str(config.unwrap_or_default()).map_err(|_| error("shape"))?;
        let (hash, expected) = match (boot, m.snp_launch_measurement.as_deref()) {
            (Some(tdx), None) => (
                m.os_image_hash.as_deref(),
                BootMeasurements::Tdx {
                    mrtd: hex::encode(tdx.mr_td),
                    rtmr0: hex::encode(tdx.rt_mr0),
                    rtmr1: hex::encode(tdx.rt_mr1),
                    rtmr2: hex::encode(tdx.rt_mr2),
                },
            ),
            (None, Some(digest))
                if kind == "inference"
                    && digest.len() == 96
                    && digest.bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                // dstack encodes the SNP launch inputs as a JSON string inside vm_config.
                let mut inputs = vm["sev_snp_measurement"]
                    .as_str()
                    .and_then(|s| serde_json::from_str::<serde_json::Map<_, _>>(s).ok())
                    .unwrap_or_default();
                let fields = vm.as_object_mut().ok_or_else(|| error("shape"))?;
                for key in ["vcpu_type", "guest_features"] {
                    fields.remove(key);
                    if let Some(value) = inputs.remove(key) {
                        fields.insert(key.into(), value);
                    }
                }
                // The reported hash selects a catalog entry. Only the signed launch digest proves a match.
                (
                    vm["os_image_hash"].as_str(),
                    BootMeasurements::Snp {
                        measurement: digest.to_owned(),
                    },
                )
            }
            _ => return Err(error("shape")),
        };
        let os = hash
            .and_then(|h| s.os_images.get(h))
            .filter(|os| os.kind == kind && decision.active(&os.window, "os_image"))
            .ok_or_else(|| error("os_image"))?;
        if !os.shapes.iter().any(|sh| sh.matches(&vm, &expected, now)) {
            return Err(error("shape"));
        }
        let app: Value = serde_json::from_str(&d.app_compose).map_err(|_| error("image"))?;
        let text = app["docker_compose_file"]
            .as_str()
            .ok_or_else(|| error("image"))?;
        let has_manager = visit_compose_images(text, false, |name, digest| {
            self.check_image(decision, name, digest)
        })?;
        if kind == "inference" && has_manager && d.compose_manager.is_none() {
            return Err(error("missing_manager"));
        }
        Ok(())
    }

    fn check_image(
        &self,
        decision: &mut Decision,
        name: &str,
        digest: &str,
    ) -> Result<(), VerificationError> {
        let window = self
            .snapshot
            .images
            .get(name)
            .and_then(|entries| entries.get(digest));
        if window.is_some_and(|w| decision.active(w, "image")) {
            Ok(())
        } else {
            Err(error("image"))
        }
    }
}

type ImageRefs = HashSet<(String, String)>;
static COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(^|[ \t\r\n])#[^\r\n]*").unwrap());

/// Visits all image references and reports whether a service runs Compose Manager.
fn visit_compose_images(
    text: &str,
    managed: bool,
    mut visit: impl FnMut(&str, &str) -> Result<(), VerificationError>,
) -> Result<bool, VerificationError> {
    let mut compose: yaml_serde::Value = yaml_serde::from_str(text).map_err(|_| error("image"))?;
    compose.apply_merge().map_err(|_| error("image"))?;
    static PINNED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)^(?:\$\{[a-z_][a-z0-9_]*:?-)?[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}\}?$",
        )
        .unwrap()
    });
    let mut has_manager = false;
    let mut check_image = |service: &yaml_serde::Value| {
        if let Some(image) = service.get("image") {
            let image = image.as_str().ok_or_else(|| error("image"))?;
            if managed
                && service.get("build").is_some_and(|v| !v.is_null())
                && service["pull_policy"].as_str() == Some("build")
                && !image.contains('@')
            {
                return Ok(());
            }
            if !PINNED.is_match(image) {
                return Err(error("image"));
            }
            visit_images(image, false, |name, digest| {
                has_manager |= matches!(
                    name,
                    "nearaidev/compose-manager" | "nearaidev/compose-manager-launcher"
                );
                visit(name, digest)
            })?;
        }
        Ok(())
    };
    if let Some(services) = compose.get("services") {
        for service in services
            .as_mapping()
            .ok_or_else(|| error("image"))?
            .values()
        {
            check_image(service)?;
        }
    } else {
        check_image(&compose)?;
    }
    if managed {
        visit_images(&COMMENT.replace_all(text, " "), true, visit)?;
    } else {
        visit_images(text, false, visit)?;
    }
    Ok(has_manager)
}

fn visit_images(
    text: &str,
    managed: bool,
    mut visit: impl FnMut(&str, &str) -> Result<(), VerificationError>,
) -> Result<(), VerificationError> {
    let text = text.to_ascii_lowercase();
    static IMAGE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?:\$\{[a-z_][a-z0-9_]*:?-)?([a-z0-9][a-z0-9._:/-]*)@(sha256:[0-9a-f]{64})\b")
            .unwrap()
    });
    static HUB: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:index\.|registry-1\.)?docker\.io/(?:library/)?").unwrap()
    });
    let mut count = 0;
    for caps in IMAGE.captures_iter(&text) {
        let name = HUB.replace(&caps[1], "");
        let name = name
            .rsplit_once(':')
            .filter(|(_, tag)| !tag.contains('/'))
            .map_or(name.as_ref(), |(n, _)| n);
        visit(name, &caps[2])?;
        count += 1;
    }
    let markers = if managed {
        static DIGEST: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"@sha256:[0-9a-f]{64}").unwrap());
        DIGEST.find_iter(&text).count()
    } else {
        text.matches("@sha256:").count()
    };
    if (!managed && count == 0) || count != markers {
        return Err(error("image"));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct ComposeFile {
    #[serde(flatten)]
    window: Window,
    repo: String,
    path: String,
    commit: String,
}

impl ComposeFile {
    fn download_url(&self) -> Result<String, VerificationError> {
        static REPO: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^https://github\.com/([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)$").unwrap()
        });
        let captures = REPO
            .captures(&self.repo)
            .ok_or_else(|| error("compose_file"))?;
        let repo = &captures[1];
        if repo.split('/').any(|s| matches!(s, "." | ".."))
            || self.commit.len() != 40
            || !self
                .commit
                .bytes()
                .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
            || self.path.is_empty()
            || !self
                .path
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_/.".contains(&c))
            || self.path.split('/').any(|s| s == "..")
        {
            return Err(error("compose_file"));
        }
        Ok(format!(
            "https://raw.githubusercontent.com/{repo}/{}/{}",
            self.commit, self.path
        ))
    }
}

#[derive(Clone, Debug)]
enum CatalogSource {
    Online {
        url: Url,
        catalog_ttl: Duration,
        certificate_identity: String,
    },
    Fixed(GoldenMeasurementsCatalog),
}

/// Checks for one deployment.
#[derive(Clone, Debug)]
pub struct GoldenMeasurementsReport {
    pub boot: &'static str,
    pub mr_kms: &'static str,
    pub compose_manager: Option<&'static str>,
    pub compose_files: Vec<String>,
}

/// The catalog and deployments checked during verification.
#[derive(Clone, Debug)]
pub struct GoldenMeasurementsResult {
    pub schema_version: u32,
    pub digest: String,
    pub published_at: DateTime<Utc>,
    pub gateway: GoldenMeasurementsReport,
    pub models: Vec<GoldenMeasurementsReport>,
}

/// Check the verified Gateway and a nonempty set of verified model attestations.
#[async_trait]
pub trait GoldenMeasurementsVerifier: std::any::Any + Send + Sync {
    async fn verify(
        &self,
        gateway: &VerifiedGatewayAttestation,
        models: &[VerifiedModelAttestation],
    ) -> Result<GoldenMeasurementsResult, VerificationError>;
}

impl dyn GoldenMeasurementsVerifier {
    pub(crate) fn into_client_verifier(self: Arc<Self>) -> Arc<Self> {
        match (self.as_ref() as &dyn std::any::Any).downcast_ref::<GoldenMeasurementsCatalog>() {
            Some(catalog) => Arc::new(DefaultGoldenMeasurementsVerifier::from_catalog(
                catalog.clone(),
            )),
            None => self,
        }
    }

    // Only the built-in verifier can coordinate catalog and attestation refreshes.
    pub(crate) fn built_in(&self) -> Option<&DefaultGoldenMeasurementsVerifier> {
        (self as &dyn std::any::Any).downcast_ref()
    }
}

fn require_models(models: &[VerifiedModelAttestation]) -> Result<(), VerificationError> {
    if models.is_empty() {
        return Err(crate::errors::protocol(
            "policy.model_attestation_required",
            "Golden Measurements requires at least one verified model report",
        ));
    }
    Ok(())
}

/// Check the verified Gateway and every verified model. At least one model report is required.
/// `None` fetches the latest production catalog. Pass a [`GoldenMeasurementsCatalog`] for offline checks
/// or a custom [`GoldenMeasurementsVerifier`] to replace the built-in check.
pub async fn verify_golden_measurements(
    gateway: &VerifiedGatewayAttestation,
    models: &[VerifiedModelAttestation],
    verifier: Option<&dyn GoldenMeasurementsVerifier>,
) -> Result<GoldenMeasurementsResult, VerificationError> {
    require_models(models)?;
    match verifier {
        Some(verifier) => verifier.verify(gateway, models).await,
        None => {
            DefaultGoldenMeasurementsVerifier::default()
                .verify(gateway, models)
                .await
        }
    }
}

#[async_trait]
impl GoldenMeasurementsVerifier for GoldenMeasurementsCatalog {
    async fn verify(
        &self,
        gateway: &VerifiedGatewayAttestation,
        models: &[VerifiedModelAttestation],
    ) -> Result<GoldenMeasurementsResult, VerificationError> {
        DefaultGoldenMeasurementsVerifier::from_catalog(self.clone())
            .verify_attestations(gateway, models, self)
            .await
    }
}

async fn download(url: impl reqwest::IntoUrl) -> Result<bytes::Bytes, VerificationError> {
    let response = reqwest::Client::new()
        .get(url)
        .header("User-Agent", "nearai-inference-sdk")
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|_| error("unavailable"))?;
    response.bytes().await.map_err(|_| error("unavailable"))
}
async fn fetch_catalog(
    url: Url,
    certificate_identity: String,
) -> Result<GoldenMeasurementsCatalog, VerificationError> {
    let mut bundle_url = url.clone();
    bundle_url.set_path(&format!("{}.sigstore.json", url.path()));
    let (catalog_json, signature_bundle) =
        futures_util::future::try_join(download(url), download(bundle_url)).await?;
    GoldenMeasurementsCatalog::from_signed_with_identity(
        &catalog_json,
        std::str::from_utf8(&signature_bundle).map_err(|_| error("signature"))?,
        Vec::new(),
        &certificate_identity,
    )
}
type CatalogDownload = BoxFuture<'static, Result<GoldenMeasurementsCatalog, VerificationError>>;
#[derive(Default)]
struct CacheState {
    cached: Option<(Instant, GoldenMeasurementsCatalog)>,
    // The last waiter to cancel must also drop the unfinished download.
    pending: Option<WeakShared<CatalogDownload>>,
}
/// Reusable verifier with a per-instance cache for the signed catalog and Compose files.
pub struct DefaultGoldenMeasurementsVerifier {
    source: CatalogSource,
    state: Mutex<CacheState>,
    files: Mutex<HashMap<String, Arc<OnceCell<ImageRefs>>>>,
}
fn catalog_url(endpoint: &str) -> Result<Url, ApiError> {
    let invalid_url = || {
        input(
            "golden_measurements.url",
            "expected an absolute HTTP(S) URL without credentials",
        )
    };
    let mut url = Url::parse(endpoint).map_err(|_| invalid_url())?;
    if !matches!(url.scheme(), "http" | "https")
        || !endpoint.split_once("://").is_some_and(|(scheme, rest)| {
            scheme.eq_ignore_ascii_case(url.scheme()) && !rest.starts_with(['/', '\\'])
        })
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(invalid_url());
    }
    url.set_fragment(None);
    Ok(url)
}

impl Default for DefaultGoldenMeasurementsVerifier {
    fn default() -> Self {
        Self::from_url(PRODUCTION_CATALOG_URL, Duration::from_secs(3600))
            .expect("valid production catalog URL")
    }
}

#[async_trait]
impl GoldenMeasurementsVerifier for DefaultGoldenMeasurementsVerifier {
    async fn verify(
        &self,
        gateway: &VerifiedGatewayAttestation,
        models: &[VerifiedModelAttestation],
    ) -> Result<GoldenMeasurementsResult, VerificationError> {
        require_models(models)?;
        let (catalog, cached) = self.get(false).await?;
        match self.verify_attestations(gateway, models, &catalog).await {
            Err(e) if cached && should_refresh(&e) => {
                let (fresh, _) = self.get(true).await?;
                self.verify_attestations(gateway, models, &fresh).await
            }
            result => result,
        }
    }
}

pub(crate) fn should_refresh(error: &VerificationError) -> bool {
    matches!(error, VerificationError::GoldenMeasurements { reason }
        if !matches!(*reason, "unavailable" | "missing_compose_file" | "compose_digest"))
}

impl DefaultGoldenMeasurementsVerifier {
    /// Download the signed catalog from this URL and cache the verified snapshot for `catalog_ttl`.
    pub fn from_url(url: impl AsRef<str>, catalog_ttl: Duration) -> Result<Self, ApiError> {
        Self::from_url_with_identity(url, catalog_ttl, PRODUCTION_CERTIFICATE_IDENTITY)
    }

    /// Require this exact workflow identity on every catalog download.
    pub fn from_url_with_identity(
        url: impl AsRef<str>,
        catalog_ttl: Duration,
        certificate_identity: impl Into<String>,
    ) -> Result<Self, ApiError> {
        Ok(Self::from_source(CatalogSource::Online {
            url: catalog_url(url.as_ref())?,
            catalog_ttl,
            certificate_identity: certificate_identity.into(),
        }))
    }

    /// Verify against a fixed snapshot and its supplied Compose files without downloading anything.
    pub fn from_catalog(catalog: GoldenMeasurementsCatalog) -> Self {
        Self::from_source(CatalogSource::Fixed(catalog))
    }

    fn from_source(source: CatalogSource) -> Self {
        Self {
            source,
            state: Mutex::default(),
            files: Mutex::default(),
        }
    }
    pub(crate) async fn get(
        &self,
        force: bool,
    ) -> Result<(GoldenMeasurementsCatalog, bool), VerificationError> {
        let (url, catalog_ttl, certificate_identity) = match &self.source {
            CatalogSource::Fixed(catalog) => return Ok((catalog.clone(), false)),
            CatalogSource::Online {
                url,
                catalog_ttl,
                certificate_identity,
            } => (url, *catalog_ttl, certificate_identity),
        };
        let pending = {
            let mut state = self.state.lock().await;
            if !force {
                if let Some((_, g)) = state
                    .cached
                    .as_ref()
                    .filter(|(t, _)| t.elapsed() < catalog_ttl)
                {
                    return Ok((g.clone(), true));
                }
            }
            if let Some(download) = state.pending.as_ref().and_then(WeakShared::upgrade) {
                download
            } else {
                let download = fetch_catalog(url.clone(), certificate_identity.clone())
                    .boxed()
                    .shared();
                state.pending = download.downgrade();
                download
            }
        };
        let result = pending.clone().await;
        let mut state = self.state.lock().await;
        if state
            .pending
            .as_ref()
            .and_then(WeakShared::upgrade)
            .is_some_and(|p| p.ptr_eq(&pending))
        {
            state.pending = None;
            if !catalog_ttl.is_zero() {
                if let Ok(g) = &result {
                    state.cached = Some((Instant::now(), g.clone()));
                }
            }
        }
        result.map(|g| (g, false))
    }
    async fn check_compose(
        &self,
        catalog: &GoldenMeasurementsCatalog,
        decision: &mut Decision,
        digest: &str,
        file: &ComposeFile,
    ) -> Result<(), VerificationError> {
        let slot = self
            .files
            .lock()
            .await
            .entry(digest.into())
            .or_default()
            .clone();
        let refs = slot.get_or_try_init(|| self.compose(digest, file)).await?;
        for (name, digest) in refs {
            catalog.check_image(decision, name, digest)?;
        }
        Ok(())
    }

    async fn compose(
        &self,
        digest: &str,
        file: &ComposeFile,
    ) -> Result<ImageRefs, VerificationError> {
        let downloaded;
        let bytes: &[u8] = if let CatalogSource::Fixed(catalog) = &self.source {
            catalog
                .files
                .get(digest)
                .ok_or_else(|| error("missing_compose_file"))?
        } else {
            downloaded = download(file.download_url()?).await?;
            if hex::encode(Sha256::digest(&downloaded)) != digest {
                return Err(error("compose_digest"));
            }
            &downloaded
        };
        let text = std::str::from_utf8(bytes).map_err(|_| error("invalid_evidence"))?;
        let mut refs = ImageRefs::new();
        visit_compose_images(text, true, |name, digest| {
            refs.insert((name.to_owned(), digest.to_owned()));
            Ok(())
        })?;
        Ok(refs)
    }
    async fn report(
        &self,
        decision: &mut Decision,
        g: &GoldenMeasurementsCatalog,
        v: &VerifiedAttestationEvidence,
        config: Option<&str>,
        kind: &str,
    ) -> Result<GoldenMeasurementsReport, VerificationError> {
        g.check(
            decision,
            kind,
            v.boot_measurements.as_ref(),
            &v.deployment,
            config,
        )?;
        let mut result = GoldenMeasurementsReport {
            boot: "verified",
            mr_kms: if v
                .deployment
                .runtime_measurements
                .snp_launch_measurement
                .is_some()
            {
                "unavailable"
            } else {
                "verified"
            },
            compose_manager: None,
            compose_files: vec![],
        };
        let Some(manager) = &v.deployment.compose_manager else {
            return Ok(result);
        };
        if v.deployment
            .runtime_measurements
            .snp_launch_measurement
            .is_some()
        {
            return Err(error("unsupported_snp_manager"));
        }
        let id = v.deployment.runtime_measurements.instance_id.as_deref();
        if !id.is_some_and(|id| {
            id.len() == 40
                && id.bytes().all(|b| b.is_ascii_hexdigit())
                && manager
                    .runtime_measurements
                    .instance_id
                    .as_deref()
                    .is_some_and(|other| id.eq_ignore_ascii_case(other))
        }) {
            return Err(error("instance_binding"));
        }
        let mut current = HashMap::new();
        for a in &manager.actions {
            let when: DateTime<Utc> = a.timestamp.parse().map_err(|_| error("invalid_evidence"))?;
            match a.action.as_str() {
                "compose_manager_started" => visit_images(
                    a.image.as_deref().unwrap_or_default(),
                    false,
                    |name, digest| g.check_image(decision, name, digest),
                )?,
                "compose_up" | "compose_down" => {
                    let path = a.file.as_deref().ok_or_else(|| error("invalid_evidence"))?;
                    let existing = current.entry(path).or_insert((when, a));
                    if when >= existing.0 {
                        *existing = (when, a);
                    }
                }
                _ => {}
            }
        }
        for (path, (_, a)) in current {
            if a.action != "compose_up" {
                continue;
            }
            let hash = a
                .file_sha256
                .as_deref()
                .ok_or_else(|| error("compose_file"))?;
            let file = g
                .snapshot
                .compose_files
                .get(hash)
                .filter(|f| f.path == path && decision.active(&f.window, "compose_file"))
                .ok_or_else(|| error("compose_file"))?;
            self.check_compose(g, decision, hash, file).await?;
            result.compose_files.push(hash.into());
        }
        if result.compose_files.is_empty() {
            return Err(error("compose_file"));
        }
        result.compose_files.sort();
        result.compose_manager = Some("verified");
        Ok(result)
    }
    pub(crate) async fn verify_attestations(
        &self,
        gateway: &VerifiedGatewayAttestation,
        models: &[VerifiedModelAttestation],
        g: &GoldenMeasurementsCatalog,
    ) -> Result<GoldenMeasurementsResult, VerificationError> {
        require_models(models)?;
        let mut decision = Decision::new();
        let gateway = self
            .report(
                &mut decision,
                g,
                &gateway.evidence,
                gateway.report.evidence.vm_config.as_deref(),
                "cloud_api",
            )
            .await?;
        let mut reports = Vec::with_capacity(models.len());
        for m in models {
            reports.push(
                self.report(
                    &mut decision,
                    g,
                    &m.evidence,
                    m.report.evidence.vm_config.as_deref(),
                    "inference",
                )
                .await?,
            );
        }
        decision.finish(SystemTime::now().into())?;
        Ok(GoldenMeasurementsResult {
            schema_version: SCHEMA_VERSION,
            digest: g.digest().to_owned(),
            published_at: g.snapshot.published_at,
            gateway,
            models: reports,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        AttestationEventLog, AttestationEvidence, ComposeManagerAction, DeploymentProvenanceStatus,
        GatewayAttestation, GatewayTlsBinding, GpuEvidenceStatus, ModelAttestation,
        RuntimeMeasurements, SigningAlgo, SigningIdentity, TcbStatus,
        VerifiedComposeManagerAttestation,
    };
    use futures_util::future::Shared;
    use serde_json::json;

    const FIRST: &[u8] = include_bytes!("../../test-fixtures/golden-managed-build.yaml");
    const SECOND: &[u8] = b"services: {}\r\n";
    const MIXED: &[u8] = include_bytes!("../../test-fixtures/golden-mixed-images.yaml");
    const TDX_VM: &str =
        r#"{"cpu_count":4,"memory_size":8589934592,"qemu_version":"9","num_gpus":1}"#;
    const SNP_VM: &str = include_str!("../../test-fixtures/golden-snp-vm.json");

    impl GoldenMeasurementsCatalog {
        pub(crate) fn fixture() -> Self {
            Self::fixture_with_files(Vec::new())
        }

        fn fixture_with_files(files: Vec<Vec<u8>>) -> Self {
            let bytes = include_bytes!("../../test-fixtures/golden-boot.json");
            Self::from_verified(bytes, files, PRODUCTION_CERTIFICATE_IDENTITY).unwrap()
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
                deployment_provenance: DeploymentProvenanceStatus::NotChecked,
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

    pub(crate) struct Reject;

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

    fn fixture_with_tables(tables: &Value) -> Result<GoldenMeasurementsCatalog, &'static str> {
        let mut doc: Value =
            serde_json::from_str(include_str!("../../test-fixtures/golden-boot.json")).unwrap();
        for name in ["apps", "kms_roots"] {
            if let Some(table) = tables.get(name) {
                doc[name] = table.clone();
            }
        }
        let bytes = doc.to_string().into_bytes();
        GoldenMeasurementsCatalog::from_verified(&bytes, vec![], PRODUCTION_CERTIFICATE_IDENTITY)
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
        let newer = br#"{"schema_version":2,"published_at":{}}"#;
        let parse = |doc: &[u8]| {
            GoldenMeasurementsCatalog::from_verified(doc, vec![], PRODUCTION_CERTIFICATE_IDENTITY)
                .unwrap_err()
        };
        let err = parse(newer);
        assert_eq!(err.code(), "policy.golden_measurements");
        assert!(matches!(
            err,
            VerificationError::UnsupportedGoldenSchemaVersion {
                actual: 2,
                supported: &[1]
            }
        ));
        for doc in [
            r#"{}"#,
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
        let doc = include_str!("../../test-fixtures/golden-boot.json")
            .replace(PRODUCTION_CERTIFICATE_IDENTITY, other);
        let parse =
            |identity| GoldenMeasurementsCatalog::from_verified(doc.as_bytes(), vec![], identity);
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
        for url in [
            "",
            "relative.json",
            "file:///catalog",
            "https:///catalog",
            "https://user:password@localhost/catalog",
        ] {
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
        let cache =
            DefaultGoldenMeasurementsVerifier::from_url(server.uri(), Duration::ZERO).unwrap();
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
        let url = format!("{}/a%20b/catalog?{query}#ignored", server.uri());
        let cache =
            DefaultGoldenMeasurementsVerifier::from_url(url, Duration::from_secs(60)).unwrap();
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
            "../../test-fixtures/golden-boot-services.json"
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
    fn app_table_binds_app_ids_to_role_platform_and_kms_root() {
        #[derive(Deserialize)]
        struct Case {
            name: String,
            kind: String,
            platform: String,
            app_id: Option<String>,
            mr_kms: Option<String>,
            at: DateTime<Utc>,
            reason: Option<String>,
        }
        let mut tables: Value =
            serde_json::from_str(include_str!("../../test-fixtures/golden-apps.json")).unwrap();
        let cases: Vec<Case> = serde_json::from_value(tables["cases"].take()).unwrap();
        let catalog = fixture_with_tables(&tables).unwrap();
        for case in cases {
            let mut report = if case.platform == "snp" {
                snp_model()
            } else {
                model()
            };
            let runtime = &mut report.evidence.deployment.runtime_measurements;
            if case.kind == "cloud_api" {
                runtime.os_image_hash = Some("66".repeat(32));
            }
            runtime.app_id = case.app_id;
            runtime.mr_kms = case.mr_kms;
            let mut decision = Decision {
                now: case.at,
                revoked: None,
            };
            let result = catalog
                .check(
                    &mut decision,
                    &case.kind,
                    report.evidence.boot_measurements.as_ref(),
                    &report.evidence.deployment,
                    report.report.evidence.vm_config.as_deref(),
                )
                .map_err(reason);
            assert_eq!(result.err(), case.reason.as_deref(), "{}", case.name);
        }
    }

    #[test]
    fn app_table_requires_kms_roots() {
        for tables in [
            json!({"apps": {}}),
            json!({"apps": [], "kms_roots": {}}),
            json!({"apps": {}, "kms_roots": []}),
        ] {
            assert_eq!(fixture_with_tables(&tables).err(), Some("snapshot"));
        }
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
        let err = verify_models(&[snp], &GoldenMeasurementsCatalog::fixture())
            .await
            .unwrap_err();
        assert_eq!(err, "unsupported_snp_manager");
    }

    #[test]
    fn compose_url_uses_the_signed_github_repository() {
        let cases: Vec<Value> = serde_json::from_str(include_str!(
            "../../test-fixtures/golden-compose-repos.json"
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
            serde_json::from_str(include_str!("../../test-fixtures/golden-compose.json")).unwrap();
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
        let cache = DefaultGoldenMeasurementsVerifier::from_catalog(
            GoldenMeasurementsCatalog::fixture_with_files(vec![raw]),
        );
        let catalog = GoldenMeasurementsCatalog::fixture();
        let until = "2025-02-01T00:00:00Z".parse::<DateTime<Utc>>().unwrap();
        let mut decision = Decision {
            now: until - Duration::from_secs(1),
            revoked: None,
        };
        cache
            .check_compose(&catalog, &mut decision, &hash, &file)
            .await
            .unwrap();
        let mut changed = GoldenMeasurementsCatalog::fixture();
        Arc::get_mut(&mut changed.snapshot).unwrap().images.clear();
        assert!(cache
            .check_compose(&changed, &mut decision, &hash, &file)
            .await
            .is_err());
        decision.now = until;
        assert!(cache
            .check_compose(&catalog, &mut decision, &hash, &file)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn offline_compose_files_are_selected_by_content_and_reported_in_digest_order() {
        let models = [model(), managed_model(manager())];
        let catalog = offline_catalog();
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

    #[tokio::test]
    async fn only_active_compose_files_count() {
        let mut manager = manager();
        let mut down = manager.actions[0].clone();
        down.action = "compose_down".into();
        down.timestamp = "2025-01-31T00:00:01Z".into();
        manager.actions.insert(1, down);
        let catalog = GoldenMeasurementsCatalog::fixture_with_files(vec![SECOND.to_vec()]);
        let result = verify_models(&[managed_model(manager.clone())], &catalog)
            .await
            .unwrap();
        assert_eq!(result.models[0].compose_files, [digest(SECOND)]);

        manager.actions.pop();
        let catalog = GoldenMeasurementsCatalog::fixture_with_files(vec![FIRST.to_vec()]);
        let err = verify_models(&[managed_model(manager)], &catalog)
            .await
            .unwrap_err();
        assert_eq!(err, "compose_file");
    }

    #[test]
    fn managed_compose_checks_pull_policy_and_image_digests() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../test-fixtures/golden-managed-pull.json"))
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
            assert!(!should_refresh(&error));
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
    async fn reports_kms_coverage_for_intel_and_amd() {
        let cache =
            DefaultGoldenMeasurementsVerifier::from_catalog(GoldenMeasurementsCatalog::fixture());
        let result = cache
            .verify(&gateway("ab"), &[model(), snp_model()])
            .await
            .unwrap();
        assert_eq!(result.gateway.mr_kms, "verified");
        assert_eq!(result.models[0].mr_kms, "verified");
        assert_eq!(result.models[1].mr_kms, "unavailable");
    }
}
