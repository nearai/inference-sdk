//! Golden verification options, verifier adapters and per-instance catalog reuse.
mod catalog;
mod compose;
mod policy;
mod signed_catalog;
mod source;

pub use catalog::GoldenMeasurementsCatalog;
pub use source::{
    fetch_golden_measurements_catalog, GoldenMeasurementsMaterials, GoldenMeasurementsSource,
};

use crate::{ApiError, VerificationError, VerifiedGatewayAttestation, VerifiedModelAttestation};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use compose::ComposeSource;
use futures_util::{
    future::{BoxFuture, WeakShared},
    FutureExt,
};
use reqwest::Url;
use source::{catalog_url, fetch_catalog};
use std::time::Duration;
use tokio::{sync::Mutex, time::Instant};

const SCHEMA_VERSION: u32 = 1;
const PRODUCTION_CATALOG_URL: &str = "https://github.com/nearai/golden-measurements/releases/latest/download/golden-measurements.json";
const PRODUCTION_CERTIFICATE_IDENTITY: &str =
    "https://github.com/nearai/golden-measurements/.github/workflows/publish.yml@refs/heads/main";
const ISSUER: &str = "https://token.actions.githubusercontent.com";

fn error(reason: &'static str) -> VerificationError {
    VerificationError::GoldenMeasurements { reason }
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

/// Per-check directives forwarded through verifier wrappers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GoldenVerificationOptions {
    force_refresh: bool,
    is_retry: bool,
}

impl GoldenVerificationOptions {
    /// Request a fresh online catalog. A fixed catalog remains offline.
    pub const fn refresh() -> Self {
        Self {
            force_refresh: true,
            is_retry: false,
        }
    }

    pub(crate) const fn retry() -> Self {
        Self {
            force_refresh: false,
            is_retry: true,
        }
    }

    /// Whether the caller asked to bypass the current online catalog.
    pub const fn force_refresh(self) -> bool {
        self.force_refresh
    }

    /// True when deployment verification has already refreshed stale evidence.
    pub const fn is_retry(self) -> bool {
        self.is_retry
    }
}

/// Check the verified Gateway and a nonempty set of verified model attestations.
#[async_trait]
pub trait GoldenMeasurementsVerifier: Send + Sync {
    async fn verify(
        &self,
        gateway: &VerifiedGatewayAttestation,
        models: &[VerifiedModelAttestation],
    ) -> Result<GoldenMeasurementsResult, VerificationError>;

    /// Wrappers around cached verifiers should forward the options unchanged.
    async fn verify_with_options(
        &self,
        gateway: &VerifiedGatewayAttestation,
        models: &[VerifiedModelAttestation],
        _options: GoldenVerificationOptions,
    ) -> Result<GoldenMeasurementsResult, VerificationError> {
        self.verify(gateway, models).await
    }
}

fn require_evidence(
    gateway: &VerifiedGatewayAttestation,
    models: &[VerifiedModelAttestation],
) -> Result<(), VerificationError> {
    if models.is_empty() {
        return Err(crate::utils::errors::protocol(
            "policy.model_attestation_required",
            "Golden Measurements requires at least one verified model report",
        ));
    }
    if gateway.evidence.signer.signing_address.is_empty() {
        return Err(error("invalid_evidence"));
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
    verify_golden_measurements_with_options(
        gateway,
        models,
        verifier,
        GoldenVerificationOptions::default(),
    )
    .await
}

/// Verify against a fixed, reusable or default catalog with explicit refresh behavior.
pub async fn verify_golden_measurements_with_options(
    gateway: &VerifiedGatewayAttestation,
    models: &[VerifiedModelAttestation],
    verifier: Option<&dyn GoldenMeasurementsVerifier>,
    options: GoldenVerificationOptions,
) -> Result<GoldenMeasurementsResult, VerificationError> {
    require_evidence(gateway, models)?;
    match verifier {
        Some(verifier) => verifier.verify_with_options(gateway, models, options).await,
        None => {
            DefaultGoldenMeasurementsVerifier::default()
                .verify_with_options(gateway, models, options)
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
        self.match_reports(gateway, models, ComposeSource::Fixed)
            .await
    }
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
        self.verify_with_options(gateway, models, GoldenVerificationOptions::default())
            .await
    }

    async fn verify_with_options(
        &self,
        gateway: &VerifiedGatewayAttestation,
        models: &[VerifiedModelAttestation],
        options: GoldenVerificationOptions,
    ) -> Result<GoldenMeasurementsResult, VerificationError> {
        require_evidence(gateway, models)?;
        let (catalog, cached) = self.get(options.force_refresh()).await?;
        let source = match self.source {
            CatalogSource::Fixed(_) => ComposeSource::Fixed,
            CatalogSource::Online { .. } => ComposeSource::Online,
        };
        match catalog.match_reports(gateway, models, source).await {
            Err(e) if cached && !options.is_retry() && refresh_inputs(&e).catalog => {
                let (fresh, _) = self.get(true).await?;
                fresh
                    .match_reports(gateway, models, ComposeSource::Online)
                    .await
            }
            result => result,
        }
    }
}

#[derive(Default)]
pub(crate) struct RefreshInputs {
    catalog: bool,
    pub(crate) attestations: bool,
}

pub(crate) fn refresh_inputs(error: &VerificationError) -> RefreshInputs {
    let VerificationError::GoldenMeasurements { reason } = error else {
        return RefreshInputs::default();
    };
    match *reason {
        "keys" | "os_image" | "shape" | "image" | "compose_file" => RefreshInputs {
            catalog: true,
            attestations: true,
        },
        "instance_binding" | "missing_manager" | "invalid_evidence" => RefreshInputs {
            catalog: false,
            attestations: true,
        },
        _ => RefreshInputs::default(),
    }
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
}

#[cfg(test)]
pub(crate) mod tests;
