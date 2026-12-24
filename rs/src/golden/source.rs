use super::{
    error, require_evidence, GoldenMeasurementsCatalog, PRODUCTION_CATALOG_URL,
    PRODUCTION_CERTIFICATE_IDENTITY,
};
use crate::{transport::retry::fetch_material, InferenceError};
use crate::{
    utils::errors::input, ApiError, VerificationError, VerifiedGatewayAttestation,
    VerifiedModelAttestation,
};
use reqwest::Url;
use serde::{Deserialize, Serialize};

/// Optional location and trusted publisher for online collection.
/// Overriding the location alone retains the production signing identity.
#[derive(Clone, Debug, Default)]
pub struct GoldenMeasurementsSource {
    pub url: Option<String>,
    pub certificate_identity: Option<String>,
}

/// Original signed data and the exact Compose files selected by the reports.
/// Supply the expected signing identity independently when replaying these files.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GoldenMeasurementsMaterials {
    pub catalog_json: Vec<u8>,
    pub signature_bundle: String,
    pub compose_files: Vec<Vec<u8>>,
}

/// Authenticate a catalog and download the Compose files selected by the reports.
/// Call [`crate::verify_golden_measurements`] with this catalog to check the deployments offline.
pub async fn fetch_golden_measurements_catalog(
    gateway: &VerifiedGatewayAttestation,
    models: &[VerifiedModelAttestation],
    source: &GoldenMeasurementsSource,
) -> Result<GoldenMeasurementsCatalog, InferenceError> {
    require_evidence(gateway, models)?;
    let url = catalog_url(source.url.as_deref().unwrap_or(PRODUCTION_CATALOG_URL))?;
    let identity = source
        .certificate_identity
        .as_deref()
        .unwrap_or(PRODUCTION_CERTIFICATE_IDENTITY);
    let catalog = fetch_catalog(url, identity.to_owned()).await?;
    Ok(catalog
        .fetch_compose_files(gateway, models, download)
        .await?)
}

pub(super) fn catalog_url(endpoint: &str) -> Result<Url, ApiError> {
    let invalid_url = || {
        input(
            "golden_measurements.url",
            "expected an absolute HTTP(S) URL without credentials or a fragment",
        )
    };
    let url = Url::parse(endpoint).map_err(|_| invalid_url())?;
    let authority = endpoint
        .split_once("://")
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case(url.scheme()))
        .and_then(|(_, rest)| rest.split(['/', '?', '#']).next())
        .ok_or_else(invalid_url)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || authority.is_empty()
        || authority.contains('@')
        || endpoint
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '#' | '\\' | '\u{feff}'))
        || endpoint.split('%').skip(1).any(|part| {
            !part
                .as_bytes()
                .get(..2)
                .is_some_and(|b| b.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return Err(invalid_url());
    }
    Ok(url)
}

pub(super) async fn download(
    url: impl reqwest::IntoUrl,
) -> Result<bytes::Bytes, VerificationError> {
    let request = reqwest::Client::builder()
        .retry(reqwest::retry::never())
        .build()
        .map_err(|_| error("unavailable"))?
        .get(url)
        .header("User-Agent", "nearai-inference-sdk");
    let response = fetch_material(request, None)
        .await
        .map_err(|_| error("unavailable"))?;
    if response.status != reqwest::StatusCode::OK {
        return Err(error("unavailable"));
    }
    Ok(response.body)
}

pub(super) async fn fetch_catalog(
    url: Url,
    certificate_identity: String,
) -> Result<GoldenMeasurementsCatalog, VerificationError> {
    let mut bundle_url = url.clone();
    bundle_url.set_path(&format!("{}.sigstore.json", url.path()));
    let (catalog_json, signature_bundle) =
        futures_util::future::try_join(download(url), download(bundle_url)).await?;
    let signature_bundle =
        std::str::from_utf8(&signature_bundle).map_err(|_| error("signature"))?;
    GoldenMeasurementsCatalog::from_signed_with_identity(
        &catalog_json,
        signature_bundle,
        Vec::new(),
        &certificate_identity,
    )
}
