use super::{
    error, require_evidence, ComposeSource, GoldenMeasurementsCatalog, PRODUCTION_CATALOG_URL,
    PRODUCTION_CERTIFICATE_IDENTITY,
};
use crate::{transport::retry::fetch_material, InferenceError};
use crate::{
    utils::errors::input, ApiError, VerificationError, VerifiedGatewayAttestation,
    VerifiedModelAttestation,
};
use regex::Regex;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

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

/// Authenticate an online catalog, match every report and collect its offline inputs.
pub async fn fetch_golden_measurements_materials(
    gateway: &VerifiedGatewayAttestation,
    models: &[VerifiedModelAttestation],
    source: &GoldenMeasurementsSource,
) -> Result<GoldenMeasurementsMaterials, InferenceError> {
    require_evidence(gateway, models)?;
    let url = catalog_url(source.url.as_deref().unwrap_or(PRODUCTION_CATALOG_URL))?;
    let identity = source
        .certificate_identity
        .as_deref()
        .unwrap_or(PRODUCTION_CERTIFICATE_IDENTITY);
    let (catalog, mut archive) = fetch_catalog(url, identity.to_owned()).await?;
    catalog
        .match_reports(
            gateway,
            models,
            ComposeSource::Collect(&mut archive.compose_files),
        )
        .await?;
    Ok(archive)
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

async fn production_release() -> Result<Url, VerificationError> {
    let request = reqwest::Client::builder()
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| error("unavailable"))?
        .head("https://github.com/nearai/golden-measurements/releases/latest");
    let response = fetch_material(request, None)
        .await
        .map_err(|_| error("unavailable"))?;
    let location = response
        .headers
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| error("unavailable"))?;
    release_catalog_url(response.status.as_u16(), location)
}

pub(super) fn release_catalog_url(status: u16, location: &str) -> Result<Url, VerificationError> {
    static TAG: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^https://github\.com/nearai/golden-measurements/releases/tag/(prod-[0-9]{4}-[0-9]{2}-[0-9]{2}(?:\.[0-9]+)?)$").unwrap()
    });
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return Err(error("unavailable"));
    }
    let tag = TAG
        .captures(location)
        .and_then(|m| m.get(1))
        .ok_or_else(|| error("unavailable"))?
        .as_str();
    Url::parse(&PRODUCTION_CATALOG_URL.replace("/latest/download/", &format!("/download/{tag}/")))
        .map_err(|_| error("unavailable"))
}

pub(super) async fn fetch_catalog(
    url: Url,
    certificate_identity: String,
) -> Result<(GoldenMeasurementsCatalog, GoldenMeasurementsMaterials), VerificationError> {
    // Resolve "latest" once so the document and the signature come from the same release.
    let url = if url.as_str() == PRODUCTION_CATALOG_URL {
        production_release().await?
    } else {
        url
    };
    let mut bundle_url = url.clone();
    bundle_url.set_path(&format!("{}.sigstore.json", url.path()));
    let (catalog_json, signature_bundle) =
        futures_util::future::try_join(download(url), download(bundle_url)).await?;
    let signature_bundle =
        String::from_utf8(signature_bundle.into()).map_err(|_| error("signature"))?;
    let catalog = GoldenMeasurementsCatalog::from_signed_with_identity(
        &catalog_json,
        &signature_bundle,
        Vec::new(),
        &certificate_identity,
    )?;
    Ok((
        catalog,
        GoldenMeasurementsMaterials {
            catalog_json: catalog_json.into(),
            signature_bundle,
            compose_files: Vec::new(),
        },
    ))
}
