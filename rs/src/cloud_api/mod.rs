//! Cloud API connection and shared HTTP behavior for the lookup endpoints.
mod attestation;
mod metadata;
mod signature;

pub use attestation::*;
pub use metadata::*;
pub use signature::*;

use crate::{
    transport::retry::{Attempt, RetryDelay},
    utils::errors::{invalid_api_input, ApiError, ApiResource, ApiTransportReason},
    utils::sha256,
};
use reqwest::{
    header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION},
    Client, Url,
};
use x509_cert::{
    der::{Decode, Encode},
    Certificate,
};

/// Default production endpoint for [`crate::InferenceClient`] and [`crate::CloudApiOptions`].
pub const DEFAULT_NEAR_AI_CLOUD_BASE_URL: &str = "https://cloud-api.near.ai/v1";

/// Set this on model-attestation requests to reject aliases before dispatch.
pub const NO_ALIASING_HEADER: &str = "x-no-aliasing";

/// Connection settings shared by standalone Cloud API lookups.
#[derive(Clone)]
pub struct CloudApiOptions {
    pub api_key: Option<String>,
    pub base_url: String,
    pub headers: HeaderMap,
    pub max_retries: u32,
    /// A custom TLS-bound Gateway client must expose peer certificate information.
    pub http_client: Option<Client>,
}

impl Default for CloudApiOptions {
    fn default() -> Self {
        Self {
            api_key: None,
            base_url: DEFAULT_NEAR_AI_CLOUD_BASE_URL.to_owned(),
            headers: HeaderMap::new(),
            max_retries: 0,
            http_client: None,
        }
    }
}

impl CloudApiOptions {
    pub fn new(api_key: impl Into<Option<String>>) -> Self {
        Self {
            api_key: api_key.into(),
            ..Self::default()
        }
    }

    pub(crate) fn connect(&self) -> Result<CloudApiClient, ApiError> {
        let mut client = CloudApiClient::with_base_url(self.api_key.clone(), &self.base_url)?
            .with_headers(self.headers.clone())
            .with_retries(self.max_retries);
        if let Some(http) = &self.http_client {
            client = client.with_http_client(http.clone());
        }
        Ok(client)
    }
}

/// Client for retrieving attestation evidence and completion signatures from
/// NEAR AI Cloud.
///
/// The client owns its optional API key, base URL, and HTTP clients.
/// Gateway reports omit Authorization, api-key, and x-api-key headers.
/// Model reports through the Gateway use configured authentication.
#[derive(Clone)]
pub struct CloudApiClient {
    headers: HeaderMap,
    api_key: Option<String>,
    base_url: Url,
    client: Client,
    gateway_client: Client,
    max_retries: u32,
}

impl CloudApiClient {
    /// Create a client for the production Cloud API endpoint.
    pub fn new(api_key: impl Into<Option<String>>) -> Self {
        let base_url = parse_base_url(DEFAULT_NEAR_AI_CLOUD_BASE_URL)
            .expect("the SDK's default Cloud API URL is valid");
        Self::from_parts(api_key.into(), base_url)
    }

    /// Create a client for an absolute Cloud API base URL, such as a staging
    /// endpoint. The base URL may include a path prefix such as `/v1`.
    pub fn with_base_url(
        api_key: impl Into<Option<String>>,
        base_url: &str,
    ) -> Result<Self, ApiError> {
        let base_url = parse_base_url(base_url)?;
        Ok(Self::from_parts(api_key.into(), base_url))
    }

    fn from_parts(api_key: Option<String>, base_url: Url) -> Self {
        Self {
            api_key,
            base_url,
            headers: HeaderMap::new(),
            max_retries: 0,
            client: Client::builder()
                .retry(reqwest::retry::never())
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("valid client"),
            // A Gateway TLS binding must observe the Gateway's own peer, not
            // a system-configured HTTPS proxy. Other Cloud API requests keep
            // reqwest's normal proxy behavior.
            gateway_client: Client::builder()
                .retry(reqwest::retry::never())
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .tls_info(true)
                .build()
                .expect("the SDK's default HTTP client configuration is valid"),
        }
    }

    /// Use additional headers; Gateway reports omit authentication headers.
    pub fn with_headers(mut self, headers: HeaderMap) -> Self {
        self.headers = headers;
        self
    }

    /// Use this HTTP client for evidence and signatures. Use
    /// [`crate::create_pinned_tls_client`] to pin requests to verified TLS fingerprints.
    /// Custom clients need `tls_info(true)` when fetching TLS-bound attestations.
    pub fn with_http_client(mut self, client: Client) -> Self {
        self.client = client.clone();
        self.gateway_client = client;
        self
    }

    pub(crate) fn with_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }

    fn endpoint(&self, path: &str) -> Result<Url, ApiError> {
        self.base_url.join(path).map_err(|_| invalid_base_url())
    }
}

async fn get_cloud_api_response(
    client: &CloudApiClient,
    url: Url,
    resource: ApiResource,
    extra_header: Option<(&str, &str)>,
    capture_peer_spki_fingerprint: bool,
    authenticate: bool,
    signing_algo: Option<crate::SigningAlgo>,
) -> Result<CloudApiResponse, ApiError> {
    let headers = build_cloud_api_headers(client, authenticate, extra_header)?;
    let http_client = if capture_peer_spki_fingerprint {
        &client.gateway_client
    } else {
        &client.client
    };
    let mut index = 0;
    loop {
        let mut attempt = Attempt::default();
        let request = http_client.get(url.clone()).headers(headers.clone());
        let result = read_response(
            request,
            resource,
            capture_peer_spki_fingerprint,
            &mut attempt,
            signing_algo
                .and_then(crate::SigningAlgo::pq_profile)
                .is_some(),
        )
        .await;
        match attempt.delay {
            Some(delay) if index < client.max_retries => {
                delay.sleep(index).await;
                index += 1;
            }
            _ => return result,
        }
    }
}

async fn read_response(
    request: reqwest::RequestBuilder,
    resource: ApiResource,
    capture_peer: bool,
    attempt: &mut Attempt,
    bounded: bool,
) -> Result<CloudApiResponse, ApiError> {
    let response = request
        .send()
        .await
        .map_err(|error| attempt.transport(error, resource))?;
    let status = response.status();
    if !status.is_success() {
        let extra: &[u16] = if resource == ApiResource::CompletionSignature {
            &[425, 404]
        } else {
            &[425]
        };
        let retryable = attempt.http_status(status, response.headers(), extra);
        return Err(ApiError::HttpStatus {
            resource,
            retryable,
            status: status.as_u16(),
        });
    }
    let peer_spki_fingerprint = capture_peer
        .then(|| peer_spki_fingerprint(&response))
        .flatten();
    let mut retry_delay = RetryDelay::from_headers(response.headers());
    let mut response = response;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| {
        attempt.transport(err, resource);
        if attempt.delay.is_some() {
            attempt.delay = retry_delay.take();
        }
        ApiError::Transport {
            resource,
            reason: ApiTransportReason::ResponseBody,
        }
    })? {
        if bounded && bytes.len() + chunk.len() > 8 << 20 {
            return Err(ApiError::BodyTooLarge { resource });
        }
        bytes.extend_from_slice(&chunk);
    }
    let body = std::str::from_utf8(&bytes)
        .map_err(|_| ApiError::InvalidJson { resource })?
        .trim_start_matches('\u{feff}')
        .to_owned();
    Ok(CloudApiResponse {
        body,
        retry_delay,
        peer_spki_fingerprint,
    })
}

fn build_cloud_api_headers(
    client: &CloudApiClient,
    authenticate: bool,
    extra_header: Option<(&str, &str)>,
) -> Result<HeaderMap, ApiError> {
    let mut headers = client.headers.clone();
    if !authenticate {
        for name in ["authorization", "api-key", "x-api-key"] {
            headers.remove(name);
        }
    } else if let Some(api_key) = client.api_key.as_ref().filter(|key| !key.is_empty()) {
        let authorization = HeaderValue::from_str(&format!("Bearer {api_key}")).map_err(|_| {
            invalid_api_input(
                "api_key",
                "invalid_header_value",
                Some("an HTTP header value".to_owned()),
                None,
            )
        })?;
        headers.insert(AUTHORIZATION, authorization);
        headers.remove("api-key");
    }
    if let Some((name, value)) = extra_header {
        let name = HeaderName::from_bytes(name.as_bytes())
            .expect("the SDK only supplies static valid header names");
        let value =
            HeaderValue::from_str(value).expect("the SDK only supplies static valid header values");
        headers.insert(name, value);
    }
    Ok(headers)
}

fn peer_spki_fingerprint(response: &reqwest::Response) -> Option<String> {
    let certificate = response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()?
        .peer_certificate()?;
    let certificate = Certificate::from_der(certificate).ok()?;
    let spki = certificate
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .ok()?;
    Some(hex::encode(sha256(spki)))
}

pub(crate) struct CloudApiResponse {
    retry_delay: Option<RetryDelay>,
    pub body: String,
    pub peer_spki_fingerprint: Option<String>,
}

pub(crate) fn parse_base_url(value: &str) -> Result<Url, ApiError> {
    let mut url = Url::parse(value).map_err(|_| invalid_base_url())?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid_base_url());
    }
    if !url.path().ends_with('/') || url.path().ends_with("//") {
        let path = format!("{}/", url.path().trim_end_matches('/'));
        url.set_path(&path);
    }
    Ok(url)
}

fn invalid_base_url() -> ApiError {
    invalid_api_input(
        "base_url",
        "invalid_url",
        Some("an absolute HTTP(S) URL".to_owned()),
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_base_url_preserves_the_v1_path_when_resolving_an_endpoint() {
        let client = CloudApiClient::new("test-key".to_owned());

        assert_eq!(
            client.endpoint("attestation/report").unwrap().as_str(),
            "https://cloud-api.near.ai/v1/attestation/report",
        );
    }
}
