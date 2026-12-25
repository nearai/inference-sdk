use crate::errors::{ApiError, ApiResource, ApiTransportReason};
use crate::types::{
    AttestationEventLog, AttestationEvidence, CompletionSignature, CompletionSignatureKind,
    FetchedGatewayAttestation, FetchedModelAttestations, GatewayAttestation,
    GatewayAttestationFetchOptions, GatewayClientBinding, ModelAttestation, ModelClientBinding,
    ModelMetadata, SigningAlgo, SigningIdentity, VerifiedModelAttestation,
};
use crate::util::{decode_hex, generate_nonce, require_hex_length, sha256};
use reqwest::{
    header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION},
    Client, Url,
};
use serde::{de::Error as _, Deserialize, Deserializer};
use x509_cert::{
    der::{Decode, Encode},
    Certificate,
};

/// Default production endpoint used by [`AttestationClient::new`].
pub const DEFAULT_NEAR_AI_CLOUD_BASE_URL: &str = "https://cloud-api.near.ai/v1";

/// Set this on model-attestation requests to reject aliases before dispatch.
pub const NO_ALIASING_HEADER: &str = "x-no-aliasing";

/// Return whether NEAR model attestation reports are expected for a model.
pub fn supports_near_model_attestation(metadata: &ModelMetadata) -> bool {
    metadata.provider_type == "vllm" && metadata.attestation_supported
}

/// Client for retrieving attestation evidence and completion signatures from
/// NEAR AI Cloud.
///
/// The client owns its optional API key, base URL, and HTTP clients.
/// Gateway reports omit Authorization, api-key, and x-api-key headers.
/// Model reports through the Gateway use configured authentication.
#[derive(Clone)]
pub struct AttestationClient {
    headers: HeaderMap,
    api_key: Option<String>,
    base_url: Url,
    client: Client,
    gateway_client: Client,
}

impl AttestationClient {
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
            client: Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("valid client"),
            // A Gateway TLS binding must observe the Gateway's own peer, not
            // a system-configured HTTPS proxy. Other Cloud API requests keep
            // reqwest's normal proxy behavior.
            gateway_client: Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .tls_info(true)
                .build()
                .expect("the SDK's default HTTP client configuration is valid"),
        }
    }

    /// Set extra headers. Gateway reports omit authentication headers.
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

    pub(crate) async fn fetch_model_catalog(
        &self,
        params: crate::ModelCatalogParams,
    ) -> Result<crate::ModelCatalog, ApiError> {
        let mut url = self.endpoint("model/list")?;
        if let Some(limit) = params.limit {
            url.query_pairs_mut()
                .append_pair("limit", &limit.to_string());
        }
        if let Some(offset) = params.offset {
            url.query_pairs_mut()
                .append_pair("offset", &offset.to_string());
        }
        let body = self.fetch_models_body(url).await?;
        let page: crate::ModelCatalog = decode_model_response(&body, "model catalog")?;
        page.models.iter().try_for_each(validate_catalog_entry)?;
        Ok(page)
    }

    pub(crate) async fn fetch_model_list(&self) -> Result<crate::ModelList, ApiError> {
        let body = self.fetch_models_body(self.endpoint("models")?).await?;
        let list: crate::ModelList = decode_model_response(&body, "model list")?;
        if list.object != "list"
            || list
                .data
                .iter()
                .any(|model| model.object != "model" || model.id.is_empty())
        {
            return Err(ApiError::InvalidResponse {
                path: "model list".into(),
                expected: "a list of models".into(),
                actual: "invalid".into(),
            });
        }
        Ok(list)
    }

    async fn fetch_models_body(&self, url: Url) -> Result<String, ApiError> {
        let resource = ApiResource::ModelMetadata;
        let response = send_cloud_api_request(self, url, resource, false).await?;
        read_cloud_api_body(response, resource, None).await
    }

    async fn fetch_model_response(&self, model: &str) -> Result<String, ApiError> {
        if model.is_empty() || matches!(model, "." | "..") {
            return Err(invalid_api_input("model", "invalid_model", None, None));
        }
        let mut url = self.endpoint("model/")?;
        url.path_segments_mut()
            .map_err(|_| invalid_base_url())?
            .pop_if_empty()
            .push(model);
        self.fetch_models_body(url).await
    }

    pub(crate) async fn fetch_model_catalog_entry(
        &self,
        model: &str,
    ) -> Result<crate::ModelCatalogEntry, ApiError> {
        let body = self.fetch_model_response(model).await?;
        let entry = decode_model_response(&body, "model catalog entry")?;
        validate_catalog_entry(&entry)?;
        Ok(entry)
    }

    pub async fn fetch_model_metadata(
        &self,
        model: &str,
    ) -> Result<crate::ModelMetadata, ApiError> {
        let body = self.fetch_model_response(model).await?;
        #[derive(Deserialize)]
        struct MetadataResponse {
            metadata: crate::ModelMetadata,
        }
        let response: MetadataResponse =
            decode_wire_response(&body, ApiResource::ModelMetadata, "model metadata")?;
        Ok(response.metadata)
    }

    fn endpoint(&self, path: &str) -> Result<Url, ApiError> {
        self.base_url.join(path).map_err(|_| invalid_base_url())
    }
    /// Fetch model attestations for a canonical NEAR model ID.
    ///
    /// The result preserves Cloud API's `model_attestations` array and has a
    /// fresh nonce in its client binding. The optional signer fields only
    /// narrow the API response; local selection still matches the evidence
    /// signer.
    pub async fn fetch_model_attestations(
        &self,
        model: &str,
        signing_algo: Option<SigningAlgo>,
        signing_address: Option<&str>,
    ) -> Result<FetchedModelAttestations, ApiError> {
        self.fetch_model_attestations_in_mode(model, signing_algo, signing_address, false)
            .await
    }

    /// Fetch model evidence in the caller-selected key mode.
    pub async fn fetch_model_attestations_with_mode(
        &self,
        model: &str,
        signing_algo: Option<SigningAlgo>,
        signing_address: Option<&str>,
        key_mode: Option<crate::ModelKeyMode>,
    ) -> Result<FetchedModelAttestations, ApiError> {
        self.fetch_model_attestations_in_mode(
            model,
            signing_algo,
            signing_address,
            key_mode == Some(crate::ModelKeyMode::Ephemeral),
        )
        .await
    }

    pub(crate) async fn fetch_model_attestations_in_mode(
        &self,
        model: &str,
        signing_algo: Option<SigningAlgo>,
        signing_address: Option<&str>,
        ephemeral: bool,
    ) -> Result<FetchedModelAttestations, ApiError> {
        let ephemeral = ephemeral || signing_algo.and_then(SigningAlgo::pq_profile).is_some();
        let signing_algo = if ephemeral {
            Some(signing_algo.unwrap_or(SigningAlgo::Ed25519))
        } else {
            signing_algo
        };
        if let Some(signing_address) = signing_address {
            validate_input_signing_address(signing_address, signing_algo, "signing_address")?;
        }
        let nonce = generate_nonce();
        let mut url = self.endpoint("attestation/report")?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("model", model);
            query.append_pair("provider", "near");
            query.append_pair("nonce", &nonce);
            query.append_pair("include_tls_fingerprint", "false");
            if ephemeral {
                query.append_pair("key_mode", "ephemeral");
            }
            if let Some(signing_algo) = signing_algo {
                query.append_pair("signing_algo", &signing_algo.to_string());
            }
            if let Some(signing_address) = signing_address {
                query.append_pair("signing_address", signing_address);
            }
        }

        let resource = ApiResource::ModelAttestation;
        let response = send_cloud_api_request(self, url, resource, false).await?;
        let body = read_cloud_api_body(response, resource, signing_algo).await?;
        let attestations = if ephemeral {
            #[derive(Deserialize)]
            struct Envelope {
                #[serde(default)]
                model_attestations: Vec<serde_json::Value>,
            }
            let response: Envelope =
                decode_wire_response(&body, ApiResource::ModelAttestation, "model_attestations")?;

            let mut reports = Vec::new();
            let mut first_error = None;

            for (index, entry) in response.model_attestations.into_iter().enumerate() {
                let path = format!("model_attestations[{index}]");
                let raw = serde_json::to_string(&entry).expect("JSON value serializes");
                let decoded = decode_wire_response::<WireModelAttestation>(
                    &raw,
                    ApiResource::ModelAttestation,
                    &path,
                )
                .and_then(|report| map_model_attestation(report, &path));
                match decoded {
                    Ok(report) => reports.push(report),
                    Err(error) => {
                        first_error.get_or_insert(error);
                    }
                }
            }

            if reports.is_empty() {
                if let Some(error) = first_error {
                    return Err(error);
                }
            }
            reports
        } else {
            let response: WireModelAttestationResponse =
                decode_wire_response(&body, ApiResource::ModelAttestation, "model_attestations")?;
            response
                .model_attestations
                .into_iter()
                .enumerate()
                .map(|(index, attestation)| {
                    let path = format!("model_attestations[{index}]");

                    map_model_attestation(attestation, &path)
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        for attestation in attestations.iter().filter(|_| !ephemeral) {
            require_matching_api_nonce(
                &attestation.evidence.nonce,
                &nonce,
                ApiResource::ModelAttestation,
            )?;
        }
        Ok(FetchedModelAttestations {
            attestations,
            client_binding: ModelClientBinding {
                nonce,
                key_mode: ephemeral.then_some(crate::ModelKeyMode::Ephemeral),
                model_name: ephemeral.then(|| model.to_owned()),
                signing_algo: ephemeral.then_some(signing_algo.unwrap_or(SigningAlgo::Ed25519)),
            },
        })
    }

    /// Fetch standalone Gateway evidence using the requested options.
    ///
    /// When `include_spki_fingerprint` is enabled, the built-in Gateway client
    /// also records the TLS peer certificate for this exact HTTPS request.
    pub async fn fetch_gateway_attestation(
        &self,
        options: GatewayAttestationFetchOptions,
    ) -> Result<FetchedGatewayAttestation, ApiError> {
        let nonce = generate_nonce();
        let mut url = self.endpoint("attestation/report")?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("nonce", &nonce);
            if let Some(signing_algo) = options.signing_algo {
                query.append_pair("signing_algo", &signing_algo.to_string());
            }
            query.append_pair(
                "include_tls_fingerprint",
                if options.include_spki_fingerprint {
                    "true"
                } else {
                    "false"
                },
            );
        }

        let resource = ApiResource::GatewayAttestation;
        let response =
            send_cloud_api_request(self, url, resource, options.include_spki_fingerprint).await?;
        let spki_fingerprint = options
            .include_spki_fingerprint
            .then(|| peer_spki_fingerprint(&response))
            .flatten();
        let body = read_cloud_api_body(response, resource, None).await?;
        let response: WireGatewayAttestationResponse = decode_wire_response(
            &body,
            ApiResource::GatewayAttestation,
            "gateway_attestation",
        )?;
        let attestation =
            map_gateway_attestation(response.gateway_attestation, "gateway_attestation")?;
        match (
            options.include_spki_fingerprint,
            attestation.spki_fingerprint.is_some(),
        ) {
            (true, false) => {
                return Err(ApiError::InvalidResponse {
                    path: "gateway_attestation.tls_cert_fingerprint".to_owned(),
                    expected: "present".to_owned(),
                    actual: "missing".to_owned(),
                });
            }
            (false, true) => {
                return Err(ApiError::InvalidResponse {
                    path: "gateway_attestation.tls_cert_fingerprint".to_owned(),
                    expected: "missing".to_owned(),
                    actual: "present".to_owned(),
                });
            }
            _ => {}
        }
        require_matching_api_nonce(
            &attestation.evidence.nonce,
            &nonce,
            ApiResource::GatewayAttestation,
        )?;
        Ok(FetchedGatewayAttestation {
            ohttp_attestation: response.ohttp_attestation,
            attestation,
            client_binding: GatewayClientBinding {
                nonce,
                spki_fingerprint,
            },
        })
    }

    /// Fetch a completion signature, optionally filtered by signing algorithm.
    ///
    /// A valid 2xx unavailable envelope becomes
    /// [`ApiError::CompletionSignatureUnavailable`]. A 404 remains a
    /// retryable HTTP error because the completion may not have reached its
    /// terminal state yet. It can also mean an inaccessible or unowned historical
    /// signature. Workspace-scoped lookup requires credentials from the completion's
    /// organization and workspace. This method does not retry or change credentials;
    /// bound application retries.
    pub async fn fetch_completion_signature(
        &self,
        completion_id: &str,
        signing_algo: Option<SigningAlgo>,
    ) -> Result<CompletionSignature, ApiError> {
        self.signature_response(completion_id, signing_algo)
            .await?
            .signature
    }

    pub(crate) async fn signature_response(
        &self,
        completion_id: &str,
        signing_algo: Option<SigningAlgo>,
    ) -> Result<SignatureLookup, ApiError> {
        let mut url = self.endpoint("signature")?;
        url.path_segments_mut()
            .map_err(|_| invalid_base_url())?
            .push(completion_id);
        if let Some(signing_algo) = signing_algo {
            url.query_pairs_mut()
                .append_pair("signing_algo", &signing_algo.to_string());
        }

        let resource = ApiResource::CompletionSignature;
        let response = send_cloud_api_request(self, url, resource, false).await?;
        let allow_retry = response
            .headers()
            .get("x-should-retry")
            .is_none_or(|hint| hint != "false");

        let signature = read_cloud_api_body(response, resource, signing_algo)
            .await
            .and_then(|body| decode_wire_response(&body, resource, "signature"))
            .and_then(map_completion_signature);

        Ok(SignatureLookup {
            signature,
            allow_retry,
        })
    }
}

pub(crate) struct SignatureLookup {
    pub(crate) signature: Result<CompletionSignature, ApiError>,
    pub(crate) allow_retry: bool,
}

/// Return every verified model report sharing a `provider_tee` signature's key.
pub fn find_model_attestations_for_signature<'a>(
    attestations: &'a [VerifiedModelAttestation],
    signature: &CompletionSignature,
) -> Result<Vec<&'a VerifiedModelAttestation>, ApiError> {
    matching_model_attestations(attestations, signature)
}

fn matching_model_attestations<'a>(
    attestations: &'a [VerifiedModelAttestation],
    signature: &CompletionSignature,
) -> Result<Vec<&'a VerifiedModelAttestation>, ApiError> {
    require_provider_signature(signature)?;
    let requested_signing_address = validate_input_signer(&signature.signer, "signature.signer")?;
    let mut matching = Vec::new();

    for (index, attestation) in attestations.iter().enumerate() {
        let attestation_signing_address = validate_input_signer(
            &attestation.evidence.signer,
            &format!("attestations[{index}].signer"),
        )?;
        if attestation.evidence.signer.signing_algo == signature.signer.signing_algo
            && attestation_signing_address == requested_signing_address
        {
            matching.push(attestation);
        }
    }

    if matching.is_empty() {
        return Err(ApiError::ModelAttestationSignerNotFound);
    }
    Ok(matching)
}

/// Return the first verified report matching the response signer.
/// Use [`find_model_attestations_for_signature`] for all matching reports.
#[deprecated(note = "use find_model_attestations_for_signature instead")]
pub fn find_model_attestation_for_signature<'a>(
    attestations: &'a [VerifiedModelAttestation],
    signature: &CompletionSignature,
) -> Result<&'a VerifiedModelAttestation, ApiError> {
    Ok(matching_model_attestations(attestations, signature)?[0])
}

async fn send_cloud_api_request(
    client: &AttestationClient,
    url: Url,
    resource: ApiResource,
    capture_peer_spki_fingerprint: bool,
) -> Result<reqwest::Response, ApiError> {
    let authenticate = matches!(
        resource,
        ApiResource::ModelAttestation
            | ApiResource::ModelMetadata
            | ApiResource::CompletionSignature
    );
    let extra_header =
        (resource == ApiResource::ModelAttestation).then_some((NO_ALIASING_HEADER, "true"));
    let headers = build_cloud_api_headers(client, authenticate, extra_header)?;
    let http_client = if capture_peer_spki_fingerprint {
        &client.gateway_client
    } else {
        &client.client
    };
    http_client
        .get(url)
        .headers(headers)
        .send()
        .await
        .map_err(|_| ApiError::Transport {
            resource,
            reason: ApiTransportReason::Request,
        })
}

async fn read_cloud_api_body(
    response: reqwest::Response,
    resource: ApiResource,
    signing_algo: Option<SigningAlgo>,
) -> Result<String, ApiError> {
    if !response.status().is_success() {
        return Err(ApiError::HttpStatus {
            resource,
            status: response.status().as_u16(),
        });
    }

    if signing_algo.and_then(SigningAlgo::pq_profile).is_some() {
        let bytes = bounded_body(response, resource, 8 << 20).await?;
        return String::from_utf8(bytes).map_err(|_| ApiError::InvalidJson { resource });
    }

    response.text().await.map_err(|_| ApiError::Transport {
        resource,
        reason: ApiTransportReason::ResponseBody,
    })
}

fn build_cloud_api_headers(
    client: &AttestationClient,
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

pub(crate) async fn bounded_body(
    mut response: reqwest::Response,
    resource: ApiResource,
    max: usize,
) -> Result<Vec<u8>, ApiError> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| ApiError::Transport {
        resource,
        reason: ApiTransportReason::ResponseBody,
    })? {
        if bytes.len() + chunk.len() > max {
            return Err(ApiError::BodyTooLarge { resource });
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn decode_model_response<T: serde::de::DeserializeOwned>(
    body: &str,
    root_path: &str,
) -> Result<T, ApiError> {
    let response = decode_wire_response(body, ApiResource::ModelMetadata, root_path)?;
    // Serde can also decode a struct from a positional array. Check the root
    // after parsing so malformed JSON keeps its original error.
    if !body.trim_start().starts_with('{') {
        return Err(ApiError::InvalidResponse {
            path: root_path.into(),
            expected: "a JSON object".into(),
            actual: "array".into(),
        });
    }
    Ok(response)
}

fn validate_catalog_entry(entry: &crate::ModelCatalogEntry) -> Result<(), ApiError> {
    if entry.model_id.is_empty() {
        return Err(ApiError::InvalidResponse {
            path: "model catalog".into(),
            expected: "nonempty model IDs".into(),
            actual: "empty model ID".into(),
        });
    }
    Ok(())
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
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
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

fn require_provider_signature(signature: &CompletionSignature) -> Result<(), ApiError> {
    if signature.kind != CompletionSignatureKind::ProviderTee {
        return Err(invalid_api_input(
            "signature.kind",
            "unsupported_value",
            Some("provider_tee".to_owned()),
            Some(completion_signature_kind_name(signature.kind).to_owned()),
        ));
    }
    Ok(())
}

fn validate_input_signer(signer: &SigningIdentity, field: &str) -> Result<Vec<u8>, ApiError> {
    validate_input_signing_address(
        &signer.signing_address,
        Some(signer.signing_algo),
        &format!("{field}.signing_address"),
    )
}

fn validate_input_signing_address(
    signing_address: &str,
    signing_algo: Option<SigningAlgo>,
    field: &str,
) -> Result<Vec<u8>, ApiError> {
    let signing_address = decode_hex(signing_address)
        .map_err(|_| invalid_api_input(field, "invalid_hex", None, None))?;

    let (is_valid_length, expected) = match signing_algo {
        Some(SigningAlgo::Ecdsa) => (
            signing_address.len() == 20,
            "20-byte hexadecimal signing address",
        ),
        Some(SigningAlgo::Ed25519) => (
            signing_address.len() == 32,
            "32-byte hexadecimal signing address",
        ),
        Some(SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87) => (
            signing_address.len() == 64,
            "64-byte hexadecimal signing address",
        ),
        None => (
            matches!(signing_address.len(), 20 | 32),
            "a 20- or 32-byte hexadecimal signing address",
        ),
    };
    if is_valid_length {
        return Ok(signing_address);
    }
    Err(invalid_api_input(
        field,
        "wrong_length",
        Some(expected.to_owned()),
        Some(format!("{} bytes", signing_address.len())),
    ))
}

fn completion_signature_kind_name(kind: CompletionSignatureKind) -> &'static str {
    match kind {
        CompletionSignatureKind::ProviderTee => "provider_tee",
        CompletionSignatureKind::Gateway => "gateway",
    }
}

fn invalid_api_input(
    field: impl Into<String>,
    reason: impl Into<String>,
    expected: Option<String>,
    actual: Option<String>,
) -> ApiError {
    ApiError::InvalidInput {
        field: field.into(),
        reason: reason.into(),
        expected,
        actual,
    }
}

fn require_matching_api_nonce(
    reported_nonce: &str,
    requested_nonce: &str,
    resource: ApiResource,
) -> Result<(), ApiError> {
    let matches = matches!(
        (
            decode_hex(reported_nonce),
            decode_hex(requested_nonce),
        ),
        (Ok(reported), Ok(requested)) if reported == requested
    );
    if matches {
        return Ok(());
    }
    Err(ApiError::NonceMismatch { resource })
}

/// Decode one complete endpoint response into its wire type. This is the only
/// JSON shape-decoding step between a Cloud API response body and its domain
/// mapping, and attaches a stable root path to shape errors.
fn decode_wire_response<T>(
    body: &str,
    resource: ApiResource,
    root_path: &str,
) -> Result<T, ApiError>
where
    T: for<'de> Deserialize<'de>,
{
    let mut deserializer = serde_json::Deserializer::from_str(body);
    let response = serde_path_to_error::deserialize(&mut deserializer).map_err(|error| {
        if error.inner().is_syntax() || error.inner().is_eof() {
            return ApiError::InvalidJson { resource };
        }
        invalid_wire_shape(root_path, error.path())
    })?;
    deserializer
        .end()
        .map_err(|_| ApiError::InvalidJson { resource })?;
    Ok(response)
}

fn invalid_wire_shape(root_path: &str, path: &serde_path_to_error::Path) -> ApiError {
    ApiError::InvalidResponse {
        path: response_error_path(root_path, &path.to_string()),
        expected: "the documented Cloud API response shape".to_owned(),
        actual: "invalid".to_owned(),
    }
}

fn response_error_path(root_path: &str, nested_path: &str) -> String {
    match nested_path {
        "" | "." => root_path.to_owned(),
        _ if root_path.is_empty() || nested_path == root_path => nested_path.to_owned(),
        _ if nested_path.starts_with(root_path)
            && matches!(
                nested_path.as_bytes().get(root_path.len()),
                Some(b'.' | b'[')
            ) =>
        {
            nested_path.to_owned()
        }
        _ if nested_path.starts_with('[') => format!("{root_path}{nested_path}"),
        _ => format!("{root_path}.{nested_path}"),
    }
}

#[cfg(test)]
pub(crate) fn decode_model_value(value: &serde_json::Value) -> Result<ModelAttestation, ApiError> {
    let wire = serde_path_to_error::deserialize(value)
        .map_err(|error| invalid_wire_shape("attestation", error.path()))?;
    map_model_attestation(wire, "attestation")
}

fn map_model_attestation(
    value: WireModelAttestation,
    path: &str,
) -> Result<ModelAttestation, ApiError> {
    let (evidence, reported_quote_data) =
        map_evidence(value.attestation, path, value.dstack_attestation.is_some())?;
    if let Some(key) = &value.signing_public_key {
        decode_hex(key).map_err(|_| ApiError::InvalidResponse {
            path: format!("{path}.signing_public_key"),
            expected: "a hexadecimal public key".into(),
            actual: "invalid".into(),
        })?;
    }
    Ok(ModelAttestation {
        dstack_attestation: value.dstack_attestation,
        key_mode: value.key_mode,
        model_name: value.model_name,
        signing_public_key: value.signing_public_key,
        encryption_public_key: value.encryption_public_key,
        compose_manager_attestation: value.compose_manager_attestation,
        evidence,
        reported_quote_data,
        nvidia_payload: value.nvidia_payload,
    })
}

fn map_gateway_attestation(
    value: WireAttestation,
    path: &str,
) -> Result<GatewayAttestation, ApiError> {
    let signing_public_key = value.signing_public_key.clone();
    let spki_fingerprint = value.tls_cert_fingerprint.clone();
    let (evidence, reported_quote_data) = map_evidence(value, path, false)?;
    let reported_quote_data = reported_quote_data.ok_or_else(|| ApiError::InvalidResponse {
        path: format!("{path}.report_data"),
        expected: "a string".to_owned(),
        actual: "missing".to_owned(),
    })?;
    Ok(GatewayAttestation {
        signing_public_key,
        evidence,
        spki_fingerprint,
        reported_quote_data,
    })
}

fn map_evidence(
    value: WireAttestation,
    path: &str,
    has_envelope: bool,
) -> Result<(AttestationEvidence, Option<String>), ApiError> {
    validate_api_nonce(&value.request_nonce, &format!("{path}.request_nonce"))?;
    validate_api_signing_identity(
        value.signing_algo,
        &value.signing_address,
        &format!("{path}.signing_address"),
    )?;
    Ok((
        AttestationEvidence {
            vm_config: value
                .info
                .vm_config
                .and_then(|v| v.as_str().map(str::to_owned)),
            nonce: value.request_nonce,
            signer: SigningIdentity {
                signing_algo: value.signing_algo,
                signing_address: value.signing_address,
            },
            intel_quote: value
                .intel_quote
                .or_else(|| has_envelope.then(String::new))
                .ok_or_else(|| ApiError::InvalidResponse {
                    path: format!("{path}.intel_quote"),
                    expected: "an Intel quote".into(),
                    actual: "missing".into(),
                })?,
            event_log: value
                .event_log
                .or_else(|| has_envelope.then(|| AttestationEventLog::Entries(vec![])))
                .ok_or_else(|| ApiError::InvalidResponse {
                    path: format!("{path}.event_log"),
                    expected: "an event log".into(),
                    actual: "missing".into(),
                })?,
            app_compose: value.info.tcb_info.app_compose,
        },
        value.report_data,
    ))
}

fn validate_api_nonce(value: &str, path: &str) -> Result<(), ApiError> {
    require_hex_length(value, 32).map_err(|_| ApiError::InvalidResponse {
        path: path.to_owned(),
        expected: "a 32-byte hexadecimal nonce".to_owned(),
        actual: "invalid".to_owned(),
    })?;
    Ok(())
}

fn validate_api_signing_identity(
    signing_algo: SigningAlgo,
    signing_address: &str,
    path: &str,
) -> Result<(), ApiError> {
    let expected = match signing_algo {
        SigningAlgo::Ecdsa => 20,
        SigningAlgo::Ed25519 => 32,
        SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => 64,
    };
    require_hex_length(signing_address, expected).map_err(|_| ApiError::InvalidResponse {
        path: path.to_owned(),
        expected: format!("a {expected}-byte hexadecimal signing address"),
        actual: "invalid".to_owned(),
    })?;
    Ok(())
}

fn map_completion_signature(
    value: WireCompletionSignatureResponse,
) -> Result<CompletionSignature, ApiError> {
    if let Some((provider_error_code, provider_message)) = value.unavailable() {
        return Err(ApiError::CompletionSignatureUnavailable {
            provider_error_code: provider_error_code.to_owned(),
            provider_message: provider_message.to_owned(),
        });
    }
    let signature = value.require_signature()?;
    validate_api_signing_identity(
        signature.signing_algo,
        &signature.signing_address,
        "signature.signing_address",
    )?;
    Ok(CompletionSignature {
        kind: signature.signature_kind,
        signed_text: signature.text,
        signature: signature.signature,
        signer: SigningIdentity {
            signing_algo: signature.signing_algo,
            signing_address: signature.signing_address,
        },
    })
}

#[derive(Deserialize)]
struct WireModelAttestationResponse {
    #[serde(default)]
    model_attestations: Vec<WireModelAttestation>,
}

#[derive(Deserialize)]
struct WireGatewayAttestationResponse {
    ohttp_attestation: Option<crate::OhttpAttestation>,
    gateway_attestation: WireAttestation,
}

fn present_dstack_attestation<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let value = String::deserialize(d)?;
    if value.is_empty() {
        return Err(D::Error::custom("empty dstack attestation"));
    }
    Ok(Some(value))
}

#[derive(Deserialize)]
struct WireModelAttestation {
    #[serde(default, deserialize_with = "present_dstack_attestation")]
    dstack_attestation: Option<String>,
    key_mode: Option<String>,
    model_name: Option<String>,
    signing_public_key: Option<String>,
    encryption_public_key: Option<String>,
    compose_manager_attestation: Option<crate::ComposeManagerAttestation>,
    #[serde(flatten)]
    attestation: WireAttestation,
    nvidia_payload: Option<String>,
}

#[derive(Deserialize)]
struct WireAttestation {
    signing_public_key: Option<String>,
    request_nonce: String,
    signing_algo: SigningAlgo,
    signing_address: String,
    intel_quote: Option<String>,
    event_log: Option<AttestationEventLog>,
    tls_cert_fingerprint: Option<String>,
    report_data: Option<String>,
    info: WireInfo,
}

#[derive(Deserialize)]
pub(crate) struct WireInfo {
    vm_config: Option<serde_json::Value>,
    pub(crate) tcb_info: WireTcbInfo,
}

pub(crate) struct WireTcbInfo {
    pub(crate) app_compose: String,
}

#[derive(Deserialize)]
struct WireTcbInfoObject {
    app_compose: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum WireTcbInfoSource {
    Object(WireTcbInfoObject),
    Json(String),
}

impl<'de> Deserialize<'de> for WireTcbInfo {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let source = WireTcbInfoSource::deserialize(deserializer)?;
        let value = match source {
            WireTcbInfoSource::Object(value) => value,
            WireTcbInfoSource::Json(value) => {
                serde_json::from_str(&value).map_err(D::Error::custom)?
            }
        };
        Ok(Self {
            app_compose: value.app_compose,
        })
    }
}

#[derive(Deserialize)]
struct WireCompletionSignatureResponse {
    status: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "deserialize_optional_signature_field")]
    text: OptionalSignatureField<String>,
    #[serde(default, deserialize_with = "deserialize_optional_signature_field")]
    signature: OptionalSignatureField<String>,
    #[serde(default, deserialize_with = "deserialize_optional_signature_field")]
    signing_address: OptionalSignatureField<String>,
    #[serde(default, deserialize_with = "deserialize_optional_signature_field")]
    signing_algo: OptionalSignatureField<SigningAlgo>,
    #[serde(default, deserialize_with = "deserialize_optional_signature_field")]
    signature_kind: OptionalSignatureField<CompletionSignatureKind>,
    #[serde(default)]
    error_code: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

impl WireCompletionSignatureResponse {
    fn unavailable(&self) -> Option<(&str, &str)> {
        if self.text.is_missing()
            && self.signature.is_missing()
            && self.signing_address.is_missing()
            && self.signing_algo.is_missing()
            && self.signature_kind.is_missing()
        {
            if let (Some(code), Some(message)) = (&self.error_code, &self.message) {
                return Some((code, message));
            }
            if self.status.as_ref().and_then(serde_json::Value::as_str) == Some("unavailable") {
                return Some(("receipt_unavailable", "Model receipt unavailable"));
            }
        }
        None
    }

    fn require_signature(self) -> Result<WireCompletionSignature, ApiError> {
        Ok(WireCompletionSignature {
            text: require_signature_field(self.text, "text")?,
            signature: require_signature_field(self.signature, "signature")?,
            signing_address: require_signature_field(self.signing_address, "signing_address")?,
            signing_algo: require_signature_field(self.signing_algo, "signing_algo")?,
            signature_kind: require_signature_field(self.signature_kind, "signature_kind")?,
        })
    }
}

/// Preserve whether a response field was omitted or explicitly set to `null`.
///
/// An unavailable signature response must omit every signature field. A `null`
/// field is instead a malformed signature response and must not be treated as
/// an unavailable result.
#[derive(Default)]
enum OptionalSignatureField<T> {
    #[default]
    Missing,
    Null,
    Value(T),
}

impl<T> OptionalSignatureField<T> {
    fn is_missing(&self) -> bool {
        matches!(self, Self::Missing)
    }
}

fn deserialize_optional_signature_field<'de, D, T>(
    deserializer: D,
) -> Result<OptionalSignatureField<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(|value| match value {
        Some(value) => OptionalSignatureField::Value(value),
        None => OptionalSignatureField::Null,
    })
}

struct WireCompletionSignature {
    text: String,
    signature: String,
    signing_address: String,
    signing_algo: SigningAlgo,
    signature_kind: CompletionSignatureKind,
}

fn require_signature_field<T>(
    value: OptionalSignatureField<T>,
    field: &str,
) -> Result<T, ApiError> {
    match value {
        OptionalSignatureField::Value(value) => Ok(value),
        OptionalSignatureField::Missing => Err(ApiError::InvalidResponse {
            path: format!("signature.{field}"),
            expected: "the documented Cloud API response shape".to_owned(),
            actual: "missing".to_owned(),
        }),
        OptionalSignatureField::Null => Err(ApiError::InvalidResponse {
            path: format!("signature.{field}"),
            expected: "the documented Cloud API response shape".to_owned(),
            actual: "null".to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn default_base_url_preserves_the_v1_path_when_resolving_an_endpoint() {
        let client = AttestationClient::new("test-key".to_owned());

        assert_eq!(
            client.endpoint("attestation/report").unwrap().as_str(),
            "https://cloud-api.near.ai/v1/attestation/report",
        );
    }

    fn decode_test_wire<T>(
        value: serde_json::Value,
        resource: ApiResource,
        root_path: &str,
    ) -> Result<T, ApiError>
    where
        T: serde::de::DeserializeOwned,
    {
        decode_wire_response(&value.to_string(), resource, root_path)
    }

    #[test]
    fn malformed_model_public_key_is_a_response_error() {
        let report: WireModelAttestation = decode_test_wire(
            json!({
                "request_nonce": "11".repeat(32), "signing_algo": "ed25519",
                "signing_address": "22".repeat(32), "signing_public_key": "not hex",
                "intel_quote": "aa", "event_log": [],
                "info": {"tcb_info": {"app_compose": "{}"}},
            }),
            ApiResource::ModelAttestation,
            "attestation",
        )
        .unwrap();
        let error = map_model_attestation(report, "attestation").unwrap_err();
        assert!(
            matches!(error, ApiError::InvalidResponse { path, .. } if path == "attestation.signing_public_key")
        );
    }

    #[test]
    fn normalizes_optional_model_wire_fields_to_none() {
        for value in [
            json!({
                "request_nonce": "11".repeat(32),
                "signing_algo": "ecdsa",
                "signing_address": "22".repeat(20),
                "intel_quote": "aa",
                "event_log": [],
                "info": {"tcb_info": {"app_compose": "{}"}},
            }),
            json!({
                "request_nonce": "11".repeat(32),
                "signing_algo": "ecdsa",
                "signing_address": "22".repeat(20),
                "intel_quote": "aa",
                "event_log": [],
                "tls_cert_fingerprint": null,
                "report_data": null,
                "nvidia_payload": null,
                "info": {"tcb_info": {"app_compose": "{}"}},
            }),
        ] {
            let response: WireModelAttestationResponse = decode_test_wire(
                json!({"model_attestations": [value]}),
                ApiResource::ModelAttestation,
                "model_attestations",
            )
            .unwrap();
            let attestation = map_model_attestation(
                response
                    .model_attestations
                    .into_iter()
                    .next()
                    .expect("one model attestation"),
                "model_attestations[0]",
            )
            .unwrap();
            assert_eq!(attestation.reported_quote_data, None);
            assert_eq!(attestation.nvidia_payload, None);
        }
    }

    #[test]
    fn gateway_response_requires_report_data() {
        let response: WireGatewayAttestationResponse = decode_test_wire(
            json!({
                "gateway_attestation": {
                    "request_nonce": "11".repeat(32),
                    "signing_algo": "ecdsa",
                    "signing_address": "22".repeat(20),
                    "intel_quote": "aa",
                    "event_log": [],
                    "tls_cert_fingerprint": "33".repeat(32),
                    "info": {"tcb_info": {"app_compose": "{}"}},
                },
            }),
            ApiResource::GatewayAttestation,
            "gateway_attestation",
        )
        .unwrap();
        let error = map_gateway_attestation(response.gateway_attestation, "gateway_attestation")
            .unwrap_err();

        assert!(matches!(
            error,
            ApiError::InvalidResponse { ref path, .. }
                if path == "gateway_attestation.report_data"
        ));
    }

    #[test]
    fn gateway_response_allows_an_omitted_tls_fingerprint() {
        let response: WireGatewayAttestationResponse = decode_test_wire(
            json!({
                "gateway_attestation": {
                    "request_nonce": "11".repeat(32),
                    "signing_algo": "ecdsa",
                    "signing_address": "22".repeat(20),
                    "intel_quote": "aa",
                    "event_log": [],
                    "report_data": "00".repeat(64),
                    "info": {"tcb_info": {"app_compose": "{}"}},
                },
            }),
            ApiResource::GatewayAttestation,
            "gateway_attestation",
        )
        .unwrap();
        let attestation =
            map_gateway_attestation(response.gateway_attestation, "gateway_attestation").unwrap();

        assert_eq!(attestation.spki_fingerprint, None);
    }

    #[test]
    fn wire_decoder_keeps_malformed_json_as_an_api_json_error() {
        let result = decode_wire_response::<WireModelAttestationResponse>(
            "{",
            ApiResource::ModelAttestation,
            "model_attestations",
        );

        assert!(matches!(
            result,
            Err(ApiError::InvalidJson {
                resource: ApiResource::ModelAttestation
            })
        ));
    }

    #[test]
    fn typed_model_records_preserve_wire_nonce_and_signer_validation() {
        for (request_nonce, signing_address, expected_path) in [
            ("aa".to_owned(), "22".repeat(20), "request_nonce"),
            ("11".repeat(32), "aa".to_owned(), "signing_address"),
        ] {
            let response: WireModelAttestationResponse = decode_test_wire(
                json!({
                    "model_attestations": [{
                        "request_nonce": request_nonce,
                        "signing_algo": "ecdsa",
                        "signing_address": signing_address,
                        "intel_quote": "aa",
                        "event_log": [],
                        "info": {"tcb_info": {"app_compose": "{}"}},
                    }],
                }),
                ApiResource::ModelAttestation,
                "model_attestations",
            )
            .unwrap();

            let error = map_model_attestation(
                response
                    .model_attestations
                    .into_iter()
                    .next()
                    .expect("one model attestation"),
                "model_attestations[0]",
            )
            .unwrap_err();
            assert!(matches!(
                error,
                ApiError::InvalidResponse { ref path, .. }
                    if path == &format!("model_attestations[0].{expected_path}")
            ));
        }
    }

    #[test]
    fn typed_model_records_accept_json_string_tcb_info() {
        let response: WireModelAttestationResponse = decode_test_wire(
            json!({
                "model_attestations": [{
                    "request_nonce": "11".repeat(32),
                    "signing_algo": "ecdsa",
                    "signing_address": "22".repeat(20),
                    "intel_quote": "aa",
                    "event_log": [],
                    "info": {"tcb_info": "{\"app_compose\":\"{}\"}"},
                }],
            }),
            ApiResource::ModelAttestation,
            "model_attestations",
        )
        .unwrap();
        let attestation = map_model_attestation(
            response
                .model_attestations
                .into_iter()
                .next()
                .expect("one model attestation"),
            "model_attestations[0]",
        )
        .unwrap();

        assert_eq!(attestation.evidence.app_compose, "{}");
    }

    #[test]
    fn accepts_an_equivalent_nonce_encoding() {
        require_matching_api_nonce(
            &format!("0X{}", "AB".repeat(32)),
            &"ab".repeat(32),
            ApiResource::ModelAttestation,
        )
        .unwrap();
    }

    #[test]
    fn typed_model_records_reject_invalid_json_string_tcb_info() {
        let result = decode_test_wire::<WireModelAttestationResponse>(
            json!({
                "model_attestations": [{
                    "request_nonce": "11".repeat(32),
                    "signing_algo": "ecdsa",
                    "signing_address": "22".repeat(20),
                    "intel_quote": "aa",
                    "event_log": [],
                    "info": {"tcb_info": "not JSON"},
                }],
            }),
            ApiResource::ModelAttestation,
            "model_attestations",
        );

        assert!(matches!(
            result,
            Err(ApiError::InvalidResponse { ref path, .. })
                if path.starts_with("model_attestations[0]")
        ));
    }

    #[test]
    fn rejects_missing_or_unknown_completion_signature_kind() {
        for response in [
            json!({
                "text": "signed",
                "signature": "aa",
                "signing_address": "22".repeat(20),
                "signing_algo": "ecdsa",
            }),
            json!({
                "text": "signed",
                "signature": "aa",
                "signing_address": "22".repeat(20),
                "signing_algo": "ecdsa",
                "signature_kind": "unknown",
            }),
        ] {
            let error = decode_test_wire::<WireCompletionSignatureResponse>(
                response,
                ApiResource::CompletionSignature,
                "signature",
            )
            .and_then(map_completion_signature)
            .unwrap_err();
            assert!(matches!(error, ApiError::InvalidResponse { .. }));
        }
    }

    #[test]
    fn signature_fields_prevent_an_error_envelope_from_being_treated_as_unavailable() {
        for response in [
            json!({
                "error_code": "SIGNATURE_UNSUPPORTED",
                "message": "the provider does not support completion signatures",
                "text": "partial signature",
            }),
            json!({
                "error_code": "SIGNATURE_UNSUPPORTED",
                "message": "the provider does not support completion signatures",
                "signature": null,
            }),
        ] {
            let response: WireCompletionSignatureResponse =
                decode_test_wire(response, ApiResource::CompletionSignature, "signature").unwrap();

            let error = map_completion_signature(response).unwrap_err();
            assert!(matches!(error, ApiError::InvalidResponse { .. }));
        }
    }
}
