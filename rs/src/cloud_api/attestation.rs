use super::{
    get_cloud_api_response, validate_model_id, CloudApiClient, CloudApiOptions, NO_ALIASING_HEADER,
};
use crate::{
    boundaries::{
        cloud_api::{gateway_report, model_reports},
        signing_address::validate_input_signing_address,
    },
    utils::generate_nonce,
    ApiError, ApiResource, GatewayAttestation, ModelAttestation, ModelKeyMode, OhttpAttestation,
    SigningAlgo,
};
use serde::{Deserialize, Serialize};

/// Model evidence candidates and the client values used to obtain them.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FetchedModelAttestations {
    pub attestations: Vec<ModelAttestation>,
    pub client_binding: ModelClientBinding,
}

/// Client values associated with a model-attestation request.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ModelClientBinding {
    pub key_mode: Option<ModelKeyMode>,
    pub model_name: Option<String>,
    pub signing_algo: Option<SigningAlgo>,
    /// Fresh nonce sent in the model-attestation request.
    pub nonce: String,
}

/// Client values associated with a Gateway-attestation request.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GatewayClientBinding {
    /// Fresh nonce sent in the Gateway-attestation request.
    pub nonce: String,
    /// SHA-256 SPKI fingerprint observed for that exact HTTPS request, when
    /// the runtime exposes peer certificate information.
    pub spki_fingerprint: Option<String>,
}

/// Options for fetching Gateway evidence from NEAR AI Cloud.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GatewayAttestationFetchOptions {
    /// Optional Gateway signing algorithm filter.
    pub signing_algo: Option<SigningAlgo>,
    /// Request Gateway TLS fingerprint evidence and capture the TLS peer for
    /// the same HTTPS request.
    pub include_spki_fingerprint: bool,
}

impl Default for GatewayAttestationFetchOptions {
    fn default() -> Self {
        Self {
            signing_algo: None,
            include_spki_fingerprint: true,
        }
    }
}

/// Gateway evidence and the client values associated with its request.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FetchedGatewayAttestation {
    pub ohttp_attestation: Option<OhttpAttestation>,
    pub attestation: GatewayAttestation,
    pub client_binding: GatewayClientBinding,
}

#[derive(Clone, Copy, Debug)]
pub struct ModelAttestationFetchOptions<'a> {
    pub model: &'a str,
    pub signing_algo: Option<SigningAlgo>,
    pub signing_address: Option<&'a str>,
    pub key_mode: Option<ModelKeyMode>,
}

impl<'a> ModelAttestationFetchOptions<'a> {
    pub fn new(model: &'a str) -> Self {
        Self {
            model,
            signing_algo: None,
            signing_address: None,
            key_mode: None,
        }
    }
}

/// Fetch a Gateway report without sending the connection's API key or authentication headers.
pub async fn fetch_gateway_attestation(
    options: &CloudApiOptions,
    query: GatewayAttestationFetchOptions,
) -> Result<FetchedGatewayAttestation, ApiError> {
    options.connect()?.fetch_gateway_attestation(query).await
}

pub async fn fetch_model_attestations(
    options: &CloudApiOptions,
    query: ModelAttestationFetchOptions<'_>,
) -> Result<FetchedModelAttestations, ApiError> {
    options
        .connect()?
        .fetch_model_attestations_with_mode(
            query.model,
            query.signing_algo,
            query.signing_address,
            query.key_mode,
        )
        .await
}

impl CloudApiClient {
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
        if key_mode == Some(ModelKeyMode::Standard)
            && signing_algo.and_then(SigningAlgo::pq_profile).is_some()
        {
            return Err(crate::utils::errors::input(
                "key_mode",
                "ML-DSA requires ephemeral model keys",
            ));
        }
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
        validate_model_id(model)?;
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
        let cloud_response = get_cloud_api_response(
            self,
            url,
            ApiResource::ModelAttestation,
            Some((NO_ALIASING_HEADER, "true")),
            false,
            true,
            signing_algo,
        )
        .await?;
        let attestations = model_reports(&cloud_response.body, &nonce, ephemeral)?;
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
        let cloud_response = get_cloud_api_response(
            self,
            url,
            ApiResource::GatewayAttestation,
            None,
            options.include_spki_fingerprint,
            false,
            options.signing_algo,
        )
        .await?;
        gateway_report(cloud_response, nonce, options.include_spki_fingerprint)
    }
}
