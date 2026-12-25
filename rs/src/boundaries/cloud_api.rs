use crate::{
    cloud_api::CloudApiResponse,
    utils::{decode_hex, present, require_hex_length},
    ApiError, ApiResource, AttestationEventLog, AttestationEvidence, CompletionSignature,
    CompletionSignatureKind, FetchedGatewayAttestation, GatewayAttestation, GatewayClientBinding,
    ModelAttestation, SigningAlgo, SigningIdentity,
};
use serde::{de::Error as _, Deserialize, Deserializer};

pub(crate) fn gateway_report(
    cloud_response: CloudApiResponse,
    nonce: String,
    include_spki_fingerprint: bool,
) -> Result<FetchedGatewayAttestation, ApiError> {
    let response: WireGatewayAttestationResponse = decode_wire_response(
        &cloud_response.body,
        ApiResource::GatewayAttestation,
        "gateway_attestation",
    )?;
    let attestation = map_gateway_attestation(response.gateway_attestation, "gateway_attestation")?;
    match (
        include_spki_fingerprint,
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
            spki_fingerprint: cloud_response.peer_spki_fingerprint,
        },
    })
}

pub(crate) fn signature(body: &str) -> Result<CompletionSignature, ApiError> {
    let response: WireCompletionSignatureResponse =
        decode_wire_response(body, ApiResource::CompletionSignature, "signature")?;
    response.into_signature()
}

pub(crate) fn model_reports(
    body: &str,
    nonce: &str,
    ephemeral: bool,
) -> Result<Vec<ModelAttestation>, ApiError> {
    if ephemeral {
        return ephemeral_candidates(body);
    }
    let response: WireModelAttestationResponse =
        decode_wire_response(body, ApiResource::ModelAttestation, "model_attestations")?;
    let mut reports = Vec::with_capacity(response.model_attestations.len());
    for (index, attestation) in response.model_attestations.into_iter().enumerate() {
        reports.push(map_model_attestation(
            attestation,
            &format!("model_attestations[{index}]"),
        )?);
    }
    for report in &reports {
        require_matching_api_nonce(&report.evidence.nonce, nonce, ApiResource::ModelAttestation)?;
    }
    Ok(reports)
}

// Each replica is an independent candidate. Keep successful decodes in wire order.
// Verification checks the nonce on each candidate before it can be selected.
fn ephemeral_candidates(body: &str) -> Result<Vec<ModelAttestation>, ApiError> {
    #[derive(Deserialize)]
    struct Envelope<'a> {
        #[serde(default, borrow)]
        model_attestations: Vec<&'a serde_json::value::RawValue>,
    }
    let response: Envelope<'_> =
        decode_wire_response(body, ApiResource::ModelAttestation, "model_attestations")?;
    let mut reports = Vec::new();
    let mut first_error = None;
    for (index, entry) in response.model_attestations.into_iter().enumerate() {
        let path = format!("model_attestations[{index}]");
        let decoded = decode_wire_response(entry.get(), ApiResource::ModelAttestation, &path)
            .and_then(|report| map_model_attestation(report, &path));
        match decoded {
            Ok(report) => reports.push(report),
            Err(error) if first_error.is_none() => first_error = Some(error),
            Err(_) => {}
        }
    }
    if reports.is_empty() {
        if let Some(error) = first_error {
            return Err(error);
        }
    }
    Ok(reports)
}

/// Decode a complete response and identify malformed fields by their Serde paths.
pub(crate) fn decode_wire_response<'de, T>(
    body: &'de str,
    resource: ApiResource,
    root_path: &str,
) -> Result<T, ApiError>
where
    T: Deserialize<'de>,
{
    let mut deserializer = serde_json::Deserializer::from_str(body);
    let response: T = serde_path_to_error::deserialize(&mut deserializer).map_err(|error| {
        if error.inner().is_syntax() || error.inner().is_eof() {
            return ApiError::InvalidJson { resource };
        }
        invalid_wire_shape(resource, root_path, error.path())
    })?;
    deserializer
        .end()
        .map_err(|_| ApiError::InvalidJson { resource })?;
    Ok(response)
}

fn invalid_wire_shape(
    resource: ApiResource,
    root: &str,
    path: &serde_path_to_error::Path,
) -> ApiError {
    use serde_path_to_error::Segment;

    // Model paths are relative to the document. Attestations may arrive
    // wrapped in an envelope or as individual replicas.
    let path = match path.iter().next() {
        None => root.to_owned(),
        _ if resource == ApiResource::ModelMetadata => path.to_string(),
        Some(Segment::Map { key }) if key == root => path.to_string(),
        Some(Segment::Seq { .. }) => format!("{root}{path}"),
        _ => format!("{root}.{path}"),
    };
    ApiError::InvalidResponse {
        path,
        expected: "the documented Cloud API response shape".to_owned(),
        actual: "invalid".to_owned(),
    }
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
            app_compose: value.info.app_compose,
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
    let expected = signing_algo.address_len();
    require_hex_length(signing_address, expected).map_err(|_| ApiError::InvalidResponse {
        path: path.to_owned(),
        expected: format!("a {expected}-byte hexadecimal signing address"),
        actual: "invalid".to_owned(),
    })?;
    Ok(())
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
struct WireInfo {
    vm_config: Option<serde_json::Value>,
    #[serde(rename = "tcb_info", deserialize_with = "parse_app_compose")]
    app_compose: String,
}

fn parse_app_compose<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    #[derive(Deserialize)]
    struct TcbInfo {
        app_compose: String,
    }
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Source {
        Object(TcbInfo),
        Json(String),
    }

    let info = match Source::deserialize(d)? {
        Source::Object(info) => info,
        Source::Json(text) => serde_json::from_str(&text).map_err(D::Error::custom)?,
    };
    Ok(info.app_compose)
}

// A provider error must omit all signature fields. Reject explicit nulls
// during deserialization so they cannot masquerade as an unavailable signature.
#[derive(Deserialize)]
struct WireCompletionSignatureResponse {
    #[serde(default, deserialize_with = "present")]
    text: Option<String>,
    #[serde(default, deserialize_with = "present")]
    signature: Option<String>,
    #[serde(default, deserialize_with = "present")]
    signing_address: Option<String>,
    #[serde(default, deserialize_with = "present")]
    signing_algo: Option<SigningAlgo>,
    #[serde(default, deserialize_with = "present")]
    signature_kind: Option<CompletionSignatureKind>,
    status: Option<serde_json::Value>,
    error_code: Option<String>,
    message: Option<String>,
}

impl WireCompletionSignatureResponse {
    fn into_signature(self) -> Result<CompletionSignature, ApiError> {
        if let Self {
            text: None,
            signature: None,
            signing_address: None,
            signing_algo: None,
            signature_kind: None,
            ..
        } = self
        {
            if let (Some(provider_error_code), Some(provider_message)) =
                (self.error_code, self.message)
            {
                return Err(ApiError::CompletionSignatureUnavailable {
                    provider_error_code,
                    provider_message,
                });
            }
            if self.status.as_ref().and_then(serde_json::Value::as_str) == Some("unavailable") {
                return Err(ApiError::model_receipt_unavailable());
            }
        }

        let missing = |field: &str| ApiError::InvalidResponse {
            path: format!("signature.{field}"),
            expected: "the documented Cloud API response shape".to_owned(),
            actual: "missing".to_owned(),
        };
        let signed_text = self.text.ok_or_else(|| missing("text"))?;
        let signature = self.signature.ok_or_else(|| missing("signature"))?;
        let signing_address = self
            .signing_address
            .ok_or_else(|| missing("signing_address"))?;
        let signing_algo = self.signing_algo.ok_or_else(|| missing("signing_algo"))?;
        let kind = self
            .signature_kind
            .ok_or_else(|| missing("signature_kind"))?;
        validate_api_signing_identity(signing_algo, &signing_address, "signature.signing_address")?;
        Ok(CompletionSignature {
            kind,
            signed_text,
            signature,
            signer: SigningIdentity {
                signing_algo,
                signing_address,
            },
        })
    }
}

#[cfg(test)]
fn decode_model_value(value: &serde_json::Value) -> Result<ModelAttestation, ApiError> {
    let wire = serde_path_to_error::deserialize(value).map_err(|error| {
        invalid_wire_shape(ApiResource::ModelAttestation, "attestation", error.path())
    })?;
    map_model_attestation(wire, "attestation")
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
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
        let error = decode_model_value(&json!({
            "request_nonce": "11".repeat(32), "signing_algo": "ed25519",
            "signing_address": "22".repeat(32), "signing_public_key": "not hex",
            "intel_quote": "aa", "event_log": [],
            "info": {"tcb_info": {"app_compose": "{}"}},
        }))
        .unwrap_err();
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
            let error = signature(&response.to_string()).unwrap_err();
            assert!(matches!(error, ApiError::InvalidResponse { .. }));
        }
    }

    #[test]
    fn signature_fields_prevent_an_error_envelope_from_being_treated_as_unavailable() {
        for response in [
            json!({"status": "unavailable", "signature": null}),
            json!({"status": "unavailable", "signing_algo": "ml-dsa-65"}),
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
            let error = signature(&response.to_string()).unwrap_err();
            assert!(matches!(error, ApiError::InvalidResponse { .. }));
        }
    }
}
