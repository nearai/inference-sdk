use crate::hardware::verified_cache::{Download, VerifiedCache};
use crate::transport::retry::{fetch_material, MaterialError};
use crate::utils::{validate_verifier_url, NONCE_BYTES};
use crate::NvidiaGpuVerifier;
use crate::VerificationError;
use async_trait::async_trait;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{
    decode, decode_header, get_current_timestamp, Algorithm, DecodingKey, Validation,
};
use reqwest::Client;
use serde::Deserialize;
use serde_json::Value;
use std::sync::{Arc, OnceLock};

pub const DEFAULT_NVIDIA_NRAS_URL: &str = "https://nras.attestation.nvidia.com/v3/attest/gpu";
pub const DEFAULT_NVIDIA_JWKS_URL: &str =
    "https://nras.attestation.nvidia.com/.well-known/jwks.json";
const NVIDIA_ISSUER: &str = "https://nras.attestation.nvidia.com";

/// Default NVIDIA adapter. It submits the payload to NRAS and
/// verifies the overall JWT's ES384 signature, issuer, timestamps and nonce.
/// Detached device claims are not consumed by this adapter.
/// Custom submission and JWKS URLs retain the required NVIDIA issuer. Use only
/// a trusted JWKS proxy: its keys are used to authenticate the signed verdict.
#[derive(Clone, Debug)]
pub struct DefaultNvidiaGpuVerifier {
    client: OnceLock<Client>,
    url: String,
    jwks_url: String,
    keys: Arc<VerifiedCache<String, TrustedKeys>>,
}

impl Default for DefaultNvidiaGpuVerifier {
    fn default() -> Self {
        Self::new(DEFAULT_NVIDIA_NRAS_URL)
    }
}

impl DefaultNvidiaGpuVerifier {
    /// Submit evidence to a complete POST URL.
    /// Signing keys come from NVIDIA's official JWKS URL by default.
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            client: OnceLock::new(),
            keys: Arc::new(VerifiedCache::new()),
            url: url.into(),
            jwks_url: DEFAULT_NVIDIA_JWKS_URL.to_owned(),
        }
    }

    /// Use a dedicated client without redirects, automatic retries or Cloud credentials.
    pub fn with_client(client: Client, url: impl Into<String>) -> Self {
        Self {
            client: OnceLock::from(client),
            ..Self::new(url)
        }
    }

    fn client(&self) -> &Client {
        self.client.get_or_init(|| {
            Client::builder()
                .retry(reqwest::retry::never())
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("build NVIDIA HTTP client")
        })
    }

    async fn fetch_nras_token(&self, nvidia_payload: &str) -> Result<String, VerificationError> {
        let request = self
            .client()
            .post(&self.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(nvidia_payload.to_owned());
        let bytes = request_material(request, false).await?;
        let raw =
            serde_json::from_slice(&bytes).map_err(|_| invalid_nras_response("invalid_json"))?;
        decode_nras_overall_attestation_jwt(raw)
    }

    async fn fetch_jwks(client: Client, url: String) -> Result<TrustedKeys, VerificationError> {
        let bytes = request_material(client.get(url), true).await?;
        let raw: Value =
            serde_json::from_slice(&bytes).map_err(|_| invalid_nras_response("invalid_jwks"))?;
        let parsed = serde_json::from_value(raw.clone())
            .map_err(|_| invalid_nras_response("invalid_jwks"))?;
        Ok(TrustedKeys { parsed, raw })
    }

    /// Fetch JWT signing keys from a trusted JWKS proxy. The required NVIDIA
    /// issuer, signature algorithm, nonce, timestamps and verdict remain checked.
    pub fn with_jwks_url(mut self, url: impl Into<String>) -> Self {
        self.jwks_url = url.into();
        self
    }

    pub(crate) async fn collateral(
        &self,
        payload: &str,
    ) -> Result<crate::GpuCollateral, VerificationError> {
        let (attestation_jwt, keys) = self.verdict(payload).await?;
        Ok(crate::GpuCollateral::Nvidia {
            request_payload: payload.to_owned(),
            attestation_jwt,
            trusted_jwks: keys.value.raw.clone(),
        })
    }

    async fn verdict(
        &self,
        nvidia_payload: &str,
    ) -> Result<(String, SigningKeys), VerificationError> {
        validate_verifier_url(&self.url, "nras_url", true)?;
        validate_verifier_url(&self.jwks_url, "jwks_url", true)?;
        let nonce = payload_nonce(nvidia_payload)?;
        let load_keys = || {
            self.keys.get(
                self.jwks_url.clone(),
                Self::fetch_jwks(self.client().clone(), self.jwks_url.clone()),
            )
        };
        let verdict = self.fetch_nras_token(nvidia_payload);
        let (jwt, mut keys) = futures_util::try_join!(verdict, load_keys())?;
        let kid = nras_key_id(&jwt)?;
        if keys.expires <= tokio::time::Instant::now() || keys.value.parsed.find(&kid).is_none() {
            self.keys.evict(&keys);
            keys = load_keys().await?;
        }
        verify_nras_signature_and_claims(&jwt, &keys.value.parsed, &kid, &nonce)?;
        self.keys.remember(keys.clone());
        Ok((jwt, keys))
    }
}

type SigningKeys = Arc<Download<String, TrustedKeys>>;

struct TrustedKeys {
    parsed: JwkSet,
    raw: Value,
}

#[async_trait]
impl NvidiaGpuVerifier for DefaultNvidiaGpuVerifier {
    async fn verify(&self, nvidia_payload: &str) -> Result<(), VerificationError> {
        self.verdict(nvidia_payload).await.map(|_| ())
    }
}

async fn request_material(
    request: reqwest::RequestBuilder,
    jwks: bool,
) -> Result<bytes::Bytes, VerificationError> {
    let fail = |error: MaterialError| {
        let status = error.status.map(|s| s.as_u16());
        let reason = if status.is_some() {
            "http_status"
        } else {
            "transport"
        };
        let retryable = status.is_none() || error.retryable;
        if jwks {
            VerificationError::NvidiaJwksRequestFailed {
                reason,
                status,
                retryable,
            }
        } else {
            VerificationError::NrasRequestFailed {
                reason,
                status,
                retryable,
            }
        }
    };
    let response = fetch_material(request, None).await.map_err(fail)?;
    if !response.status.is_success() {
        return Err(fail(MaterialError {
            status: Some(response.status),
            retryable: false,
        }));
    }
    Ok(response.body)
}

pub(crate) fn payload_nonce(payload: &str) -> Result<Vec<u8>, VerificationError> {
    let raw: Value =
        serde_json::from_str(payload).map_err(|_| VerificationError::GpuPayloadInvalid {
            reason: "invalid_json",
        })?;
    let value =
        raw.get("nonce")
            .and_then(Value::as_str)
            .ok_or(VerificationError::GpuPayloadInvalid {
                reason: "nonce_missing",
            })?;
    crate::utils::require_input_bytes(value, NONCE_BYTES, "nvidia_payload.nonce")
}

pub(crate) fn verify_payload_nonce(payload: &str, nonce: &str) -> Result<(), VerificationError> {
    let actual = payload_nonce(payload)?;
    if crate::utils::require_hex_length(nonce, NONCE_BYTES).as_ref() != Ok(&actual) {
        return Err(VerificationError::NonceMismatch {
            binding: "nvidia_payload",
        });
    }
    Ok(())
}

#[derive(Deserialize)]
struct NrasOverallAttestationJwtClaimsWire {
    #[serde(rename = "x-nvidia-overall-att-result")]
    overall_attestation_result: bool,
    eat_nonce: String,
    exp: u64,
    iat: u64,
    #[serde(rename = "nbf")]
    _nbf: u64,
}

fn decode_nras_overall_attestation_jwt(raw: Value) -> Result<String, VerificationError> {
    // Only the first entry's JWT prefix is part of the NRAS contract we use.
    let entry = raw
        .get(0)
        .and_then(Value::as_array)
        .ok_or_else(|| invalid_nras_response("invalid_schema"))?;
    match (
        entry.first().and_then(Value::as_str),
        entry.get(1).and_then(Value::as_str),
    ) {
        (Some("JWT"), Some(jwt)) if !jwt.is_empty() => Ok(jwt.to_owned()),
        _ => Err(invalid_nras_response("invalid_schema")),
    }
}

fn nras_key_id(jwt: &str) -> Result<String, VerificationError> {
    let header = decode_header(jwt).map_err(|error| {
        // jsonwebtoken rejects unknown algorithm names while decoding the header.
        // Inspect the name only to classify a rejected token such as alg=none.
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        let unsupported = jwt
            .split_once('.')
            .and_then(|(encoded, _)| URL_SAFE_NO_PAD.decode(encoded).ok())
            .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok())
            .is_some_and(|header| header["alg"].as_str().is_some_and(|alg| alg != "ES384"));
        if unsupported {
            jwt_failure("unsupported_algorithm")
        } else {
            map_jwt_error(error)
        }
    })?;
    if header.alg != Algorithm::ES384 {
        return Err(jwt_failure("unsupported_algorithm"));
    }
    header
        .kid
        .filter(|k| !k.is_empty())
        .ok_or_else(|| jwt_failure("key_not_found"))
}

pub(crate) fn verify_nras_jwt(
    jwt: &str,
    jwks: &JwkSet,
    nonce: &[u8],
) -> Result<(), VerificationError> {
    verify_nras_signature_and_claims(jwt, jwks, &nras_key_id(jwt)?, nonce)
}

fn verify_nras_signature_and_claims(
    jwt: &str,
    jwks: &JwkSet,
    kid: &str,
    nonce: &[u8],
) -> Result<(), VerificationError> {
    use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, KeyAlgorithm, PublicKeyUse};
    let mut matches = jwks.keys.iter().filter(|key| {
        key.common.key_id.as_deref() == Some(kid)
            && matches!(&key.algorithm, AlgorithmParameters::EllipticCurve(ec) if ec.curve == EllipticCurve::P384)
            && matches!(key.common.key_algorithm, None | Some(KeyAlgorithm::ES384))
            && matches!(key.common.public_key_use, None | Some(PublicKeyUse::Signature))
    });
    let jwk = matches.next().ok_or_else(|| jwt_failure("key_not_found"))?;
    if matches.next().is_some() {
        return Err(jwt_failure("invalid_signature"));
    }
    let key = DecodingKey::from_jwk(jwk).map_err(|_| invalid_nras_response("invalid_jwks"))?;
    let mut validation = Validation::new(Algorithm::ES384);
    validation.set_issuer(&[NVIDIA_ISSUER]);
    validation.set_required_spec_claims(&["exp", "nbf", "iss"]);
    validation.validate_nbf = true;
    validation.validate_aud = false; // NRAS overall tokens have no audience contract.
    validation.leeway = 0;
    let claims = decode::<NrasOverallAttestationJwtClaimsWire>(jwt, &key, &validation)
        .map_err(map_jwt_error)?
        .claims;
    let now = get_current_timestamp();
    if claims.exp <= now {
        return Err(jwt_failure("expired"));
    }
    if claims.iat > now {
        return Err(jwt_failure("not_yet_valid"));
    }
    let actual_nonce = hex::decode(&claims.eat_nonce).map_err(|_| jwt_failure("invalid_claims"))?;
    if actual_nonce.len() != NONCE_BYTES {
        return Err(jwt_failure("invalid_claims"));
    }
    if actual_nonce != nonce {
        return Err(jwt_failure("nonce_mismatch"));
    }
    if !claims.overall_attestation_result {
        return Err(VerificationError::GpuAttestationRejected { origin: "nras" });
    }
    Ok(())
}

fn map_jwt_error(error: jsonwebtoken::errors::Error) -> VerificationError {
    let reason = match error.kind() {
        ErrorKind::ExpiredSignature => "expired",
        ErrorKind::ImmatureSignature => "not_yet_valid",
        ErrorKind::InvalidSignature => "invalid_signature",
        ErrorKind::InvalidAlgorithm | ErrorKind::InvalidAlgorithmName => "unsupported_algorithm",
        _ => "invalid_claims",
    };
    jwt_failure(reason)
}

fn jwt_failure(reason: &'static str) -> VerificationError {
    VerificationError::NvidiaJwtVerificationFailed { reason }
}

fn invalid_nras_response(reason: &'static str) -> VerificationError {
    VerificationError::NrasResponseInvalid { reason }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use base64::Engine;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use serde_json::json;
    use wiremock::{
        matchers::{body_string, header, method, path, query_param},
        Mock, MockServer, ResponseTemplate,
    };

    // Generated solely for tests, with no external signing authority.
    const TEST_KEY: &str = "MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDCePTWKqKn0TfSE/GYSS2wdy5aHKuyYx9xqZ+zTvl+nUZcb1nD+Lh2wXFWw08fD3tuhZANiAAT24KHioVPwh2q+byRqsjf4RSQzHwTypoDo87l/T6cxCM/U5tO7HGrgk0Xjw6XVPe4vGTppRZpDqsia4KGU7M1ehd2V4U37KgNps9qPHLrSt7/n4j3mzrLWuE3/Gm2sUD0=";

    pub(crate) fn signed_verdict() -> (String, Value) {
        (
            sign_claims(&claims(), "test-nras"),
            serde_json::to_value(test_jwks()).unwrap(),
        )
    }

    fn test_jwks() -> JwkSet {
        serde_json::from_value(json!({"keys": [{
            "kid": "test-nras", "kty": "EC", "crv": "P-384",
            "x": "9uCh4qFT8Idqvm8karI3-EUkMx8E8qaA6PO5f0-nMQjP1ObTuxxq4JNF48Ol1T3u",
            "y": "Lxk6aUWaQ6rImuChlOzNXoXdleFN-yoDabPajxy60re_5-I95s6y1rhN_xptrFA9"
        }]}))
        .unwrap()
    }

    fn claims() -> Value {
        let now = get_current_timestamp();
        json!({
            "iss": NVIDIA_ISSUER, "exp": now + 3600, "nbf": now - 60,
            "iat": now - 60, "eat_nonce": "11".repeat(32),
            "x-nvidia-overall-att-result": true,
        })
    }

    fn sign_claims(claims: &Value, kid: &str) -> String {
        let key_bytes = base64::engine::general_purpose::STANDARD
            .decode(TEST_KEY)
            .unwrap();
        let key = EncodingKey::from_ec_der(&key_bytes);
        let mut header = Header::new(Algorithm::ES384);
        header.kid = Some(kid.to_owned());
        encode(&header, claims, &key).unwrap()
    }

    #[test]
    fn verifies_the_signed_overall_token() {
        let jwt = sign_claims(&claims(), "test-nras");
        let raw = json!([
            ["JWT", jwt, {"extra_entry_value": true}],
            {"later_entry": "ignored"},
        ]);

        let jwt = decode_nras_overall_attestation_jwt(raw).unwrap();
        verify_nras_jwt(&jwt, &test_jwks(), &[0x11; NONCE_BYTES]).unwrap();
    }

    #[test]
    fn rejects_an_invalid_nras_jwt_envelope() {
        let error = decode_nras_overall_attestation_jwt(json!([["TOKEN", "value"]])).unwrap_err();

        assert!(matches!(
            error,
            VerificationError::NrasResponseInvalid {
                reason: "invalid_schema"
            }
        ));
    }

    #[test]
    fn rejects_unacceptable_signed_claims() {
        for (name, value, reason) in [
            ("exp", json!(1), "expired"),
            ("nbf", json!(4102444800_u64), "not_yet_valid"),
            ("iat", json!(4102444800_u64), "not_yet_valid"),
            ("iss", json!("https://untrusted.example"), "invalid_claims"),
            ("exp", Value::Null, "invalid_claims"),
            ("eat_nonce", Value::Null, "invalid_claims"),
            (
                "eat_nonce",
                json!(format!("0x{}", "11".repeat(32))),
                "invalid_claims",
            ),
            ("eat_nonce", json!("44".repeat(32)), "nonce_mismatch"),
            (
                "x-nvidia-overall-att-result",
                json!("PASS"),
                "invalid_claims",
            ),
        ] {
            let mut claims = claims();
            claims[name] = value;
            let token = sign_claims(&claims, "test-nras");
            let error = verify_nras_jwt(&token, &test_jwks(), &[0x11; NONCE_BYTES]).unwrap_err();
            assert!(
                matches!(error, VerificationError::NvidiaJwtVerificationFailed { reason: actual } if actual == reason),
                "{name}: {error}"
            );
        }
    }

    #[test]
    fn rejects_a_modified_signature_and_unknown_key() {
        let mut token = sign_claims(&claims(), "test-nras");
        let signature_start = token.rfind('.').unwrap() + 1;
        let replacement = if &token[signature_start..signature_start + 1] == "A" {
            "B"
        } else {
            "A"
        };
        token.replace_range(signature_start..signature_start + 1, replacement);
        let error = verify_nras_jwt(&token, &test_jwks(), &[0x11; NONCE_BYTES]).unwrap_err();
        assert!(matches!(
            error,
            VerificationError::NvidiaJwtVerificationFailed {
                reason: "invalid_signature"
            }
        ));

        let token = sign_claims(&claims(), "unknown-key");
        let error = verify_nras_jwt(&token, &test_jwks(), &[0x11; NONCE_BYTES]).unwrap_err();
        assert!(matches!(
            error,
            VerificationError::NvidiaJwtVerificationFailed {
                reason: "key_not_found"
            }
        ));
    }

    #[test]
    fn rejects_an_unsigned_token_and_a_signed_false_verdict() {
        let error = verify_nras_jwt(
            "eyJhbGciOiJub25lIn0.e30.",
            &test_jwks(),
            &[0x11; NONCE_BYTES],
        )
        .unwrap_err();
        assert!(matches!(
            error,
            VerificationError::NvidiaJwtVerificationFailed {
                reason: "unsupported_algorithm"
            }
        ));

        let mut claims = claims();
        claims["x-nvidia-overall-att-result"] = json!(false);
        let token = sign_claims(&claims, "test-nras");
        let error = verify_nras_jwt(&token, &test_jwks(), &[0x11; NONCE_BYTES]).unwrap_err();
        assert!(matches!(
            error,
            VerificationError::GpuAttestationRejected { origin: "nras" }
        ));
    }

    #[test]
    fn uses_the_official_nras_and_jwks_endpoints_by_default() {
        let verifier = DefaultNvidiaGpuVerifier::default();
        assert_eq!(
            verifier.url,
            "https://nras.attestation.nvidia.com/v3/attest/gpu"
        );
        assert_eq!(
            verifier.jwks_url,
            "https://nras.attestation.nvidia.com/.well-known/jwks.json"
        );
        assert_eq!(
            DefaultNvidiaGpuVerifier::new("https://proxy.example/attest").jwks_url,
            verifier.jwks_url
        );
    }

    #[tokio::test]
    async fn refreshes_keys_that_expire_while_waiting_for_the_verdict() {
        use tokio::time::{advance, pause, resume, Duration, Instant};

        let server = MockServer::start().await;
        let payload = json!({"nonce": "11".repeat(32)}).to_string();
        let verifier = DefaultNvidiaGpuVerifier::with_client(
            Client::builder().no_proxy().build().unwrap(),
            format!("{}/gpu", server.uri()),
        )
        .with_jwks_url(format!("{}/keys", server.uri()));
        let token = sign_claims(&claims(), "test-nras");
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([["JWT", token]])))
            .expect(3)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(test_jwks()))
            .expect(2)
            .mount(&server)
            .await;

        verifier.verify(&payload).await.unwrap();
        verifier.verify(&payload).await.unwrap();
        assert_eq!(server.received_requests().await.unwrap().len(), 3);

        pause();
        let expires = verifier.keys.peek(&verifier.jwks_url).unwrap().expires;
        advance(expires - Instant::now() - Duration::from_millis(100)).await;
        let mut pending = verifier.verify(&payload);
        assert!(futures_util::poll!(&mut pending).is_pending());
        advance(Duration::from_millis(1_600)).await;
        resume();
        pending.await.unwrap();
    }

    #[tokio::test]
    async fn refreshes_keys_once_for_a_new_kid_without_reposting() {
        for (warm, rotate) in [(false, true), (false, false), (true, true), (true, false)] {
            let server = MockServer::start().await;
            let payload = json!({"nonce": "11".repeat(32)}).to_string();
            let verifier = DefaultNvidiaGpuVerifier::with_client(
                Client::builder().no_proxy().build().unwrap(),
                format!("{}/gpu", server.uri()),
            )
            .with_jwks_url(format!("{}/keys", server.uri()));
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200).set_body_json(test_jwks()))
                .up_to_n_times(1)
                .with_priority(1)
                .expect(1)
                .mount(&server)
                .await;
            let mut keys = test_jwks();
            if rotate {
                keys.keys[0].common.key_id = Some("rotated".into());
            }
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200).set_body_json(keys))
                .expect(1)
                .mount(&server)
                .await;
            let kids: &[&str] = if warm {
                &["test-nras", "rotated"]
            } else {
                &["rotated"]
            };
            for &kid in kids {
                let token = sign_claims(&claims(), kid);
                let concurrent = warm && rotate && kid == "rotated";
                let _post = Mock::given(method("POST"))
                    .and(body_string(payload.clone()))
                    .respond_with(ResponseTemplate::new(200).set_body_json(json!([["JWT", token]])))
                    .expect(if concurrent { 2 } else { 1 })
                    .mount_as_scoped(&server)
                    .await;
                if concurrent {
                    tokio::try_join!(verifier.verify(&payload), verifier.verify(&payload)).unwrap();
                    continue;
                }
                let result = verifier.verify(&payload).await;
                if !rotate && kid == "rotated" {
                    assert!(matches!(
                        result,
                        Err(VerificationError::NvidiaJwtVerificationFailed {
                            reason: "key_not_found"
                        })
                    ));
                } else {
                    result.unwrap();
                }
            }
        }
    }

    #[tokio::test]
    async fn verifies_proxy_responses_with_custom_nras_and_jwks_urls_and_a_fixed_issuer() {
        for issuer in [NVIDIA_ISSUER, "https://proxy.example.com"] {
            let server = MockServer::start().await;
            let payload = json!({"nonce": "11".repeat(32)}).to_string();
            let mut claims = claims();
            claims["iss"] = json!(issuer);
            let jwt = sign_claims(&claims, "test-nras");
            Mock::given(method("POST"))
                .and(path("/proxy/attest"))
                .and(query_param("route", "gpu/v3"))
                .and(body_string(&payload))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!([["JWT", jwt]])))
                .expect(2)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path("/proxy/jwks"))
                .and(query_param("route", "keys"))
                .respond_with(ResponseTemplate::new(200).set_body_json(test_jwks()))
                .expect(if issuer == NVIDIA_ISSUER { 1 } else { 2 })
                .mount(&server)
                .await;

            let verifier = DefaultNvidiaGpuVerifier::with_client(
                Client::builder().no_proxy().build().unwrap(),
                format!("{}/proxy/attest?route=gpu%2Fv3", server.uri()),
            )
            .with_jwks_url(format!("{}/proxy/jwks?route=keys", server.uri()));
            for _ in 0..2 {
                let result = verifier.verify(&payload).await;
                if issuer == NVIDIA_ISSUER {
                    result.unwrap();
                } else {
                    assert!(matches!(
                        result.unwrap_err(),
                        VerificationError::NvidiaJwtVerificationFailed {
                            reason: "invalid_claims"
                        }
                    ));
                }
            }
        }
    }

    #[tokio::test]
    async fn submits_the_unchanged_payload_to_the_custom_endpoint() {
        let server = MockServer::start().await;
        let payload = format!(
            r#"{{ "nonce": "0X{}", "evidence": ["opaque"] }}"#,
            "AB".repeat(32)
        );
        Mock::given(method("POST"))
            .and(path("/proxy/nras"))
            .and(header("content-type", "application/json"))
            .and(body_string(&payload))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"result": true})))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(test_jwks()))
            .mount(&server)
            .await;
        let verifier = DefaultNvidiaGpuVerifier::new(format!("{}/proxy/nras", server.uri()))
            .with_jwks_url(format!("{}/keys", server.uri()));
        let error = verifier.verify(&payload).await.unwrap_err();

        // A successful proxy HTTP response is not sufficient attestation evidence.
        assert!(matches!(
            error,
            VerificationError::NrasResponseInvalid {
                reason: "invalid_schema"
            }
        ));
    }

    #[test]
    fn rejects_ambiguous_or_ineligible_jwks_keys() {
        let token = sign_claims(&claims(), "test-nras");
        for (field, value) in [("alg", "ES256"), ("use", "enc"), ("crv", "P-256")] {
            let mut keys = serde_json::to_value(test_jwks()).unwrap();
            keys["keys"][0][field] = json!(value);
            let keys = serde_json::from_value(keys).unwrap();
            assert!(matches!(
                verify_nras_jwt(&token, &keys, &[0x11; NONCE_BYTES]),
                Err(VerificationError::NvidiaJwtVerificationFailed {
                    reason: "key_not_found"
                })
            ));
        }
        let mut ambiguous = test_jwks();
        ambiguous.keys.push(ambiguous.keys[0].clone());
        assert!(matches!(
            verify_nras_jwt(&token, &ambiguous, &[0x11; NONCE_BYTES]),
            Err(VerificationError::NvidiaJwtVerificationFailed {
                reason: "invalid_signature"
            })
        ));
    }

    #[tokio::test]
    async fn caches_keys_per_verifier_and_never_reuses_verdicts() {
        let server = MockServer::start().await;
        let create = || {
            DefaultNvidiaGpuVerifier::new(format!("{}/nras", server.uri()))
                .with_jwks_url(format!("{}/jwks", server.uri()))
        };
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(test_jwks()))
            .expect(2)
            .mount(&server)
            .await;
        let primary = create();
        let other = create();
        for (i, verifier) in [&primary, &primary, &other].into_iter().enumerate() {
            let mut current = claims();
            current["eat_nonce"] = json!(format!("{i:02x}").repeat(NONCE_BYTES));
            let payload = json!({"nonce":current["eat_nonce"]}).to_string();
            let token = sign_claims(&current, "test-nras");
            let _post = Mock::given(method("POST"))
                .and(body_string(payload.clone()))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!([["JWT", token]])))
                .expect(1)
                .mount_as_scoped(&server)
                .await;
            verifier.verify(&payload).await.unwrap();
        }
    }

    #[tokio::test]
    async fn respects_independent_nras_and_jwks_retry_budgets() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        #[derive(Deserialize)]
        struct Case {
            method: String,
            status: Option<u16>,
            #[serde(default, rename = "noRetry")]
            no_retry: bool,
            retryable: bool,
            code: String,
            posts: usize,
            gets: usize,
        }

        let cases: Vec<Case> = serde_json::from_str(include_str!(
            "../../../test-fixtures/nvidia-request-errors.json"
        ))
        .unwrap();
        let payload = json!({"nonce":"11".repeat(NONCE_BYTES)}).to_string();
        for case in cases {
            let server = MockServer::start().await;
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let failing_url = format!("http://{}/failed", listener.local_addr().unwrap());
            let (token, keys) = signed_verdict();
            let (nras, jwks, expected, sibling) = if case.method == "GET" {
                let post = Mock::given(method("POST"))
                    .and(path("/nras"))
                    .and(body_string(payload.clone()))
                    .respond_with(ResponseTemplate::new(200).set_body_json(json!([["JWT", token]])))
                    .expect(case.posts as u64)
                    .mount_as_scoped(&server)
                    .await;
                (
                    format!("{}/nras", server.uri()),
                    failing_url,
                    case.gets,
                    post,
                )
            } else {
                let get = Mock::given(method("GET"))
                    .and(path("/jwks"))
                    .respond_with(ResponseTemplate::new(200).set_body_json(keys))
                    .expect(case.gets as u64)
                    .mount_as_scoped(&server)
                    .await;
                (
                    failing_url,
                    format!("{}/jwks", server.uri()),
                    case.posts,
                    get,
                )
            };
            let response = if let Some(status) = case.status {
                let hint = if case.no_retry {
                    "x-should-retry: false\r\n"
                } else {
                    ""
                };
                format!("HTTP/1.1 {status} Error\r\n{hint}retry-after-ms: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            } else {
                // Interrupt a successful response to exercise response-body retries.
                "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{".into()
            };
            let mut failed = 0;
            let serve_failures = async {
                // The first failure must not cancel its sibling before both requests arrive.
                sibling.wait_until_satisfied().await;
                loop {
                    let (socket, _) = listener.accept().await.unwrap();
                    let mut socket = BufReader::new(socket);
                    let mut line = String::new();
                    socket.read_line(&mut line).await.unwrap();
                    assert_eq!(line, format!("{} /failed HTTP/1.1\r\n", case.method));
                    while line != "\r\n" {
                        line.clear();
                        assert!(socket.read_line(&mut line).await.unwrap() > 0);
                    }
                    if case.method == "POST" {
                        let mut body = vec![0; payload.len()];
                        socket.read_exact(&mut body).await.unwrap();
                        assert_eq!(body, payload.as_bytes());
                    }
                    failed += 1;
                    socket.write_all(response.as_bytes()).await.unwrap();
                }
            };
            let verifier = DefaultNvidiaGpuVerifier::new(nras).with_jwks_url(jwks);
            let error = tokio::select! {
                result = verifier.verify(&payload) => result.unwrap_err(),
                () = serve_failures => unreachable!(),
            };
            assert_eq!(error.code(), case.code);
            assert_eq!(
                error.retryable(),
                case.retryable,
                "{} {:?}",
                case.method,
                case.status
            );
            let (status, reason) = match error {
                VerificationError::NvidiaJwksRequestFailed { status, reason, .. }
                | VerificationError::NrasRequestFailed { status, reason, .. } => (status, reason),
                other => panic!("unexpected request error {other}"),
            };
            assert_eq!(status, case.status);
            assert_eq!(
                reason,
                if case.status.is_some() {
                    "http_status"
                } else {
                    "transport"
                }
            );
            assert_eq!(failed, expected);
        }
    }
}
