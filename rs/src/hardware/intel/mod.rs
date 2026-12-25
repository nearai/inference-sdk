mod collateral;
pub(crate) use collateral::download as download_collateral;
pub use collateral::{
    parse_intel_collateral_params, IntelCollateralParams, IntelPcsResponse, IntelTdxCollateral,
};

use crate::hardware::verified_cache::{Download, VerifiedCache};
use crate::utils::{sha256, validate_verifier_url};
use crate::VerificationError;
use crate::{IntelCpuVerifier, TcbStatus, TdxBootMeasurements, TdxQuoteVerificationResult};
use async_trait::async_trait;
use dcap_qvl::quote::Quote;
use dcap_qvl::verify::verify;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_INTEL_PCCS_URL: &str = "https://api.trustedservices.intel.com";

/// Built-in Intel TDX quote verifier, using Intel's official PCS endpoint by default.
#[derive(Clone, Debug)]
pub struct DefaultIntelCpuVerifier {
    pccs_url: String,
    cache: Arc<VerifiedCache<Key, dcap_qvl::QuoteCollateralV3>>,
}

impl Default for DefaultIntelCpuVerifier {
    fn default() -> Self {
        Self::new(DEFAULT_INTEL_PCCS_URL)
    }
}

impl DefaultIntelCpuVerifier {
    /// Retrieve collateral from a PCCS-compatible base URL. This changes the
    /// collateral source while retaining Intel's cryptographic trust roots.
    pub fn new(pccs_url: impl Into<String>) -> Self {
        Self {
            pccs_url: pccs_url.into(),
            cache: Arc::new(VerifiedCache::new()),
        }
    }
}

#[async_trait]
impl IntelCpuVerifier for DefaultIntelCpuVerifier {
    async fn verify(
        &self,
        intel_quote: &str,
    ) -> Result<TdxQuoteVerificationResult, VerificationError> {
        self.verify_at(intel_quote, current_time).await
    }
}

/// Verify an Intel TDX quote using DCAP and expose the measurements required
/// by the shared model/Gateway verification flow.
pub async fn verify_tdx_quote(
    pccs_url: &str,
    intel_quote: &str,
) -> Result<TdxQuoteVerificationResult, VerificationError> {
    DefaultIntelCpuVerifier::new(pccs_url)
        .verify(intel_quote)
        .await
}

impl DefaultIntelCpuVerifier {
    async fn verify_at(
        &self,
        encoded: &str,
        now: impl FnOnce() -> Result<u64, VerificationError>,
    ) -> Result<TdxQuoteVerificationResult, VerificationError> {
        validate_verifier_url(&self.pccs_url, "pccs_url", false)?;
        let (raw, quote) = parse_quote(encoded)?;
        // Quotes without an embedded certificate chain need a quote-specific lookup.
        let chain = quote.raw_cert_chain().ok();
        let key = (
            quote.header.tee_type,
            chain.is_some(),
            sha256(chain.unwrap_or(&raw)),
        );
        let url = self.pccs_url.clone();
        let collateral = self
            .cache
            .get(key, async move {
                collateral::download(&url, &quote)
                    .await
                    .map(|(_, decoded)| decoded)
            })
            .await?;
        verify_collateral(&self.cache, &raw, collateral, now()?)
    }
}

fn current_time() -> Result<u64, VerificationError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| VerificationError::QuoteVerificationFailed {
            reason: "verifier_error",
        })
}

pub(crate) fn parse_quote(intel_quote: &str) -> Result<(Vec<u8>, Quote), VerificationError> {
    let quote_bytes =
        crate::utils::input_hex(intel_quote, "attestation.intel_quote").map_err(|_| {
            VerificationError::QuoteVerificationFailed {
                reason: "invalid_encoding",
            }
        })?;

    // Validate the quote before requesting collateral. Invalid quote bytes are
    // permanent local failures, not a retryable PCCS failure.
    let parsed =
        Quote::parse(&quote_bytes).map_err(|_| VerificationError::QuoteVerificationFailed {
            reason: "invalid_quote",
        })?;
    Ok((quote_bytes, parsed))
}

pub(crate) fn verify_with_collateral(
    quote_bytes: &[u8],
    collateral: &dcap_qvl::QuoteCollateralV3,
) -> Result<TdxQuoteVerificationResult, VerificationError> {
    let verified = verify(quote_bytes, collateral, current_time()?).map_err(|_| {
        VerificationError::QuoteVerificationFailed {
            reason: "verifier_error",
        }
    })?;
    quote_result(verified)
}

fn quote_result(
    verified: dcap_qvl::verify::VerifiedReport,
) -> Result<TdxQuoteVerificationResult, VerificationError> {
    let td10 = verified
        .report
        .as_td10()
        .ok_or(VerificationError::QuoteUnsupportedReportType)?;

    Ok(TdxQuoteVerificationResult {
        boot_measurements: TdxBootMeasurements {
            mr_td: td10.mr_td,
            rt_mr0: td10.rt_mr0,
            rt_mr1: td10.rt_mr1,
            rt_mr2: td10.rt_mr2,
        },
        tcb_status: parse_tcb_status(&verified.status)?,
        advisory_ids: verified.advisory_ids,
        debug_enabled: (td10.td_attributes[0] & 0x01) != 0,
        report_data: td10.report_data.to_vec(),
        mr_config_id: td10.mr_config_id.to_vec(),
        rt_mr3: td10.rt_mr3.to_vec(),
    })
}

type Key = (u32, bool, Vec<u8>);

fn verify_collateral(
    cache: &VerifiedCache<Key, dcap_qvl::QuoteCollateralV3>,
    raw: &[u8],
    collateral: Arc<Download<Key, dcap_qvl::QuoteCollateralV3>>,
    now: u64,
) -> Result<TdxQuoteVerificationResult, VerificationError> {
    let verified = verify(raw, &collateral.value, now).map_err(|error| {
        if format!("{error:#}")
            .to_ascii_lowercase()
            .contains("expired")
        {
            cache.evict(&collateral);
        }
        VerificationError::QuoteVerificationFailed {
            reason: "verifier_error",
        }
    })?;
    let result = quote_result(verified)?;
    cache.remember(collateral);
    Ok(result)
}

fn parse_tcb_status(status: &str) -> Result<TcbStatus, VerificationError> {
    match status {
        "UpToDate" => Ok(TcbStatus::UpToDate),
        "SWHardeningNeeded" => Ok(TcbStatus::SwHardeningNeeded),
        "ConfigurationNeeded" => Ok(TcbStatus::ConfigurationNeeded),
        "ConfigurationAndSWHardeningNeeded" => Ok(TcbStatus::ConfigurationAndSwHardeningNeeded),
        "OutOfDate" => Ok(TcbStatus::OutOfDate),
        "OutOfDateConfigurationNeeded" => Ok(TcbStatus::OutOfDateConfigurationNeeded),
        "TDRelaunchAdvised" => Ok(TcbStatus::TdRelaunchAdvised),
        "TDRelaunchAdvisedConfigurationNeeded" => {
            Ok(TcbStatus::TdRelaunchAdvisedConfigurationNeeded)
        }
        "Revoked" => Ok(TcbStatus::Revoked),
        "Unknown" => Ok(TcbStatus::Unknown),
        _ => Err(VerificationError::QuoteInvalidResult {
            reason: "unsupported_tcb_status".to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    #[tokio::test]
    async fn archives_only_pcs_materials_and_shares_verified_downloads_per_instance() {
        use crate::{CpuCollateral, GatewayCollateral, HardwareSources, IntelPcsResponse};
        let server = MockServer::start().await;
        let raw = super::collateral::tests::signed_fixture("+");
        let base = format!("{}/prefix", server.uri());
        let pck_path = "/prefix/sgx/certification/v4/pckcrl";
        Mock::given(path(pck_path))
            .respond_with(ResponseTemplate::new(503).insert_header("retry-after-ms", "0"))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        for (resource, response) in [
            (pck_path, raw.pck_crl),
            ("/prefix/tdx/certification/v4/tcb", raw.tcb_info),
            ("/prefix/tdx/certification/v4/qe/identity", raw.qe_identity),
            (
                "/prefix/sgx/certification/v4/rootcacrl",
                IntelPcsResponse {
                    body: raw.root_ca_crl,
                    headers: Default::default(),
                },
            ),
        ] {
            let reply = ResponseTemplate::new(200)
                .set_body_bytes(response.body)
                .insert_header("set-cookie", "unrelated=metadata")
                .append_headers(response.headers);
            Mock::given(method("GET"))
                .and(path(resource))
                .respond_with(reply)
                .expect(5)
                .mount(&server)
                .await;
        }
        let raw_quote = include_bytes!("../../../../test-fixtures/dcap/tdx_quote");
        let encoded = hex::encode(raw_quote);
        let verifier = DefaultIntelCpuVerifier::new(&base);
        let independent = DefaultIntelCpuVerifier::new(&base);
        let now = || Ok(1_751_328_000);
        for v in [&verifier, &verifier, &independent] {
            let claims = v.verify_at(&encoded, now).await.unwrap();
            assert_eq!(claims.tcb_status, TcbStatus::UpToDate);
        }
        assert_eq!(server.received_requests().await.unwrap().len(), 9);
        let sources = HardwareSources {
            pccs_url: Some(format!("{base}/tdx/certification/v4/")),
            ..Default::default()
        };
        let nonce = "ab".repeat(32);
        let report = crate::GatewayAttestation {
            signing_public_key: None,
            evidence: crate::AttestationEvidence {
                vm_config: None,
                nonce: nonce.clone(),
                signer: crate::SigningIdentity {
                    signing_algo: crate::SigningAlgo::Ed25519,
                    signing_address: "aa".repeat(32),
                },
                intel_quote: encoded,
                event_log: crate::AttestationEventLog::Entries(vec![]),
                app_compose: "{}".into(),
            },
            reported_quote_data: "".into(),
            spki_fingerprint: None,
        };
        let binding = crate::GatewayClientBinding {
            nonce,
            spki_fingerprint: None,
        };
        let materials = crate::fetch_gateway_collateral(&report, &binding, &sources)
            .await
            .unwrap();
        assert_eq!(server.received_requests().await.unwrap().len(), 13);
        let mut model = crate::ModelAttestation::from_dstack(
            binding.nonce.clone(),
            report.evidence.signer.clone(),
            "{}".into(),
            hex::encode(include_bytes!("../../../../test-fixtures/tdx-quote.scale")),
        );
        model.compose_manager_attestation = Some(crate::ComposeManagerAttestation {
            actions: vec![],
            actions_hash: String::new(),
            nonce: binding.nonce.clone(),
            intel_quote: report.evidence.intel_quote.clone(),
            event_log: report.evidence.event_log.clone(),
            reported_quote_data: None,
        });
        let model_binding = crate::ModelClientBinding {
            nonce: binding.nonce.clone(),
            key_mode: None,
            model_name: None,
            signing_algo: None,
        };
        let model_materials = crate::fetch_model_collateral(&model, &model_binding, &sources)
            .await
            .unwrap();
        assert!(matches!(model_materials.cpu, CpuCollateral::Intel(_)));
        assert!(matches!(
            model_materials.compose_manager,
            Some(CpuCollateral::Intel(_))
        ));
        assert_eq!(server.received_requests().await.unwrap().len(), 21);
        drop(server);
        let fetched = crate::FetchedGatewayAttestation {
            attestation: report,
            client_binding: binding,
            ohttp_attestation: None,
        };
        let bytes = serde_json::to_vec(&(fetched, materials)).unwrap();
        let (fetched, saved): (crate::FetchedGatewayAttestation, GatewayCollateral) =
            serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            fetched.client_binding.nonce,
            fetched.attestation.evidence.nonce
        );
        let CpuCollateral::Intel(pcs) = saved.cpu else {
            panic!("expected TDX")
        };
        assert!(pcs.pck_certificate.is_none());
        assert_eq!(pcs.tcb_info.headers.len(), 1);
        assert!(pcs.tcb_info.headers.contains_key("tcb-info-issuer-chain"));
        let decoded = pcs.dcap(&Quote::parse(raw_quote).unwrap()).unwrap();
        let report = verify(raw_quote, &decoded, now().unwrap()).unwrap();
        assert_eq!(report.status, "UpToDate");
    }

    #[test]
    fn evicts_expired_pck_crl_before_cache_ttl() {
        let raw = include_bytes!("../../../../test-fixtures/dcap/tdx_quote");
        let collateral = serde_json::from_slice(include_bytes!(
            "../../../../test-fixtures/dcap/tdx_quote_collateral.json"
        ))
        .unwrap();
        let cache = VerifiedCache::new();
        let key = (0, false, sha256(raw));
        let download = Download::new(key.clone(), collateral);
        const NEXT_UPDATE: u64 = 1_752_919_235;
        verify_collateral(&cache, raw, download.clone(), NEXT_UPDATE - 1).unwrap();
        assert!(cache.peek(&key).is_some());
        assert!(verify_collateral(&cache, raw, download, NEXT_UPDATE + 1).is_err());
        assert!(cache.peek(&key).is_none());
    }

    #[test]
    fn uses_the_official_intel_endpoint_by_default() {
        assert_eq!(
            DefaultIntelCpuVerifier::default().pccs_url,
            "https://api.trustedservices.intel.com"
        );
    }

    #[tokio::test]
    async fn requests_collateral_from_the_custom_pccs_base_url() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/proxy/sgx/certification/v4/pckcert"))
            .respond_with(ResponseTemplate::new(503).insert_header("Retry-After", "0"))
            .expect(6)
            .mount(&server)
            .await;

        // Structurally valid SGX quote with synthetic signatures and encrypted
        // PPID data: enough to request a PCK certificate, never to pass verification.
        let mut auth = vec![0; 64 + 64 + 384 + 64];
        auth.extend(0_u16.to_le_bytes()); // Empty QE authentication data.
        auth.extend(2_u16.to_le_bytes()); // Encrypted PPID-2048 certification.
        auth.extend(276_u32.to_le_bytes());
        auth.extend([0; 276]);
        let mut quote = vec![0; 48 + 384];
        quote[..2].copy_from_slice(&3_u16.to_le_bytes());
        quote.extend((auth.len() as u32).to_le_bytes());
        quote.extend(auth);
        let quote = hex::encode(quote);

        for suffix in ["/proxy", "/proxy/tdx/certification/v4/"] {
            let verifier = DefaultIntelCpuVerifier::new(format!("{}{suffix}", server.uri()));
            let error = verifier.verify(&quote).await.unwrap_err();
            assert!(matches!(
                error,
                VerificationError::QuoteCollateralUnavailable
            ));
        }
    }

    #[tokio::test]
    async fn rejects_invalid_quotes_before_contacting_the_custom_pccs() {
        let server = MockServer::start().await;
        let verifier = DefaultIntelCpuVerifier::new(server.uri());
        for (quote, expected) in [
            ("", "invalid_encoding"),
            ("0x", "invalid_encoding"),
            ("zz", "invalid_encoding"),
            ("00", "invalid_quote"),
        ] {
            let error = verifier.verify(quote).await.unwrap_err();
            assert!(matches!(
                error,
                VerificationError::QuoteVerificationFailed { reason } if reason == expected
            ));
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[test]
    fn rejects_an_unrecognized_tcb_status() {
        let error = parse_tcb_status("FutureStatus").unwrap_err();
        assert!(matches!(
            error,
            VerificationError::QuoteInvalidResult { ref reason }
                if reason == "unsupported_tcb_status"
        ));
    }
}
