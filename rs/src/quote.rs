use crate::errors::VerificationError;
use crate::types::{IntelCpuVerifier, TcbStatus, TdxBootMeasurements, TdxQuoteVerificationResult};
use crate::util::{decode_hex, sha256, validate_verifier_url};
use crate::verified_cache::{Download, VerifiedCache};
use async_trait::async_trait;
use dcap_qvl::collateral::CollateralClient;
use dcap_qvl::quote::Quote;
use dcap_qvl::verify::verify;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_INTEL_PCCS_URL: &str = "https://api.trustedservices.intel.com";

/// Built-in Intel TDX quote verifier, using Intel's official PCS endpoint by default.
#[derive(Clone, Debug)]
pub struct DefaultIntelCpuVerifier {
    pccs_url: String,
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
        }
    }
}

#[async_trait]
impl IntelCpuVerifier for DefaultIntelCpuVerifier {
    async fn verify(
        &self,
        intel_quote: &str,
    ) -> Result<TdxQuoteVerificationResult, VerificationError> {
        verify_tdx_quote(&self.pccs_url, intel_quote).await
    }
}

/// Verify an Intel TDX quote using DCAP and expose the measurements required
/// by the shared model/Gateway verification flow.
pub async fn verify_tdx_quote(
    pccs_url: &str,
    intel_quote: &str,
) -> Result<TdxQuoteVerificationResult, VerificationError> {
    validate_verifier_url(pccs_url, "pccs_url", false)?;
    let (quote_bytes, quote) = parse_quote(intel_quote)?;
    // DCAP includes the platform's PCK chain in the returned collateral.
    // Without an embedded chain, only reuse it for the exact same quote.
    let chain = quote.raw_cert_chain().ok();
    let key = (
        pccs_url.to_owned(),
        chain.map(|_| quote.header.tee_type),
        sha256(chain.unwrap_or(&quote_bytes)),
    );
    let raw = quote_bytes.clone();
    let url = pccs_url.to_owned();
    let collateral = CACHE
        .get(key, async move {
            CollateralClient::with_default_http(&url)
                .map_err(|_| VerificationError::QuoteCollateralUnavailable)?
                .fetch(&raw)
                .await
                .map_err(|_| VerificationError::QuoteCollateralUnavailable)
        })
        .await?;
    let verified = verify_collateral(&quote_bytes, collateral, current_time()?)?;
    quote_result(verified)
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
        decode_hex(intel_quote).map_err(|_| VerificationError::QuoteVerificationFailed {
            reason: "invalid_encoding",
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

type Key = (String, Option<u32>, Vec<u8>);
static CACHE: VerifiedCache<Key, dcap_qvl::QuoteCollateralV3> = VerifiedCache::new();

fn verify_collateral(
    raw: &[u8],
    collateral: Arc<Download<Key, dcap_qvl::QuoteCollateralV3>>,
    now: u64,
) -> Result<dcap_qvl::verify::VerifiedReport, VerificationError> {
    let verified = verify(raw, &collateral.value, now).map_err(|error| {
        if format!("{error:#}")
            .to_ascii_lowercase()
            .contains("expired")
        {
            CACHE.evict(&collateral);
        }
        VerificationError::QuoteVerificationFailed {
            reason: "verifier_error",
        }
    })?;
    CACHE.remember(collateral);
    Ok(verified)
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

    #[test]
    fn evicts_expired_pck_crl_before_cache_ttl() {
        let raw = include_bytes!("../../go/internal/dcap/testdata/tdx_quote");
        let collateral = serde_json::from_slice(include_bytes!(
            "../../go/internal/dcap/testdata/tdx_quote_collateral.json"
        ))
        .unwrap();
        let key = ("expiry".to_owned(), None, sha256(raw));
        let download = Download::new(key.clone(), collateral);
        const NEXT_UPDATE: u64 = 1_752_919_235;
        verify_collateral(raw, download.clone(), NEXT_UPDATE - 1).unwrap();
        assert!(CACHE.peek(&key).is_some());
        assert!(verify_collateral(raw, download, NEXT_UPDATE + 1).is_err());
        assert!(CACHE.peek(&key).is_none());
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
            .respond_with(ResponseTemplate::new(503))
            .expect(2)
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
        for (quote, expected) in [("zz", "invalid_encoding"), ("00", "invalid_quote")] {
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
