//! Raw Intel PCS/PCCS responses for a single TDX quote.
use crate::{
    transport::retry::{fetch_material, material_deadline},
    VerificationError,
};
use anyhow::{anyhow, ensure, Context, Result};
use dcap_qvl::{intel, quote::Quote, QuoteCollateralV3};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::collections::BTreeMap;
use tokio::time::Instant;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntelCollateralParams {
    pub fmspc: String,
    pub ca: String,
}

/// Read PCS lookup parameters from the embedded PCK chain without verifying the quote.
pub fn parse_intel_collateral_params(encoded: &str) -> Result<IntelCollateralParams> {
    let bytes = crate::utils::decode_hex(encoded).map_err(|_| anyhow!("invalid quote encoding"))?;
    let quote = Quote::parse(&bytes)?;
    Ok(IntelCollateralParams {
        fmspc: hex::encode(intel::quote_fmspc(&quote)?),
        ca: intel::quote_ca(&quote)?.as_id_str().to_owned(),
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntelPcsResponse {
    pub body: Vec<u8>,
    pub headers: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntelTdxCollateral {
    pub pck_crl: IntelPcsResponse,
    pub tcb_info: IntelPcsResponse,
    pub qe_identity: IntelPcsResponse,
    pub root_ca_crl: Vec<u8>,
    pub pck_certificate: Option<IntelPcsResponse>,
}

impl IntelPcsResponse {
    fn check_pck_tcb(&self, quote: &Quote) -> Result<()> {
        let params = quote.encrypted_ppid_params()?;
        for (name, value) in &self.headers {
            if name.eq_ignore_ascii_case("SGX-TCBm") {
                let level = hex::decode(value)?;
                ensure!(
                    level.len() == 18
                        && level[..16] == params.cpusvn
                        && level[16..] == params.pcesvn.to_le_bytes(),
                    "SGX-TCBm does not match the quote"
                );
            }
        }
        Ok(())
    }

    fn issuer(&self, names: &[&str]) -> Result<String> {
        for name in names {
            if let Some((_, value)) = self
                .headers
                .iter()
                .find(|(key, value)| key.eq_ignore_ascii_case(name) && !value.is_empty())
            {
                return Ok(percent_decode_str(value)
                    .decode_utf8()?
                    .replace("-----BEGIN+CERTIFICATE-----", "-----BEGIN CERTIFICATE-----")
                    .replace("-----END+CERTIFICATE-----", "-----END CERTIFICATE-----"));
            }
        }
        Err(anyhow!("missing {} header", names[0]))
    }
}

// Preserve the signed JSON text; parsing it into a map and reserializing can
// change the bytes that Intel signed.
#[derive(Deserialize)]
struct TcbDocument<'a> {
    #[serde(rename = "tcbInfo", borrow)]
    info: &'a RawValue,
    signature: String,
}

#[derive(Deserialize)]
struct QeDocument<'a> {
    #[serde(rename = "enclaveIdentity", borrow)]
    identity: &'a RawValue,
    signature: String,
}

fn crl(raw: &[u8]) -> Result<Vec<u8>> {
    ensure!(!raw.is_empty(), "missing CRL");
    if let Ok(text) = std::str::from_utf8(raw) {
        if let Ok(decoded) = hex::decode(text.trim()) {
            ensure!(!decoded.is_empty(), "missing CRL");
            return Ok(decoded);
        }
    }
    ensure!(raw[0] == 0x30, "invalid CRL encoding");
    Ok(raw.to_vec())
}

impl IntelTdxCollateral {
    pub(crate) fn dcap(&self, quote: &Quote) -> Result<QuoteCollateralV3> {
        let tcb: TcbDocument =
            serde_json::from_slice(&self.tcb_info.body).context("invalid TCB info")?;
        let qe: QeDocument =
            serde_json::from_slice(&self.qe_identity.body).context("invalid QE identity")?;
        let pck_certificate_chain = self
            .pck_certificate
            .as_ref()
            .map(|pck| -> Result<String> {
                pck.check_pck_tcb(quote)?;
                Ok(format!(
                    "{}\n{}",
                    std::str::from_utf8(&pck.body)?.trim_end(),
                    pck.issuer(&["SGX-PCK-Certificate-Issuer-Chain"])?
                ))
            })
            .transpose()?;
        Ok(QuoteCollateralV3 {
            pck_crl_issuer_chain: self.pck_crl.issuer(&["SGX-PCK-CRL-Issuer-Chain"])?,
            root_ca_crl: crl(&self.root_ca_crl)?,
            pck_crl: crl(&self.pck_crl.body)?,
            tcb_info_issuer_chain: self
                .tcb_info
                .issuer(&["TCB-Info-Issuer-Chain", "SGX-TCB-Info-Issuer-Chain"])?,
            tcb_info: tcb.info.get().into(),
            tcb_info_signature: hex::decode(tcb.signature)?,
            qe_identity_issuer_chain: self
                .qe_identity
                .issuer(&["SGX-Enclave-Identity-Issuer-Chain"])?,
            qe_identity: qe.identity.get().into(),
            qe_identity_signature: hex::decode(qe.signature)?,
            pck_certificate_chain,
        })
    }
}

/// Use the same raw PCS responses and decoder for online checks and offline replay.
/// The PCK, CRL, TCB and QE requests share a single deadline.
pub(crate) async fn download(
    base: &str,
    quote: &Quote,
) -> Result<(IntelTdxCollateral, QuoteCollateralV3), VerificationError> {
    download_pcs(base, quote)
        .await
        .map_err(|_| VerificationError::QuoteCollateralUnavailable)
}

async fn download_pcs(
    base: &str,
    quote: &Quote,
) -> Result<(IntelTdxCollateral, QuoteCollateralV3)> {
    let deadline = material_deadline();
    let client = reqwest::Client::builder()
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let base = base.trim_end_matches('/');
    let base = base
        .strip_suffix("/sgx/certification/v4")
        .or_else(|| base.strip_suffix("/tdx/certification/v4"))
        .unwrap_or(base);
    let sgx = format!("{base}/sgx/certification/v4");
    let tee = if quote.header.is_sgx() {
        sgx.clone()
    } else {
        format!("{base}/tdx/certification/v4")
    };
    let (fmspc, ca, pck_certificate) = if quote.raw_cert_chain().is_ok() {
        (intel::quote_fmspc(quote)?, intel::quote_ca(quote)?, None)
    } else {
        let params = quote.encrypted_ppid_params()?;
        let url = format!(
            "{sgx}/pckcert?qeid={}&encrypted_ppid={}&cpusvn={}&pcesvn={}&pceid={}",
            hex::encode_upper(quote.qeid()),
            hex::encode_upper(params.encrypted_ppid),
            hex::encode_upper(params.cpusvn),
            hex::encode_upper(params.pcesvn.to_le_bytes()),
            hex::encode_upper(params.pceid),
        );
        let pck = get(
            &client,
            deadline,
            &url,
            &["sgx-pck-certificate-issuer-chain", "sgx-tcbm"],
        )
        .await?;
        pck.check_pck_tcb(quote)?;
        let leaf = crate::hardware::certificate::cert_der(&pck.body)?;
        (
            intel::parse_pck_extension(&leaf)?.fmspc,
            intel::pck_ca(&leaf)?,
            Some(pck),
        )
    };
    let pck_crl = get(
        &client,
        deadline,
        &format!("{sgx}/pckcrl?ca={}&encoding=der", ca.as_id_str()),
        &["sgx-pck-crl-issuer-chain"],
    )
    .await?;
    let tcb_info = get(
        &client,
        deadline,
        &format!("{tee}/tcb?fmspc={}", hex::encode_upper(fmspc)),
        &["sgx-tcb-info-issuer-chain", "tcb-info-issuer-chain"],
    )
    .await?;
    let qe_identity = get(
        &client,
        deadline,
        &format!("{tee}/qe/identity?update=standard"),
        &["sgx-enclave-identity-issuer-chain"],
    )
    .await?;
    // Never follow a distribution point supplied by unverified evidence.
    let proxied = if base == crate::DEFAULT_INTEL_PCCS_URL {
        None
    } else {
        get(&client, deadline, &format!("{sgx}/rootcacrl"), &[])
            .await
            .ok()
    };
    let root_ca_crl = match proxied {
        Some(response) => response.body,
        None => {
            get(
                &client,
                deadline,
                "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der",
                &[],
            )
            .await?
            .body
        }
    };
    let raw = IntelTdxCollateral {
        pck_crl,
        tcb_info,
        qe_identity,
        root_ca_crl,
        pck_certificate,
    };
    let decoded = raw.dcap(quote)?;
    Ok((raw, decoded))
}

async fn get(
    client: &reqwest::Client,
    deadline: Instant,
    url: &str,
    names: &[&str],
) -> Result<IntelPcsResponse> {
    let response = fetch_material(client.get(url), Some(deadline))
        .await
        .map_err(|_| anyhow!("PCS request failed"))?;
    ensure!(
        response.status == reqwest::StatusCode::OK,
        "incomplete PCS response"
    );
    // Archive only Intel issuer chains and the selected TCB, never proxy metadata.
    let mut headers = BTreeMap::new();
    for name in names {
        let mut values = response.headers.get_all(*name).iter();
        if let Some(value) = values.next() {
            ensure!(values.next().is_none(), "ambiguous PCS header");
            headers.insert((*name).to_owned(), value.to_str()?.to_owned());
        }
    }
    Ok(IntelPcsResponse {
        body: response.body.to_vec(),
        headers,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[tokio::test]
    async fn retry_after_must_fit_the_time_left_after_the_first_pcs_resource() {
        use tokio::time::{advance, pause, resume, timeout, Duration};
        use wiremock::{matchers::path, Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(path("/sgx/certification/v4/pckcrl"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes([0x30]))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/tdx/certification/v4/tcb"))
            .respond_with(ResponseTemplate::new(503).insert_header("Retry-After", "10"))
            .expect(1)
            .mount(&server)
            .await;
        let quote =
            Quote::parse(include_bytes!("../../../../test-fixtures/dcap/tdx_quote")).unwrap();
        let base = server.uri();
        let mut pending = Box::pin(download(&base, &quote));
        pause();
        assert!(futures_util::poll!(&mut pending).is_pending());
        advance(Duration::from_secs(25)).await;
        resume();
        // Five seconds remain across both requests. Neither a retry nor a wait
        // until the overall deadline is warranted.
        let result = timeout(Duration::from_secs(2), pending).await.unwrap();
        assert!(matches!(
            result,
            Err(VerificationError::QuoteCollateralUnavailable)
        ));
    }

    #[test]
    fn original_pcs_responses_verify_the_signed_tdx_fixture() {
        for space in ["%20", "+"] {
            let raw = signed_fixture(space);
            let quote = include_bytes!("../../../../test-fixtures/dcap/tdx_quote");
            let collateral = raw.dcap(&Quote::parse(quote).unwrap()).unwrap();
            let report = dcap_qvl::verify::verify(quote, &collateral, 1_751_328_000).unwrap();
            assert_eq!(report.status, "UpToDate");
        }
    }

    pub(crate) fn signed_fixture(space: &str) -> IntelTdxCollateral {
        let sample: QuoteCollateralV3 = serde_json::from_str(include_str!(
            "../../../../test-fixtures/dcap/tdx_quote_collateral.json"
        ))
        .unwrap();
        let response = |body, name: &str, chain: &str| IntelPcsResponse {
            body,
            headers: [(
                name.into(),
                percent_encoding::utf8_percent_encode(chain, percent_encoding::NON_ALPHANUMERIC)
                    .to_string()
                    .replace("%20", space)
                    .replace("%2B", "+"),
            )]
            .into(),
        };
        let signed = |field, document: &str, signature| {
            format!(
                r#"{{"signature":"{}","{field}":{document}}}"#,
                hex::encode(signature)
            )
            .into_bytes()
        };
        IntelTdxCollateral {
            pck_crl: response(
                sample.pck_crl,
                "sgx-pck-crl-issuer-chain",
                &sample.pck_crl_issuer_chain,
            ),
            root_ca_crl: hex::encode(sample.root_ca_crl).into_bytes(),
            tcb_info: response(
                signed("tcbInfo", &sample.tcb_info, sample.tcb_info_signature),
                "TCB-Info-Issuer-Chain",
                &sample.tcb_info_issuer_chain,
            ),
            qe_identity: response(
                signed(
                    "enclaveIdentity",
                    &sample.qe_identity,
                    sample.qe_identity_signature,
                ),
                "SGX-Enclave-Identity-Issuer-Chain",
                &sample.qe_identity_issuer_chain,
            ),
            pck_certificate: None,
        }
    }
}
