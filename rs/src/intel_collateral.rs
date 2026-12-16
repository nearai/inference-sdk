//! Raw Intel PCS/PCCS responses for a single TDX quote.
use anyhow::{anyhow, ensure, Context, Result};
use dcap_qvl::{intel, quote::Quote, QuoteCollateralV3};
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use serde_json::value::RawValue;
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
pub struct IntelCollateralParams {
    pub fmspc: String,
    pub ca: String,
}

/// Read PCS lookup parameters from the embedded PCK chain without verifying the quote.
pub fn parse_intel_collateral_params(encoded: &str) -> Result<IntelCollateralParams> {
    let bytes = crate::util::decode_hex(encoded).map_err(|_| anyhow!("invalid quote encoding"))?;
    let quote = Quote::parse(&bytes)?;
    Ok(IntelCollateralParams {
        fmspc: hex::encode(intel::quote_fmspc(&quote)?),
        ca: intel::quote_ca(&quote)?.as_id_str().to_owned(),
    })
}

#[derive(Clone, Debug)]
pub struct IntelPcsResponse {
    pub body: Vec<u8>,
    pub headers: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct IntelTdxCollateral {
    pub pck_crl: IntelPcsResponse,
    pub tcb_info: IntelPcsResponse,
    pub qe_identity: IntelPcsResponse,
    pub root_ca_crl: Vec<u8>,
    pub pck_certificate: Option<IntelPcsResponse>,
}

impl IntelPcsResponse {
    fn issuer(&self, names: &[&str]) -> Result<String> {
        for name in names {
            if let Some((_, value)) = self
                .headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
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
                for (name, value) in &pck.headers {
                    if name.eq_ignore_ascii_case("SGX-TCBm") {
                        let params = quote.encrypted_ppid_params()?;
                        let level = hex::decode(value)?;
                        ensure!(
                            level.len() == 18
                                && level[..16] == params.cpusvn
                                && level[16..] == params.pcesvn.to_le_bytes(),
                            "SGX-TCBm does not match the quote"
                        );
                    }
                }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_pcs_responses_verify_the_signed_tdx_fixture() {
        for space in ["%20", "+"] {
            verify_signed_fixture(space);
        }
    }

    fn verify_signed_fixture(space: &str) {
        let sample: QuoteCollateralV3 = serde_json::from_str(include_str!(
            "../../go/internal/dcap/testdata/tdx_quote_collateral.json"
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
        let raw = IntelTdxCollateral {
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
        };
        let quote = include_bytes!("../../go/internal/dcap/testdata/tdx_quote");
        let collateral = raw.dcap(&Quote::parse(quote).unwrap()).unwrap();
        let report = dcap_qvl::verify::verify(quote, &collateral, 1_751_328_000).unwrap();
        assert_eq!(report.status, "UpToDate");
    }
}
