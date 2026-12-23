//! AMD SEV-SNP hardware verification and KDS collateral for Turin.
mod certificates;
mod report;

use anyhow::Result;
use report::Report;
use serde::{Deserialize, Serialize};

/// Unverified SNP report and its embedded certificates, in wire order.
/// The chain is empty when certificates must be obtained separately.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnpReportEvidence {
    pub report: Vec<u8>,
    pub cert_chain: Vec<Vec<u8>>,
}

/// Authenticated SNP fields used to bind the request and measured deployment.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    #[serde(with = "hex::serde")]
    pub report_data: [u8; 64],
    #[serde(with = "hex::serde")]
    pub host_data: [u8; 32],
    #[serde(with = "hex::serde")]
    pub measurement: [u8; 48],
}

#[derive(Serialize)]
pub struct CollateralPaths {
    pub crl_path: String,
    pub vcek_path: Option<String>,
    pub chain_path: Option<String>,
}

pub struct Collateral<'a> {
    pub crl: &'a [u8],
    pub chain: Option<&'a [u8]>,
    pub vcek: Option<&'a [u8]>,
}

impl SnpReportEvidence {
    pub(crate) fn collateral_paths(&self) -> Result<CollateralPaths> {
        let report = Report::parse(&self.report)?;
        let fetch_certs = self.cert_chain.is_empty();
        Ok(CollateralPaths {
            crl_path: "/vcek/v1/Turin/crl".into(),
            vcek_path: fetch_certs.then(|| report.vcek_path()).transpose()?,
            chain_path: fetch_certs.then(|| "/vcek/v1/Turin/cert_chain".into()),
        })
    }

    pub(crate) fn verify_report(&self, collateral: Collateral<'_>, now: u64) -> Result<Claims> {
        let report = Report::parse(&self.report)?;
        let key = certificates::verify(&self.cert_chain, collateral, &report, now)?;
        report.authenticate(&key)
    }
}
