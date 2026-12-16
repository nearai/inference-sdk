mod certificates;
mod report;

use super::{HardwareClaims, Measurements, Prepared, Snp};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use report::Report;
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub struct Collateral<'a> {
    pub crl: &'a [u8],
    pub chain: Option<&'a [u8]>,
    pub vcek: Option<&'a [u8]>,
}

pub(super) fn cert_der(input: &[u8]) -> Result<Vec<u8>> {
    if input.starts_with(b"-----BEGIN CERTIFICATE-----") {
        let pem = std::str::from_utf8(input)?.trim();
        let body = pem
            .strip_prefix("-----BEGIN CERTIFICATE-----")
            .and_then(|s| {
                s.split_once("-----END CERTIFICATE-----")
                    .map(|(cert, _)| cert)
            })
            .context("invalid PEM certificate")?;
        Ok(STANDARD.decode(body.split_ascii_whitespace().collect::<String>())?)
    } else {
        Ok(input.to_vec())
    }
}

impl Snp {
    pub(super) fn prepare(&self) -> Result<Prepared> {
        let report = Report::parse(&self.report)?;
        let fetch_certs = self.cert_chain.is_empty();
        Ok(Prepared::SevSnp {
            crl_path: "/vcek/v1/Turin/crl".into(),
            vcek_path: fetch_certs.then(|| report.vcek_path()).transpose()?,
            chain_path: fetch_certs.then(|| "/vcek/v1/Turin/cert_chain".into()),
        })
    }

    pub(super) fn verify_report(
        &self,
        collateral: Collateral<'_>,
        now: u64,
    ) -> Result<HardwareClaims> {
        let report = Report::parse(&self.report)?;
        let key = certificates::verify(&self.cert_chain, collateral, &report, now)?;
        report.authenticate(&key)
    }

    pub(super) fn verify_snp_deployment(
        &self,
        host_data: &[u8; 32],
        measurement: &[u8; 48],
        app_compose: &str,
    ) -> Result<Measurements> {
        let expected_host_data: [u8; 32] = Sha256::new()
            .chain_update(b"dstack-mr-config-v3:\0")
            .chain_update(self.mr_config.as_bytes())
            .finalize()
            .into();
        ensure!(*host_data == expected_host_data, "SNP HOST_DATA mismatch");
        let measured = deployment_measurements(&self.mr_config, measurement)?;
        let expected = hex::encode(Sha256::digest(app_compose.as_bytes()));
        ensure!(
            measured.compose_hash.as_ref() == Some(&expected),
            "compose does not match SNP HOST_DATA"
        );
        Ok(measured)
    }
}

fn deployment_measurements(mr_config: &str, measurement: &[u8; 48]) -> Result<Measurements> {
    #[derive(Deserialize)]
    struct Config {
        version: u8,
        key_provider: String,
        compose_hash: String,
    }
    let config: Config = serde_json::from_str(mr_config)?;
    ensure!(
        config.version == 3,
        "invalid SNP HOST_DATA document version"
    );
    ensure!(
        config.key_provider == "kms",
        "expected dstack KMS key provider"
    );
    let compose_hash = config.compose_hash.to_ascii_lowercase();
    ensure!(
        hex::decode(&compose_hash)?.len() == 32,
        "invalid SNP compose hash"
    );
    ensure!(
        measurement.iter().any(|&b| b != 0),
        "empty SNP launch measurement"
    );
    Ok(Measurements {
        snp_launch_measurement: Some(hex::encode(measurement)),
        os_image_hash: None,
        compose_hash: Some(compose_hash),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_signed_launch_and_compose_only_for_kms_deployments() {
        let compose = "11".repeat(32);
        let config = |provider| {
            serde_json::json!({
                "version": 3, "key_provider": provider, "compose_hash": compose,
                "app_epoch": 1,
            })
            .to_string()
        };
        let launch = [0x22; 48];
        let measured = deployment_measurements(&config("kms"), &launch).unwrap();
        assert_eq!(measured.compose_hash, Some(compose.clone()));
        assert_eq!(measured.snp_launch_measurement, Some(hex::encode(launch)));
        assert_eq!(measured.os_image_hash, None);
        assert!(deployment_measurements(&config("none"), &launch).is_err());
        assert!(deployment_measurements(&config("kms"), &[0; 48]).is_err());
    }
}
