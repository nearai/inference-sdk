use super::{HardwareClaims, Measurements, Prepared, Snp};
use crate::snp::{self, Collateral};
use anyhow::{ensure, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};

impl Snp {
    pub(super) fn prepare(&self) -> Result<Prepared> {
        snp::collateral_paths(&self.report, &self.cert_chain).map(Prepared::SevSnp)
    }

    pub(super) fn verify_report(
        &self,
        collateral: Collateral<'_>,
        now: u64,
    ) -> Result<HardwareClaims> {
        snp::verify_report(&self.report, &self.cert_chain, collateral, now)
            .map(HardwareClaims::SevSnp)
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
        app_id: Option<String>,
        instance_id: Option<String>,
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
    // Only the exact HOST_DATA-bound document authenticates these SNP identities.
    let identity = |id: String| {
        (id.len() == 40 && id.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| id.to_ascii_lowercase())
    };
    Ok(Measurements {
        app_id: config.app_id.and_then(identity),
        instance_id: config.instance_id.and_then(identity),
        snp_launch_measurement: Some(hex::encode(measurement)),
        os_image_hash: None,
        compose_hash: Some(compose_hash),
        ..Default::default()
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
