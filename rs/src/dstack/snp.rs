use super::{HardwareClaims, Measurements, Prepared, Snp};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use stogas_sev_snp::{
    self as amd, guest_policy, kds, platform_info, CertificateTable, Endorsements, Report,
    SigningKey, TcbVersion,
};

// Turin family 1Ah, model 02h, stepping 01h: SEV firmware 1.58.10 and
// microcode 0x0B002176. Other CPU steppings need their own reference values.
const TURIN_MIN_TCB: TcbVersion = TcbVersion {
    fmc: Some(1),
    bootloader: 3,
    tee: 3,
    snp: 8,
    microcode: 118,
};

fn check_firmware(report: &Report) -> Result<()> {
    ensure!(
        report.cpuid() == Some([0x1a, 0x02, 0x01]),
        "unsupported SNP CPU stepping"
    );
    // The verified VCEK binds reported_tcb, which cannot exceed current_tcb
    // under the AMD SEV-SNP Firmware ABI, sections 2.3 and 3.4.
    ensure!(
        [
            report.reported_tcb(),
            report.committed_tcb(),
            report.launch_tcb()
        ]
        .iter()
        .all(|tcb| tcb.at_least(TURIN_MIN_TCB)),
        "SNP firmware below minimum TCB"
    );
    Ok(())
}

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
    fn check_signing_key(report: &Report) -> Result<()> {
        ensure!(
            report.signing_key() == SigningKey::Vcek && !report.mask_chip_key(),
            "expected an unmasked SNP VCEK report"
        );
        Ok(())
    }

    pub(super) fn prepare(&self) -> Result<Prepared> {
        let report = Report::parse(&self.report)?;
        Self::check_signing_key(&report)?;
        check_firmware(&report)?;
        let product = report.product().context("missing signed CPU type")?;
        let vcek_path = if self.cert_chain.is_empty() {
            Some(kds::vcek_path(
                product,
                report.chip_id(),
                report.reported_tcb(),
            )?)
        } else {
            None
        };
        let chain_path = if vcek_path.is_some() {
            Some(kds::certificate_chain_path(product, SigningKey::Vcek)?)
        } else {
            None
        };
        Ok(Prepared::SevSnp {
            crl_path: kds::crl_path(product),
            vcek_path,
            chain_path,
        })
    }

    pub(super) fn verify_report(
        &self,
        collateral: Collateral<'_>,
        now: u64,
    ) -> Result<HardwareClaims> {
        let (ask, vcek);
        let mut certs = match &self.cert_chain[..] {
            [] => {
                ask = cert_der(collateral.chain.context("missing AMD signing chain")?)?;
                Endorsements {
                    leaf: collateral.vcek.context("missing VCEK")?,
                    intermediate: Some(&ask),
                    ..Default::default()
                }
            }
            [table] => CertificateTable::parse(table)?.endorsements(SigningKey::Vcek)?,
            [a, v] => {
                ask = cert_der(a)?;
                vcek = cert_der(v)?;
                Endorsements {
                    intermediate: Some(&ask),
                    leaf: &vcek,
                    ..Default::default()
                }
            }
            _ => bail!("invalid SNP certificate chain"),
        };
        certs.crl = Some(collateral.crl);
        let rules = amd::Policy {
            vmpl: Some(0),
            require_crl: true,
            signers: vec![SigningKey::Vcek],
            ..Default::default()
        };
        let verified = amd::verify(&self.report, &certs, &rules, now)?;
        let report = verified.report();
        Self::check_signing_key(report)?;
        let policy_bits = report.guest_policy();
        let info = report.platform_info();
        ensure!(
            (policy_bits & guest_policy::SMT != 0 || info & platform_info::SMT_EN == 0)
                && (policy_bits & guest_policy::RAPL_DIS == 0
                    || info & platform_info::RAPL_DIS != 0)
                && (policy_bits & guest_policy::CIPHERTEXT_HIDING == 0
                    || info & platform_info::CIPHERTEXT_HIDING_EN != 0),
            "SNP platform policy mismatch"
        );
        check_firmware(report)?;
        Ok(HardwareClaims::SevSnp {
            report_data: *report.report_data(),
            host_data: *report.host_data(),
            measurement: *report.measurement(),
        })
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
