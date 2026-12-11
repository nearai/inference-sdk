use super::{Measurements, Prepared, Snp};
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use stogas_sev_snp::{
    self as amd, guest_policy, kds, platform_info, CertificateTable, Endorsements, Report,
    SigningKey, TcbVersion,
};

/// Trusted dstack launches and per-CPU minimum security versions.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnpPolicy {
    pub launches: Vec<SnpLaunch>,
    pub minimum_tcbs: Vec<MinimumTcb>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnpLaunch {
    pub measurement: String,
    pub os_image_hash: String,
    pub compose_hash: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MinimumTcb {
    pub cpuid: String,
    #[serde(flatten)]
    pub components: TcbVersion,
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

    pub(super) fn verify(
        &self,
        collateral: Collateral<'_>,
        policy: &SnpPolicy,
        now: u64,
        report_data: [u8; 64],
    ) -> Result<Measurements> {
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
        let expected_host_data = Sha256::new()
            .chain_update(b"dstack-mr-config-v3:\0")
            .chain_update(self.mr_config.as_bytes())
            .finalize()
            .into();
        let rules = amd::Policy {
            report_data: Some(report_data),
            host_data: Some(expected_host_data),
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
        let [family, model, step] = report
            .cpuid()
            .context("missing signed CPU type")?
            .map(u32::from);
        let cpuid =
            ((family - 15) << 20) | ((model >> 4) << 16) | (15 << 8) | ((model & 15) << 4) | step;
        let cpuid = format!("{cpuid:08x}");
        let mut floors = policy
            .minimum_tcbs
            .iter()
            .filter(|floor| floor.cpuid.eq_ignore_ascii_case(&cpuid))
            .peekable();
        // The verified VCEK binds reported_tcb, which cannot exceed current_tcb
        // under the AMD SEV-SNP Firmware ABI, sections 2.3 and 3.4.
        ensure!(
            floors.peek().is_some()
                && floors.all(|floor| (family != 0x1a || floor.components.fmc.is_some())
                    && [
                        report.reported_tcb(),
                        report.committed_tcb(),
                        report.launch_tcb()
                    ]
                    .iter()
                    .all(|v| v.at_least(floor.components))),
            "missing or unmet minimum SNP TCB"
        );
        #[derive(Deserialize)]
        struct Config {
            version: u8,
            compose_hash: String,
        }
        let config: Config = serde_json::from_str(&self.mr_config)?;
        ensure!(
            config.version == 3,
            "invalid SNP HOST_DATA document version"
        );
        let compose_hash = config.compose_hash.to_ascii_lowercase();
        ensure!(
            hex::decode(&compose_hash)?.len() == 32,
            "invalid SNP compose hash"
        );
        let measurement = hex::encode(report.measurement());
        let launch = policy
            .launches
            .iter()
            .find(|l| {
                l.measurement.eq_ignore_ascii_case(&measurement)
                    && l.compose_hash.eq_ignore_ascii_case(&compose_hash)
            })
            .context("unapproved SNP launch")?;
        let _: [u8; 32] = hex::decode(&launch.os_image_hash)?
            .try_into()
            .ok()
            .context("invalid OS image hash")?;
        Ok(Measurements {
            os_image_hash: Some(launch.os_image_hash.to_ascii_lowercase()),
            compose_hash: Some(compose_hash),
        })
    }
}
