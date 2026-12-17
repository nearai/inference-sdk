//! Decode the versioned proof returned by dstack Attest.
mod snp;

use crate::snp::{Claims, Collateral, CollateralPaths};
use anyhow::{bail, ensure, Context, Result};
use parity_scale_codec::Decode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};
use std::io::Cursor;

#[derive(Debug, Serialize)]
pub struct CheckFailure {
    pub code: &'static str,
    pub reason: &'static str,
}

impl std::fmt::Display for CheckFailure {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(fmt, "{}: {}", self.code, self.reason)
    }
}
impl std::error::Error for CheckFailure {}

fn check(ok: bool, code: &'static str, reason: &'static str) -> Result<()> {
    if !ok {
        return Err(CheckFailure { code, reason }.into());
    }
    Ok(())
}

const MAX_EVIDENCE: usize = 10 << 20;
const RUNTIME_EVENT: u32 = 0x0800_0001;

#[cfg_attr(test, derive(Serialize))]
#[derive(Decode, Deserialize)]
struct Event {
    event: String,
    #[serde(with = "serde_bytes")]
    payload: Vec<u8>,
    #[codec(skip)]
    #[serde(default)]
    version: Option<u32>,
}

impl Event {
    fn preimage(&self) -> Result<Vec<u8>> {
        match self.version.unwrap_or(1) {
            1 => {
                ensure!(!self.event.contains(':'), "ambiguous V1 runtime event name");
                Ok([
                    RUNTIME_EVENT.to_le_bytes().as_slice(),
                    b":",
                    self.event.as_bytes(),
                    b":",
                    &self.payload,
                ]
                .concat())
            }
            2 => Ok(serde_json::to_vec(&serde_json::json!({
                "name": self.event, "payload": hex::encode(&self.payload), "type": RUNTIME_EVENT
            }))?),
            _ => bail!("unsupported runtime event version"),
        }
    }
}

#[cfg_attr(test, derive(Serialize))]
#[derive(Decode, Deserialize)]
struct PlatformEvent {
    #[serde(rename = "imr")]
    _imr: u32,
    event_type: u32,
    #[serde(default, with = "serde_bytes")]
    digest: Vec<u8>,
    event: String,
    #[serde(with = "serde_bytes")]
    event_payload: Vec<u8>,
    #[codec(skip)]
    #[serde(default)]
    version: Option<u32>,
    #[codec(skip)]
    preimage: Option<String>,
}

#[cfg_attr(test, derive(Serialize))]
#[derive(Decode, Deserialize)]
struct Tdx {
    #[serde(with = "serde_bytes")]
    quote: Vec<u8>,
    event_log: Vec<PlatformEvent>,
}

#[cfg_attr(test, derive(Serialize))]
#[derive(Decode, Deserialize)]
struct Snp {
    #[serde(with = "serde_bytes")]
    report: Vec<u8>,
    cert_chain: Vec<Vec<u8>>,
    mr_config: String,
}

#[cfg_attr(test, derive(Serialize))]
#[derive(Deserialize)]
#[serde(tag = "kind", content = "data")]
enum Platform {
    #[serde(rename = "tdx")]
    Tdx(Tdx),
    #[serde(rename = "sev-snp")]
    Snp(Snp),
}

#[cfg_attr(test, derive(Serialize))]
#[derive(Deserialize)]
#[serde(tag = "kind", content = "data")]
enum Stack {
    #[serde(rename = "dstack")]
    Dstack {
        #[serde(with = "serde_bytes")]
        report_data: Vec<u8>,
        runtime_events: Vec<Event>,
        #[serde(rename = "config")]
        _config: String,
    },
}

#[cfg_attr(test, derive(Serialize))]
#[derive(Deserialize)]
struct Envelope {
    version: u32,
    platform: Platform,
    stack: Stack,
}

pub struct Evidence {
    platform: Platform,
    report_data: [u8; 64],
    runtime_events: Vec<Event>,
}

impl Evidence {
    pub fn decode(encoded: &str) -> Result<Self> {
        ensure!(
            encoded.len() <= MAX_EVIDENCE * 2,
            "oversized dstack attestation"
        );
        let bytes = hex::decode(encoded).context("invalid dstack attestation hex")?;
        let evidence = Self::decode_envelope(&bytes)?;
        if let Platform::Snp(snp) = &evidence.platform {
            let header = snp
                .report
                .get(..4)
                .context("truncated SNP report version")?;
            let version = u32::from_le_bytes(header.try_into()?);
            ensure!(
                version == 5,
                "unsupported dstack SNP report version {version}: expected 5"
            );
        }
        Ok(evidence)
    }

    fn decode_envelope(bytes: &[u8]) -> Result<Self> {
        match bytes {
            [0, tag, rest @ ..] => {
                let mut tail = rest;
                let platform = match tag {
                    0 => Platform::Tdx(Tdx::decode(&mut tail)?),
                    3 => Platform::Snp(Snp::decode(&mut tail)?),
                    _ => bail!("unsupported SCALE platform"),
                };
                let runtime_events = Vec::<Event>::decode(&mut tail)?;
                let report_data = <[u8; 64]>::decode(&mut tail)?;
                String::skip(&mut tail)?;
                ensure!(tail.is_empty(), "trailing SCALE data");
                Ok(Self {
                    platform,
                    report_data,
                    runtime_events,
                })
            }
            [0x80..=0x8f | 0xde | 0xdf, ..] => {
                let mut reader = Cursor::new(bytes);
                let wire: Envelope = rmp_serde::from_read(&mut reader)?;
                ensure!(
                    wire.version == 1 && reader.position() == bytes.len() as u64,
                    "invalid MessagePack envelope"
                );
                let Stack::Dstack {
                    report_data,
                    runtime_events,
                    ..
                } = wire.stack;
                Ok(Self {
                    platform: wire.platform,
                    report_data: report_data
                        .try_into()
                        .ok()
                        .context("expected 64-byte report_data")?,
                    runtime_events,
                })
            }
            _ => bail!("unsupported dstack attestation encoding"),
        }
    }

    pub fn prepare(&self) -> Result<Prepared> {
        match &self.platform {
            Platform::Tdx(tdx) => {
                ensure!(!tdx.quote.is_empty(), "missing Intel quote");
                Ok(Prepared::Tdx {
                    quote: hex::encode(&tdx.quote),
                })
            }
            Platform::Snp(snp) => snp.prepare(),
        }
    }

    pub fn verify_snp_report(
        &self,
        collateral: Collateral<'_>,
        now: u64,
    ) -> Result<HardwareClaims> {
        let Platform::Snp(snp) = &self.platform else {
            bail!("expected AMD evidence")
        };
        snp.verify_report(collateral, now)
    }

    /// Claims must come from the DCAP verifier or verify_snp_report.
    pub fn verify_deployment(
        &self,
        claims: &HardwareClaims,
        app_compose: &str,
    ) -> Result<Measurements> {
        let report_data = claims.report_data();
        check(
            report_data.len() == 64,
            "binding.report_data_invalid",
            "wrong_length",
        )?;
        check(
            report_data == self.report_data,
            "binding.report_data_mismatch",
            "stack_report_data",
        )?;
        match (&self.platform, claims) {
            (
                Platform::Tdx(tdx),
                HardwareClaims::Tdx {
                    rtmr3,
                    mr_config_id,
                    ..
                },
            ) => self.verify_tdx_deployment(tdx, rtmr3, mr_config_id, app_compose),
            (Platform::Snp(snp), HardwareClaims::SevSnp(claims)) => {
                snp.verify_snp_deployment(&claims.host_data, &claims.measurement, app_compose)
            }
            _ => bail!("hardware claims do not match the attestation platform"),
        }
    }

    fn verify_tdx_deployment(
        &self,
        tdx: &Tdx,
        rtmr3: &[u8],
        mr_config_id: &[u8],
        app_compose: &str,
    ) -> Result<Measurements> {
        for event in &tdx.event_log {
            if event.event_type == RUNTIME_EVENT && event.version == Some(2) {
                let preimage = Event {
                    event: event.event.clone(),
                    payload: event.event_payload.clone(),
                    version: event.version,
                }
                .preimage()?;
                ensure!(
                    event
                        .preimage
                        .as_deref()
                        .and_then(|p| hex::decode(p).ok())
                        .as_deref()
                        == Some(preimage.as_slice())
                        && Sha384::digest(&preimage).as_slice() == event.digest,
                    "invalid V2 platform event preimage"
                );
            }
        }
        let mut replay = [0u8; 48];
        let mut measurements = Measurements::default();
        let mut boot = true;
        for event in &self.runtime_events {
            let digest = Sha384::digest(event.preimage()?);
            replay = Sha384::new()
                .chain_update(replay)
                .chain_update(digest)
                .finalize()
                .into();
            if boot {
                let slot = match event.event.as_str() {
                    "system-ready" => {
                        boot = false;
                        continue;
                    }
                    "app-id" | "instance-id" | "mr-kms" => {
                        let field = match event.event.as_str() {
                            "app-id" => &mut measurements.app_id,
                            "instance-id" => &mut measurements.instance_id,
                            _ => &mut measurements.mr_kms,
                        };
                        ensure!(field.is_none(), "duplicate boot measurement");
                        *field = Some(hex::encode(&event.payload));
                        continue;
                    }
                    "os-image-hash" => &mut measurements.os_image_hash,
                    "compose-hash" => &mut measurements.compose_hash,
                    _ => continue,
                };
                ensure!(
                    slot.is_none() && event.payload.len() == 32,
                    "invalid boot measurement"
                );
                *slot = Some(hex::encode(&event.payload));
            }
        }
        check(
            rtmr3.len() == 48,
            "measurement.rtmr3_mismatch",
            "wrong_length",
        )?;
        check(!boot, "measurement.rtmr3_mismatch", "no_events")?;
        check(
            rtmr3 == replay,
            "measurement.rtmr3_mismatch",
            "replay_mismatch",
        )?;
        let compose = Sha256::digest(app_compose.as_bytes());
        check(
            mr_config_id.len() == 48,
            "measurement.mrconfigid_invalid",
            "wrong_length",
        )?;
        if let Some(hash) = &measurements.compose_hash {
            check(
                *hash == hex::encode(compose),
                "measurement.app_compose_mrconfigid_mismatch",
                "compose_hash",
            )?;
        }
        match mr_config_id[0] {
            1 => check(
                mr_config_id[1..33] == compose[..],
                "measurement.app_compose_mrconfigid_mismatch",
                "compose_hash",
            )?,
            2 | 3 => ensure!(
                measurements.compose_hash.is_some(),
                "missing measured compose hash"
            ),
            _ => check(
                false,
                "measurement.mrconfigid_invalid",
                "unsupported_version",
            )?,
        }
        Ok(measurements)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum HardwareClaims {
    Tdx {
        #[serde(with = "hex::serde")]
        report_data: Vec<u8>,
        #[serde(with = "hex::serde")]
        rtmr3: Vec<u8>,
        #[serde(with = "hex::serde")]
        mr_config_id: Vec<u8>,
    },
    SevSnp(Claims),
}

impl HardwareClaims {
    pub fn report_data(&self) -> &[u8] {
        match self {
            Self::Tdx { report_data, .. } => report_data,
            Self::SevSnp(claims) => &claims.report_data,
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Prepared {
    Tdx { quote: String },
    SevSnp(CollateralPaths),
}

#[derive(Default, Serialize, Deserialize)]
pub struct Measurements {
    pub app_id: Option<String>,
    pub mr_kms: Option<String>,
    pub instance_id: Option<String>,
    pub snp_launch_measurement: Option<String>,
    pub os_image_hash: Option<String>,
    pub compose_hash: Option<String>,
}

#[cfg(test)]
mod tests;
