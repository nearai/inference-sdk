//! Parse the verified snapshot and match Gateway and model measurements.
use super::{
    compose::{visit_compose_images, ComposeEntry, ComposeFile, ComposeSource},
    error,
    policy::{parse_time, timestamp, Decision, Window},
    require_evidence, GoldenMeasurementsMaterials, GoldenMeasurementsReport,
    GoldenMeasurementsResult, ISSUER, SCHEMA_VERSION,
};
use crate::{
    MeasuredDeployment, TdxBootMeasurements, VerificationError, VerifiedAttestationEvidence,
    VerifiedGatewayAttestation, VerifiedModelAttestation,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{hash_map::Entry, HashMap},
    sync::Arc,
    time::SystemTime,
};
use tokio::sync::Mutex;

#[derive(Debug, PartialEq)]
enum BootMeasurements {
    Tdx {
        mrtd: String,
        rtmr0: String,
        rtmr1: String,
        rtmr2: String,
    },
    Snp {
        measurement: String,
    },
}
#[derive(Debug, Deserialize)]
#[serde(try_from = "serde_json::Map<String, Value>")]
struct Shape {
    boot: BootMeasurements,
    vm_config: serde_json::Map<String, Value>,
    valid_from: Option<DateTime<Utc>>,
}

impl TryFrom<serde_json::Map<String, Value>> for Shape {
    type Error = &'static str;

    fn try_from(mut data: serde_json::Map<String, Value>) -> Result<Self, Self::Error> {
        let valid_from = data
            .remove("valid_from")
            .map(|v| v.as_str().and_then(timestamp).ok_or("invalid valid_from"))
            .transpose()?;
        let vm_config = match data.remove("vm_config") {
            None => serde_json::Map::new(),
            Some(Value::Object(cfg))
                if cfg
                    .values()
                    .all(|v| v.is_string() || v.is_boolean() || v.as_f64().is_some()) =>
            {
                cfg
            }
            _ => return Err("invalid VM constraints"),
        };
        // Allow new metadata, but exactly one complete set of platform measurements.
        let measurement = |name: &str| {
            data.get(name)
                .and_then(Value::as_str)
                .filter(|s| {
                    s.len() == 96 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
                })
                .map(str::to_owned)
                .ok_or("invalid boot measurement")
        };
        let boot = if data.contains_key("measurement") {
            if ["mrtd", "rtmr0", "rtmr1", "rtmr2"]
                .iter()
                .any(|key| data.contains_key(*key))
            {
                return Err("mixed platform measurements");
            }
            BootMeasurements::Snp {
                measurement: measurement("measurement")?,
            }
        } else {
            BootMeasurements::Tdx {
                mrtd: measurement("mrtd")?,
                rtmr0: measurement("rtmr0")?,
                rtmr1: measurement("rtmr1")?,
                rtmr2: measurement("rtmr2")?,
            }
        };
        Ok(Self {
            boot,
            vm_config,
            valid_from,
        })
    }
}
impl Shape {
    fn matches(&self, vm: &Value, boot: &BootMeasurements, now: DateTime<Utc>) -> bool {
        let cfg = &self.vm_config;
        self.valid_from.is_none_or(|start| start <= now)
            && &self.boot == boot
            && ["vcpus", "memory_bytes", "qemu", "gpus"]
                .iter()
                .all(|k| cfg.contains_key(*k))
            && cfg.iter().all(|(k, v)| {
                let key = match k.as_str() {
                    "vcpus" => "cpu_count",
                    "memory_bytes" => "memory_size",
                    "qemu" => "qemu_version",
                    "gpus" => "num_gpus",
                    "nvswitches" => "num_nvswitches",
                    name => name,
                };
                let Some(actual) = vm.get(key) else {
                    return false;
                };
                // Preserve exact integers outside the range representable by JSON clients using f64.
                actual == v
                    || actual
                        .as_f64()
                        .zip(v.as_f64())
                        .is_some_and(|(a, b)| a == b && a.abs() < 9_007_199_254_740_992.0)
            })
    }
}
#[derive(Debug, Deserialize)]
struct Os {
    #[serde(flatten)]
    window: Window,
    kind: String,
    shapes: Vec<Shape>,
}
#[derive(Debug, Deserialize)]
struct Keys {
    app_ids: HashMap<String, String>,
    accepted_mr_kms: Vec<String>,
}
#[derive(Debug, Deserialize)]
struct Signing {
    certificate_identity: String,
    oidc_issuer: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct Snapshot {
    #[serde(deserialize_with = "parse_time")]
    published_at: DateTime<Utc>,
    pub(super) compose_files: HashMap<String, ComposeFile>,
    environment: String,
    signing: Signing,
    keys: Keys,
    os_images: HashMap<String, Os>,
    pub(super) images: HashMap<String, HashMap<String, Window>>,
}

/// A verified production snapshot, cheaply cloned across Gateway and model policies.
#[derive(Clone, Debug)]
pub struct GoldenMeasurementsCatalog {
    pub(super) snapshot: Arc<Snapshot>,
    digest: Arc<str>,
    pub(super) materials: Arc<GoldenMeasurementsMaterials>,
    pub(super) file_indices: Arc<HashMap<String, usize>>,
    // A new signed snapshot owns a fresh download table, even if its digest is unchanged.
    pub(super) indexed: Arc<Mutex<HashMap<String, ComposeEntry>>>,
}

impl GoldenMeasurementsCatalog {
    pub(super) fn from_verified(
        catalog_json: &[u8],
        signature_bundle: &str,
        compose_files: Vec<Vec<u8>>,
        certificate_identity: &str,
    ) -> Result<Self, VerificationError> {
        #[derive(Deserialize)]
        struct Header {
            schema_version: f64,
        }
        let header: Header = serde_json::from_slice(catalog_json).map_err(|_| error("snapshot"))?;
        let schema_version = header.schema_version;
        // JSON 2 and 2.0 designate the same schema. Never round a fractional version.
        if !(1.0..=f64::from(u32::MAX)).contains(&schema_version) || schema_version.fract() != 0.0 {
            return Err(error("snapshot"));
        }
        let schema_version = schema_version as u32;
        if schema_version != SCHEMA_VERSION {
            return Err(VerificationError::UnsupportedGoldenSchemaVersion {
                actual: schema_version,
                supported: &[SCHEMA_VERSION],
            });
        }
        let s: Snapshot = serde_json::from_slice(catalog_json).map_err(|_| error("snapshot"))?;
        if s.environment != "prod"
            || s.signing.certificate_identity != certificate_identity
            || s.signing.oidc_issuer != ISSUER
            || ["cloud_api", "inference"]
                .iter()
                .any(|k| s.keys.app_ids.get(*k).is_none_or(String::is_empty))
            || s.os_images.values().any(|os| os.kind.is_empty())
            || s.compose_files
                .values()
                .any(|f| f.path.is_empty() || f.repo.is_empty() || f.commit.is_empty())
        {
            return Err(error("snapshot"));
        }
        let mut catalog = Self {
            snapshot: Arc::new(s),
            digest: hex::encode(Sha256::digest(catalog_json)).into(),
            materials: Arc::new(GoldenMeasurementsMaterials {
                catalog_json: catalog_json.into(),
                signature_bundle: signature_bundle.into(),
                compose_files: Vec::new(),
            }),
            file_indices: Arc::default(),
            indexed: Arc::default(),
        };
        for bytes in compose_files {
            catalog.add_compose_file(hex::encode(Sha256::digest(&bytes)), bytes);
        }
        Ok(catalog)
    }

    pub(super) fn add_compose_file(&mut self, digest: String, bytes: Vec<u8>) {
        if let Entry::Vacant(slot) = Arc::make_mut(&mut self.file_indices).entry(digest) {
            let files = &mut Arc::make_mut(&mut self.materials).compose_files;
            slot.insert(files.len());
            files.push(bytes);
        }
    }

    /// Copy the original signed bytes, Sigstore bundle and Compose files for offline replay.
    pub fn export_materials(&self) -> GoldenMeasurementsMaterials {
        self.materials.as_ref().clone()
    }

    /// SHA-256 of the original signed bytes, in lowercase hex.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub(super) fn check(
        &self,
        decision: &mut Decision,
        kind: &str,
        boot: Option<&TdxBootMeasurements>,
        d: &MeasuredDeployment,
        config: Option<&str>,
    ) -> Result<(), VerificationError> {
        let s = &self.snapshot;
        let m = &d.runtime_measurements;
        let now = decision.now;
        if m.app_id.as_deref().is_none_or(str::is_empty)
            || m.app_id.as_ref() != s.keys.app_ids.get(kind)
            || (m.snp_launch_measurement.is_none()
                && !m
                    .mr_kms
                    .as_ref()
                    .is_some_and(|k| !k.is_empty() && s.keys.accepted_mr_kms.contains(k)))
        {
            return Err(error("keys"));
        }
        let mut vm: Value =
            serde_json::from_str(config.unwrap_or_default()).map_err(|_| error("shape"))?;
        let (hash, expected) = match (boot, m.snp_launch_measurement.as_deref()) {
            (Some(tdx), None) => (
                m.os_image_hash.as_deref(),
                BootMeasurements::Tdx {
                    mrtd: hex::encode(tdx.mr_td),
                    rtmr0: hex::encode(tdx.rt_mr0),
                    rtmr1: hex::encode(tdx.rt_mr1),
                    rtmr2: hex::encode(tdx.rt_mr2),
                },
            ),
            (None, Some(digest))
                if kind == "inference"
                    && digest.len() == 96
                    && digest
                        .bytes()
                        .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) =>
            {
                // dstack encodes the SNP launch inputs as a JSON string inside vm_config.
                let mut inputs = vm["sev_snp_measurement"]
                    .as_str()
                    .and_then(|s| serde_json::from_str::<serde_json::Map<_, _>>(s).ok())
                    .unwrap_or_default();
                let fields = vm.as_object_mut().ok_or_else(|| error("shape"))?;
                for key in ["vcpu_type", "guest_features"] {
                    fields.remove(key);
                    if let Some(value) = inputs.remove(key) {
                        fields.insert(key.into(), value);
                    }
                }
                // The reported hash selects a catalog entry. Only the signed launch digest proves a match.
                (
                    vm["os_image_hash"].as_str(),
                    BootMeasurements::Snp {
                        measurement: digest.to_owned(),
                    },
                )
            }
            _ => return Err(error("shape")),
        };
        let os = hash
            .filter(|h| !h.is_empty())
            .and_then(|h| s.os_images.get(h))
            .filter(|os| os.kind == kind && decision.active(&os.window, "os_image"))
            .ok_or_else(|| error("os_image"))?;
        if !os.shapes.iter().any(|sh| sh.matches(&vm, &expected, now)) {
            return Err(error("shape"));
        }
        let app: Value = serde_json::from_str(&d.app_compose).map_err(|_| error("image"))?;
        let text = app["docker_compose_file"]
            .as_str()
            .ok_or_else(|| error("image"))?;
        let has_manager = visit_compose_images(text, false, |name, digest| {
            self.check_image(decision, name, digest)
        })?;
        if kind == "inference" && has_manager && d.compose_manager.is_none() {
            return Err(error("missing_manager"));
        }
        Ok(())
    }

    pub(super) fn check_image(
        &self,
        decision: &mut Decision,
        name: &str,
        digest: &str,
    ) -> Result<(), VerificationError> {
        let window = self
            .snapshot
            .images
            .get(name)
            .and_then(|entries| entries.get(digest));
        if window.is_some_and(|w| decision.active(w, "image")) {
            Ok(())
        } else {
            Err(error("image"))
        }
    }
}

impl GoldenMeasurementsCatalog {
    async fn report(
        &self,
        decision: &mut Decision,
        source: ComposeSource,
        v: &VerifiedAttestationEvidence,
        config: Option<&str>,
        kind: &str,
    ) -> Result<GoldenMeasurementsReport, VerificationError> {
        self.check(
            decision,
            kind,
            v.boot_measurements.as_ref(),
            &v.deployment,
            config,
        )?;
        let measurements = &v.deployment.runtime_measurements;
        let is_snp = measurements.snp_launch_measurement.is_some();
        let mut result = GoldenMeasurementsReport {
            boot: "verified",
            mr_kms: if is_snp { "unavailable" } else { "verified" },
            compose_manager: None,
            compose_files: vec![],
        };
        let Some(manager) = &v.deployment.compose_manager else {
            return Ok(result);
        };
        if is_snp {
            return Err(error("unsupported_snp_manager"));
        }
        let id = measurements.instance_id.as_deref();
        if !id.is_some_and(|id| {
            id.len() == 40
                && id.bytes().all(|b| b.is_ascii_hexdigit())
                && manager
                    .runtime_measurements
                    .instance_id
                    .as_deref()
                    .is_some_and(|other| id.eq_ignore_ascii_case(other))
        }) {
            return Err(error("instance_binding"));
        }
        for (hash, file) in self.check_active_files(&manager.actions, decision)? {
            self.check_compose(decision, hash, file, source).await?;
            result.compose_files.push(hash.to_string());
        }
        result.compose_files.sort();
        result.compose_manager = Some("verified");
        Ok(result)
    }
    pub(super) async fn match_reports(
        &self,
        gateway: &VerifiedGatewayAttestation,
        models: &[VerifiedModelAttestation],
        source: ComposeSource,
    ) -> Result<GoldenMeasurementsResult, VerificationError> {
        require_evidence(gateway, models)?;
        let mut decision = Decision::new();
        let gateway = self
            .report(
                &mut decision,
                source,
                &gateway.evidence,
                gateway.report.evidence.vm_config.as_deref(),
                "cloud_api",
            )
            .await?;
        let mut reports = Vec::with_capacity(models.len());
        for m in models {
            reports.push(
                self.report(
                    &mut decision,
                    source,
                    &m.evidence,
                    m.report.evidence.vm_config.as_deref(),
                    "inference",
                )
                .await?,
            );
        }
        decision.finish(SystemTime::now().into())?;
        Ok(GoldenMeasurementsResult {
            schema_version: SCHEMA_VERSION,
            digest: self.digest().to_owned(),
            published_at: self.snapshot.published_at,
            gateway,
            models: reports,
        })
    }
}
