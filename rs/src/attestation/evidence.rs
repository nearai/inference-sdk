use crate::{SigningIdentity, TcbStatus, TdxBootMeasurements};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// dstack event-log data as returned by the attestation endpoint.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AttestationEventLog {
    Json(String),
    Entries(Vec<Value>),
}

/// Evidence shared by NEAR model and Gateway attestations.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AttestationEvidence {
    pub vm_config: Option<String>,
    pub nonce: String,
    pub signer: SigningIdentity,
    pub intel_quote: String,
    pub event_log: AttestationEventLog,
    pub app_compose: String,
}

/// Raw model-serving TEE evidence returned through NEAR AI Cloud.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ModelAttestation {
    pub dstack_attestation: Option<String>,
    pub key_mode: Option<String>,
    pub model_name: Option<String>,
    /// X-Wing encryption key authenticated alongside the model signing key.
    pub encryption_public_key: Option<String>,
    /// Signing key, also used for classical model encryption.
    pub signing_public_key: Option<String>,
    pub compose_manager_attestation: Option<crate::ComposeManagerAttestation>,
    pub evidence: AttestationEvidence,
    /// Optional server-declared copy of quote report data. An absent value
    /// becomes `None` at the Cloud API response boundary.
    pub reported_quote_data: Option<String>,
    /// NVIDIA evidence is optional for model deployments which do not expose it.
    /// Absent evidence is represented as `None`.
    pub nvidia_payload: Option<String>,
}

impl ModelAttestation {
    /// Construct an unverified model report from a dstack envelope.
    pub fn from_dstack(
        nonce: String,
        signer: SigningIdentity,
        app_compose: String,
        dstack_attestation: String,
    ) -> Self {
        Self {
            evidence: AttestationEvidence {
                nonce,
                signer,
                app_compose,
                vm_config: None,
                intel_quote: String::new(),
                event_log: AttestationEventLog::Entries(vec![]),
            },
            dstack_attestation: Some(dstack_attestation),
            key_mode: None,
            model_name: None,
            signing_public_key: None,
            encryption_public_key: None,
            compose_manager_attestation: None,
            reported_quote_data: None,
            nvidia_payload: None,
        }
    }
}

/// Raw NEAR AI Cloud Gateway evidence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct GatewayAttestation {
    /// ML-DSA signing key authenticated by the Gateway quote.
    pub signing_public_key: Option<String>,
    pub evidence: AttestationEvidence,
    /// SPKI fingerprint reported by the Gateway when evidence was fetched with
    /// `include_spki_fingerprint`. The quote authenticates this value only in
    /// the TLS-bound report-data layout.
    pub spki_fingerprint: Option<String>,
    /// Gateway reports always advertise the quote report-data copy.
    pub reported_quote_data: String,
}

/// Deployment measurements authenticated by Intel TDX or AMD SEV-SNP evidence.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RuntimeMeasurements {
    pub app_id: Option<String>,
    pub mr_kms: Option<String>,
    pub instance_id: Option<String>,
    pub snp_launch_measurement: Option<String>,
    pub os_image_hash: Option<String>,
    pub compose_hash: Option<String>,
}

/// Compose configuration and runtime measurements authenticated by a quote.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MeasuredDeployment {
    pub compose_manager: Option<crate::VerifiedComposeManagerAttestation>,
    pub app_compose: String,
    pub runtime_measurements: RuntimeMeasurements,
}

/// Measurements and signer identity established by a successful attestation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedAttestationEvidence {
    pub boot_measurements: Option<TdxBootMeasurements>,
    pub signer: SigningIdentity,
    /// Intel verifier verdict. SNP uses UpToDate and empty advisories for compatibility.
    /// The built-in SNP verifier checks a firmware baseline. Custom verifiers own that check.
    pub tcb_status: TcbStatus,
    pub advisory_ids: Vec<String>,
    pub deployment: MeasuredDeployment,
}

/// TLS information authenticated for a Gateway report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GatewayTlsBinding {
    /// The attestation omitted an SPKI fingerprint, so only the signer-and-
    /// nonce report-data layout was verified.
    None,
    /// The quote-bound TLS fingerprint matched the peer observed by the
    /// client for this evidence request.
    Attested { spki_fingerprint: String },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GpuEvidenceStatus {
    NotProvided,
    Verified,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedModelAttestation {
    /// Routing pin for the verified ML-DSA and X-Wing key pair and model.
    pub model_key_id: Option<String>,
    pub report: std::sync::Arc<ModelAttestation>,
    pub signing_public_key: Option<String>,
    pub evidence: VerifiedAttestationEvidence,
    pub gpu_evidence: GpuEvidenceStatus,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedGatewayAttestation {
    pub report: std::sync::Arc<GatewayAttestation>,
    pub evidence: VerifiedAttestationEvidence,
    pub tls_binding: GatewayTlsBinding,
}

/// Expected model-key mode selected by the caller before requesting evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ModelKeyMode {
    /// A regular classical model key.
    Standard,
    /// A process-scoped key or X-Wing and ML-DSA pair.
    Ephemeral,
}
