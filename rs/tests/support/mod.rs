// Each integration-test binary uses a different subset of these shared fixtures.
#![allow(dead_code)]

use async_trait::async_trait;
use ed25519_dalek::Signer;
use nearai_inference_sdk::{
    AttestationEventLog, AttestationEvidence, CompletionSignature, CompletionSignatureKind,
    DeploymentProvenanceStatus, GatewayAttestation, GpuEvidenceStatus, IntelCpuVerifier,
    ModelAttestation, NvidiaGpuVerifier, SigningAlgo, SigningIdentity, TcbStatus,
    TdxBootMeasurements, TdxQuoteVerificationResult, VerificationError,
    VerifiedAttestationEvidence, VerifiedGatewayAttestation, VerifiedModelAttestation,
};
use sha2::Digest;

const BOOT_MEASUREMENTS: TdxBootMeasurements = TdxBootMeasurements {
    mr_td: [1; 48],
    rt_mr0: [2; 48],
    rt_mr1: [3; 48],
    rt_mr2: [4; 48],
};

pub const NONCE: &str = "1111111111111111111111111111111111111111111111111111111111111111";
pub const ECDSA_ADDRESS: &str = "2222222222222222222222222222222222222222";
pub const TLS_FINGERPRINT: &str =
    "3333333333333333333333333333333333333333333333333333333333333333";
pub const APP_COMPOSE: &str = "{\"services\":{\"model\":\"example@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}";

#[derive(Clone)]
pub struct FixtureIntelCpuVerifier(pub TdxQuoteVerificationResult);

#[async_trait]
impl IntelCpuVerifier for FixtureIntelCpuVerifier {
    async fn verify(
        &self,
        _intel_quote: &str,
    ) -> Result<TdxQuoteVerificationResult, VerificationError> {
        Ok(self.0.clone())
    }
}

pub struct FixtureGpuVerifier;

#[async_trait]
impl NvidiaGpuVerifier for FixtureGpuVerifier {
    async fn verify(&self, _payload: &str) -> Result<(), VerificationError> {
        Ok(())
    }
}

pub fn runtime_events(events: &[(&str, &str)]) -> (Vec<serde_json::Value>, Vec<u8>) {
    let mut entries = Vec::new();
    let mut replay = vec![0; 48];
    for (event, payload) in events {
        let digest = sha2::Sha384::new()
            .chain_update(0x0800_0001_u32.to_le_bytes())
            .chain_update(format!(":{event}:"))
            .chain_update(hex::decode(payload).unwrap())
            .finalize();
        replay = sha2::Sha384::new()
            .chain_update(replay)
            .chain_update(digest)
            .finalize()
            .to_vec();
        entries.push(serde_json::json!({
            "imr": 3, "event_type": 0x0800_0001_u32, "event": event,
            "event_payload": payload, "digest": hex::encode(digest),
        }));
    }
    (entries, replay)
}

pub fn boot_events() -> Vec<serde_json::Value> {
    runtime_events(&[("system-ready", "")]).0
}

pub fn model_attestation(nvidia_payload: Option<&str>) -> ModelAttestation {
    let report_data = hex::encode(model_quote(TcbStatus::UpToDate).report_data);
    ModelAttestation {
        dstack_attestation: None,
        key_mode: None,
        model_name: None,
        signing_public_key: None,
        encryption_public_key: None,
        compose_manager_attestation: None,
        evidence: AttestationEvidence {
            vm_config: None,
            nonce: NONCE.to_owned(),
            signer: SigningIdentity {
                signing_algo: SigningAlgo::Ecdsa,
                signing_address: ECDSA_ADDRESS.to_owned(),
            },
            intel_quote: "fixture".to_owned(),
            event_log: AttestationEventLog::Entries(boot_events()),
            app_compose: APP_COMPOSE.to_owned(),
        },
        reported_quote_data: Some(report_data),
        nvidia_payload: nvidia_payload.map(ToOwned::to_owned),
    }
}

pub fn gateway_attestation() -> GatewayAttestation {
    let quote = gateway_tls_quote(TcbStatus::UpToDate);
    let reported_quote_data = hex::encode(&quote.report_data);
    GatewayAttestation {
        signing_public_key: None,
        evidence: AttestationEvidence {
            vm_config: None,
            nonce: NONCE.to_owned(),
            signer: SigningIdentity {
                signing_algo: SigningAlgo::Ecdsa,
                signing_address: ECDSA_ADDRESS.to_owned(),
            },
            intel_quote: "fixture".to_owned(),
            event_log: AttestationEventLog::Entries(boot_events()),
            app_compose: APP_COMPOSE.to_owned(),
        },
        spki_fingerprint: Some(TLS_FINGERPRINT.to_owned()),
        reported_quote_data,
    }
}

pub fn gateway_attestation_without_tls_binding() -> GatewayAttestation {
    let quote = model_quote(TcbStatus::UpToDate);
    let reported_quote_data = hex::encode(&quote.report_data);
    GatewayAttestation {
        signing_public_key: None,
        evidence: AttestationEvidence {
            vm_config: None,
            nonce: NONCE.to_owned(),
            signer: SigningIdentity {
                signing_algo: SigningAlgo::Ecdsa,
                signing_address: ECDSA_ADDRESS.to_owned(),
            },
            intel_quote: "fixture".to_owned(),
            event_log: AttestationEventLog::Entries(boot_events()),
            app_compose: APP_COMPOSE.to_owned(),
        },
        spki_fingerprint: None,
        reported_quote_data,
    }
}

pub fn model_quote(tcb_status: TcbStatus) -> TdxQuoteVerificationResult {
    quote_with_report_data(signer_nonce_report_data(), tcb_status)
}

pub fn gateway_tls_quote(tcb_status: TcbStatus) -> TdxQuoteVerificationResult {
    let mut input = hex::decode(ECDSA_ADDRESS).expect("fixture address is hexadecimal");
    input.extend(hex::decode(TLS_FINGERPRINT).expect("fixture fingerprint is hexadecimal"));
    quote_with_report_data(sha256_bytes(&input), tcb_status)
}

fn signer_nonce_report_data() -> Vec<u8> {
    let mut report_data = hex::decode(ECDSA_ADDRESS).expect("fixture address is hexadecimal");
    report_data.extend([0u8; 12]);
    report_data
}

fn quote_with_report_data(
    mut report_data: Vec<u8>,
    tcb_status: TcbStatus,
) -> TdxQuoteVerificationResult {
    report_data.extend(hex::decode(NONCE).expect("fixture nonce is hexadecimal"));

    let mut mr_config_id = vec![0x01];
    mr_config_id.extend(sha256_bytes(APP_COMPOSE.as_bytes()));
    mr_config_id.extend([0u8; 15]);

    TdxQuoteVerificationResult {
        tcb_status,
        advisory_ids: vec![],
        debug_enabled: false,
        report_data,
        mr_config_id,
        boot_measurements: BOOT_MEASUREMENTS,
        rt_mr3: runtime_events(&[("system-ready", "")]).1,
    }
}

pub fn signed_signature(
    signing_key: &ed25519_dalek::SigningKey,
    kind: CompletionSignatureKind,
    signed_text: String,
    signer: SigningIdentity,
) -> CompletionSignature {
    CompletionSignature {
        kind,
        signature: hex::encode(signing_key.sign(signed_text.as_bytes()).to_bytes()),
        signed_text,
        signer,
    }
}

pub fn verified_model_attestation(signer: SigningIdentity) -> VerifiedModelAttestation {
    let mut report = model_attestation(None);
    report.evidence.signer = signer.clone();
    VerifiedModelAttestation {
        model_key_id: None,
        report: report.into(),
        signing_public_key: None,
        evidence: verified_evidence(signer),
        gpu_evidence: GpuEvidenceStatus::NotProvided,
    }
}

pub fn verified_gateway_attestation(signer: SigningIdentity) -> VerifiedGatewayAttestation {
    let mut report = gateway_attestation();
    report.evidence.signer = signer.clone();
    VerifiedGatewayAttestation {
        report: report.into(),
        evidence: verified_evidence(signer),
        tls_binding: nearai_inference_sdk::GatewayTlsBinding::Attested {
            spki_fingerprint: TLS_FINGERPRINT.to_owned(),
        },
    }
}

fn verified_evidence(signer: SigningIdentity) -> VerifiedAttestationEvidence {
    VerifiedAttestationEvidence {
        boot_measurements: Some(BOOT_MEASUREMENTS),
        signer,
        tcb_status: TcbStatus::UpToDate,
        advisory_ids: vec![],
        deployment: nearai_inference_sdk::MeasuredDeployment {
            compose_manager: None,
            app_compose: APP_COMPOSE.to_owned(),
            runtime_measurements: Default::default(),
        },
        deployment_provenance: DeploymentProvenanceStatus::NotChecked,
    }
}

pub fn sha256_bytes(value: impl AsRef<[u8]>) -> Vec<u8> {
    sha2::Sha256::digest(value.as_ref()).to_vec()
}

pub fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(sha256_bytes(value))
}
