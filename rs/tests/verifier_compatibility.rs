#![allow(deprecated)]

mod support;

use async_trait::async_trait;
use nearai_inference_sdk::*;
use support::{
    gateway_attestation_without_tls_binding, model_attestation, model_quote, FixtureGpuVerifier,
    FixtureIntelCpuVerifier, NONCE,
};

struct Unused;

#[async_trait]
impl TdxQuoteVerifier for Unused {
    async fn verify(&self, _: &str) -> Result<TdxQuoteVerificationResult, VerificationError> {
        panic!("legacy Intel verifier called despite cpu.intel")
    }
}

#[async_trait]
impl GpuEvidenceVerifier for Unused {
    async fn verify(&self, _: &str) -> Result<(), VerificationError> {
        panic!("legacy NVIDIA verifier called despite gpu.nvidia")
    }
}

#[test]
fn legacy_constructors_produce_the_same_verifiers() {
    let _: DefaultIntelCpuVerifier = DefaultTdxQuoteVerifier::new(DEFAULT_INTEL_PCCS_URL);
    let _: DefaultNvidiaGpuVerifier = NrasGpuEvidenceVerifier::new(DEFAULT_NVIDIA_NRAS_URL)
        .with_jwks_url(DEFAULT_NVIDIA_JWKS_URL);
}

#[tokio::test]
async fn grouped_verifiers_override_only_the_corresponding_legacy_field() {
    let intel = FixtureIntelCpuVerifier(model_quote(TcbStatus::UpToDate));
    let report = model_attestation(Some(&format!(r#"{{"nonce":"{NONCE}"}}"#)));
    let binding = ModelClientBinding {
        nonce: NONCE.to_owned(),
        model_name: None,
        signing_algo: None,
        key_mode: None,
    };
    for (new_intel, new_nvidia) in [(true, false), (false, true), (true, true)] {
        let verified = verify_model_attestation(
            &report,
            &binding,
            None,
            ModelAttestationVerifiers {
                cpu: CpuVerifiers {
                    intel: new_intel.then_some(&intel),
                    ..Default::default()
                },
                gpu: GpuVerifiers {
                    nvidia: new_nvidia.then_some(&FixtureGpuVerifier),
                },
                tdx_quote: Some(if new_intel { &Unused } else { &intel }),
                gpu_evidence: Some(if new_nvidia {
                    &Unused
                } else {
                    &FixtureGpuVerifier
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(verified.gpu_evidence, GpuEvidenceStatus::Verified);
    }
    verify_gateway_attestation(
        &gateway_attestation_without_tls_binding(),
        &GatewayClientBinding {
            nonce: NONCE.to_owned(),
            spki_fingerprint: None,
        },
        None,
        AttestationVerifiers {
            cpu: CpuVerifiers {
                intel: Some(&intel),
                ..Default::default()
            },
            tdx_quote: Some(&Unused),
            ..Default::default()
        },
    )
    .await
    .unwrap();
}
