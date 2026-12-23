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

fn assert_policy_rejected(error: VerificationError) {
    assert_eq!(error.code(), "policy.deployment_rejected");
    assert!(
        matches!(error, VerificationError::DeploymentRejected { source }
        if matches!(*source, VerificationError::DebugEnabled))
    );
}

struct LegacyDeployment {
    reject: bool,
}

#[async_trait]
impl DeploymentVerifier for LegacyDeployment {
    async fn verify(&self, deployment: &MeasuredDeployment) -> Result<(), VerificationError> {
        assert_eq!(deployment.app_compose, support::APP_COMPOSE);
        if self.reject {
            Err(VerificationError::DebugEnabled)
        } else {
            Ok(())
        }
    }
}

#[tokio::test]
async fn legacy_gateway_deployment_callback_propagates_rejection() {
    let intel = FixtureIntelCpuVerifier(model_quote(TcbStatus::UpToDate));
    let binding = GatewayClientBinding {
        nonce: NONCE.into(),
        spki_fingerprint: None,
    };
    for reject in [false, true] {
        let result = verify_gateway_attestation(
            &gateway_attestation_without_tls_binding(),
            &binding,
            None,
            AttestationVerifiers {
                tdx_quote: Some(&intel),
                deployment: Some(&LegacyDeployment { reject }),
                ..Default::default()
            },
        )
        .await;
        if reject {
            assert_policy_rejected(result.unwrap_err());
        } else {
            assert_eq!(
                result.unwrap().evidence.deployment.app_compose,
                support::APP_COMPOSE
            );
        }
    }
}

#[tokio::test]
async fn legacy_model_deployment_callback_runs_after_bindings_and_before_gpu() {
    let intel = FixtureIntelCpuVerifier(model_quote(TcbStatus::UpToDate));
    let binding = ModelClientBinding {
        nonce: NONCE.into(),
        model_name: None,
        signing_algo: None,
        key_mode: None,
    };
    let allow = ModelAttestationVerifiers {
        tdx_quote: Some(&intel),
        deployment: Some(&LegacyDeployment { reject: false }),
        ..Default::default()
    };
    let reject = ModelAttestationVerifiers {
        deployment: Some(&LegacyDeployment { reject: true }),
        ..allow
    };
    let accepted = verify_model_attestation(&model_attestation(None), &binding, None, allow)
        .await
        .unwrap();
    assert_eq!(
        accepted.evidence.deployment.app_compose,
        support::APP_COMPOSE
    );

    let mut report = model_attestation(Some("invalid GPU payload"));
    let rejected = verify_model_attestation(&report, &binding, None, reject)
        .await
        .unwrap_err();
    assert_policy_rejected(rejected);

    report.reported_quote_data = Some("00".repeat(64));
    let unbound = verify_model_attestation(&report, &binding, None, reject)
        .await
        .unwrap_err();
    assert!(matches!(
        unbound,
        VerificationError::ReportDataMismatch {
            binding: "reported_quote_data"
        }
    ));
}
