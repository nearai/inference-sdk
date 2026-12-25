//! Real Gateway coverage for the integrated transport; never use mock verifiers.
use super::{
    chat_chunks_id, checked_completion_id, required_env, same_signer, ChatMode, LiveModel,
};
use futures_util::TryStreamExt;
use nearai_inference_sdk::{
    ApiError, CompletionSignatureKind, E2eeVersion, GatewayTlsBinding, GpuEvidenceStatus,
    InferenceClient, InferenceClientOptions, InferenceError, ModelKeyMode, SigningAlgo,
    VerifiedCompletionResult, VerifiedModelAttestation,
};
use serde_json::json;
use std::{error::Error, future::Future, time::Duration};

pub(super) async fn verify_chat(
    model: &LiveModel,
    mode: &ChatMode,
    e2ee_version: E2eeVersion,
    primary: bool,
) -> Result<(), Box<dyn Error>> {
    let e2ee = mode.e2ee;
    let signing_algo = mode.receipt.signing_algo;
    let ohttp = mode.receipt.ohttp;
    let model_key_mode = match mode.model_key_mode.as_deref() {
        Some("ephemeral") => Some(ModelKeyMode::Ephemeral),
        Some(other) => panic!("Unknown model key mode {other}"),
        None => None,
    };
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(required_env("NEARAI_API_KEY")?),
        base_url: required_env("NEARAI_BASE_URL")?,
        e2ee,
        e2ee_version,
        model_key_mode,
        signing_algo,
        ohttp,
        max_retries: 2,
        ..Default::default()
    })?;

    let mut deployment = if mode.verify_first {
        Some(client.verify_deployment(&model.id).await?)
    } else {
        None
    };

    for stream in [false, true] {
        if model.provider == "chutes" && stream {
            continue;
        }

        let body = json!({
            "model": model.id,
            "messages": [{"role": "user", "content": "Reply with the single word OK."}],
            "max_completion_tokens": 1024,
        });
        let id = if stream {
            chat_chunks_id(
                client
                    .create_chat_completion_stream(body)
                    .await?
                    .try_collect()
                    .await?,
            )?
        } else {
            checked_completion_id(&client.create_chat_completion(body).await?)?
        };
        let encrypted_pq = mode.is_pq() && e2ee;
        let receipt = if encrypted_pq {
            client.verify_response(&id).await?
        } else {
            verify_receipt_with_retry(&client, &id).await?
        };

        if deployment.is_none() || encrypted_pq || model_key_mode.is_some() {
            deployment = Some(client.verify_deployment(&model.id).await?);
        }
        let verified = deployment.as_ref().unwrap();
        if !stream || encrypted_pq {
            assert!(matches!(
                verified.gateway.tls_binding,
                GatewayTlsBinding::Attested { .. }
            ));
            if mode.is_pq() {
                assert_eq!(verified.gateway.evidence.signer.signing_algo, signing_algo);
                assert!(verified.gateway.report.signing_public_key.is_some());
            }
            check_model_reports(model, mode, &verified.models);

            let again = client.verify_deployment(&model.id).await?;
            assert_eq!(again.verified_at, verified.verified_at);
            assert_eq!(again.gateway, verified.gateway);
            assert_eq!(again.models, verified.models);
        }
        let cached = client.verify_response(&id).await?;
        assert_eq!(cached.signature, receipt.signature);
        assert_eq!(cached.attestations, receipt.attestations);
        assert_eq!(receipt.id, id);
        assert_eq!(receipt.signature.signer.signing_algo, signing_algo);
        if mode.is_pq() && !e2ee {
            assert_eq!(receipt.signature_kind(), CompletionSignatureKind::Gateway);
            assert!(same_signer(
                &receipt.signature.signer,
                &verified.gateway.evidence.signer
            ));
        } else if e2ee_version == E2eeVersion::V4
            || (primary && e2ee && signing_algo == SigningAlgo::Ed25519 && !ohttp)
        {
            assert_eq!(
                receipt.signature_kind(),
                CompletionSignatureKind::ProviderTee
            );
        } else if model.provider != "near" {
            assert_eq!(receipt.signature_kind(), CompletionSignatureKind::Gateway);
        }

        if receipt.signature_kind() == CompletionSignatureKind::ProviderTee {
            let signer = &receipt.signature.signer;
            // Ephemeral sessions can select any eligible model key.
            if model_key_mode.is_none() {
                let first = verified
                    .models
                    .iter()
                    .find(|report| {
                        report.evidence.signer.signing_algo == signing_algo
                            && report.signing_public_key.is_some()
                    })
                    .expect("Expected a verified model key");
                assert!(same_signer(signer, &first.evidence.signer));
            }
            let expected: Vec<_> = verified
                .models
                .iter()
                .filter(|report| same_signer(signer, &report.evidence.signer))
                .cloned()
                .collect();
            assert!(
                !expected.is_empty(),
                "No model report matches the receipt signer"
            );
            assert_eq!(receipt.attestations, expected);
        } else {
            assert!(receipt.attestations.is_empty());
            assert!(matches!(&receipt.attestation,
                nearai_inference_sdk::VerifiedCompletionAttestation::Gateway(report)
                if report == &verified.gateway));
        }
        println!(
            "integrated {signing_algo}, e2ee={e2ee}, version={e2ee_version:?}, ohttp={ohttp}, stream={stream}: verified {:?} receipt",
            receipt.signature_kind()
        );
    }

    Ok(())
}

fn check_model_reports(model: &LiveModel, mode: &ChatMode, reports: &[VerifiedModelAttestation]) {
    if model.provider != "near" || (mode.is_pq() && !mode.e2ee) {
        assert!(reports.is_empty(), "Expected Gateway-only verification");
        return;
    }
    assert!(!reports.is_empty(), "Expected NEAR model evidence");
    for report in reports {
        assert_eq!(report.gpu_evidence, GpuEvidenceStatus::Verified);
        if model.amd {
            let measurements = &report.evidence.deployment.runtime_measurements;
            let launch = measurements
                .snp_launch_measurement
                .as_deref()
                .expect("Expected an SNP launch measurement");
            assert_eq!(launch.len(), 96);
            assert!(launch.bytes().all(|byte| byte.is_ascii_hexdigit()));
        }
        if mode.is_pq() {
            assert_eq!(reports.len(), 1);
            assert!(report.report.encryption_public_key.is_some());
            assert!(report.model_key_id.is_some());
        }
        if mode.is_pq() || mode.model_key_mode.is_some() {
            assert_eq!(report.report.key_mode.as_deref(), Some("ephemeral"));
            assert_eq!(report.report.model_name.as_deref(), Some(model.id.as_str()));
            assert_eq!(
                report.evidence.signer.signing_algo,
                mode.receipt.signing_algo
            );
            assert!(report
                .signing_public_key
                .as_ref()
                .is_some_and(|key| !key.is_empty()));
        }
    }
}

pub(super) async fn verify_receipt_with_retry(
    client: &InferenceClient,
    id: &str,
) -> Result<VerifiedCompletionResult, InferenceError> {
    retry_receipt(|| client.verify_response(id)).await
}

async fn retry_receipt<T, F: Future<Output = Result<T, InferenceError>>>(
    mut lookup: impl FnMut() -> F,
) -> Result<T, InferenceError> {
    // The SDK handles HTTP retries. Poll only while the signature is pending.
    for backoff_ms in [500, 1_000, 2_000, 4_000] {
        match lookup().await {
            Err(InferenceError::Api(ApiError::CompletionSignatureUnavailable { .. })) => {
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            }
            result => return result,
        }
    }
    lookup().await
}

#[tokio::main(flavor = "current_thread", start_paused = true)]
pub(super) async fn receipt_retry() {
    use nearai_inference_sdk::{ApiResource, VerificationError};
    let unavailable = InferenceError::from(ApiError::CompletionSignatureUnavailable {
        provider_error_code: "not_ready".into(),
        provider_message: "not ready".into(),
    });
    let missing = ApiError::HttpStatus {
        retryable: true,
        resource: ApiResource::CompletionSignature,
        status: 404,
    }
    .into();
    let invalid = VerificationError::SignatureSignerMismatch.into();
    for (failure, failures, calls, delay) in [
        (&unavailable, 2, 3, 1500),
        (&unavailable, 5, 5, 7500),
        (&missing, 1, 1, 0),
        (&invalid, 1, 1, 0),
    ] {
        let start = tokio::time::Instant::now();
        let mut count = 0;
        let result = retry_receipt(|| {
            count += 1;
            std::future::ready(if count <= failures {
                Err(failure.clone())
            } else {
                Ok(())
            })
        })
        .await;
        assert_eq!(
            result.err().map(|e| e.code()),
            (failures == calls).then_some(failure.code())
        );
        assert_eq!(count, calls);
        assert_eq!(start.elapsed(), Duration::from_millis(delay));
    }
}
