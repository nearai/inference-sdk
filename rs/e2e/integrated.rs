//! Real Gateway coverage for the integrated transport; never use mock verifiers.
use super::{chat_chunks_id, checked_completion_id, required_env, ChatMode, LiveModel};
use futures_util::TryStreamExt;
use nearai_inference_sdk::{
    CompletionSignatureKind, DefaultAmdCpuVerifier, E2eeVersion, GatewayTlsBinding,
    GpuEvidenceStatus, InferenceClient, InferenceClientOptions, InferenceError, ModelKeyMode,
    SigningAlgo, VerifiedCompletionResult,
};
use serde_json::json;
use std::{error::Error, future::Future, sync::Arc, time::Duration};

pub(super) async fn verify_chat(
    model: &LiveModel,
    mode: &ChatMode,
    e2ee_version: E2eeVersion,
    primary: bool,
    kds_url: &str,
) -> Result<(), Box<dyn Error>> {
    let e2ee = mode.e2ee;
    let signing_algo = mode.receipt.signing_algo;
    let ohttp = mode.receipt.ohttp;
    let model_key_mode = match mode.model_key_mode.as_deref() {
        Some("ephemeral") => Some(ModelKeyMode::Ephemeral),
        Some(other) => panic!("Unknown model key mode {other}"),
        None => None,
    };
    let encrypted_pq = mode.is_pq() && e2ee;
    let ephemeral = encrypted_pq || model_key_mode == Some(ModelKeyMode::Ephemeral);
    let expects_model = model.provider == "near" && (!mode.is_pq() || e2ee);

    let mut options = InferenceClientOptions {
        api_key: Some(required_env("NEARAI_API_KEY")?),
        base_url: required_env("NEARAI_BASE_URL")?,
        e2ee,
        e2ee_version,
        model_key_mode,
        signing_algo,
        ohttp,
        max_retries: 2,
        ..Default::default()
    };
    if model.amd {
        options.model_verification.cpu.amd = Some(Arc::new(DefaultAmdCpuVerifier::new(kds_url)));
    }
    let client = InferenceClient::with_options(options)?;

    let mut preflight = if mode.verify_first {
        Some(client.verify(&model.id).await?)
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
        let receipt = verify_receipt_with_retry(&client, &id).await?;

        // A retry can replace the cached evidence even for the same signer.
        if ephemeral || preflight.is_none() {
            preflight = Some(client.verify(&model.id).await?);
        }

        let verified = preflight.as_ref().unwrap();

        if !stream || ephemeral {
            assert!(matches!(
                verified.gateway.tls_binding,
                GatewayTlsBinding::Attested { .. }
            ));

            if mode.is_pq() {
                assert_eq!(verified.gateway.evidence.signer.signing_algo, signing_algo);
                assert!(verified.gateway.report.signing_public_key.is_some());
            }
            if encrypted_pq {
                assert_eq!(verified.models.len(), 1);
            }

            if expects_model {
                assert!(!verified.models.is_empty(), "Expected NEAR model evidence");
                for report in &verified.models {
                    assert_eq!(report.gpu_evidence, GpuEvidenceStatus::Verified);
                    if model.amd {
                        let measurements = &report.evidence.deployment.runtime_measurements;
                        assert_eq!(
                            measurements.snp_launch_measurement.as_deref().map(str::len),
                            Some(96)
                        );
                    }

                    if ephemeral {
                        assert_eq!(report.report.key_mode.as_deref(), Some("ephemeral"));
                        assert_eq!(report.report.model_name.as_deref(), Some(model.id.as_str()));
                        assert_eq!(report.evidence.signer.signing_algo, signing_algo);
                        assert!(report.signing_public_key.is_some());
                    }

                    if encrypted_pq {
                        assert!(report.report.encryption_public_key.is_some());
                        assert!(report.model_key_id.is_some());
                    }
                }
            } else {
                assert!(
                    verified.models.is_empty(),
                    "Expected Gateway-only verification"
                );
            }

            let again = client.verify(&model.id).await?;

            if !encrypted_pq {
                assert_eq!(again.verified_at, verified.verified_at);
            }

            assert_eq!(again.gateway, verified.gateway);
            assert_eq!(again.models, verified.models);
        }

        let cached = client.verify_response(&id).await?;
        assert_eq!(cached.signature, receipt.signature);
        assert_eq!(cached.attestations, receipt.attestations);
        assert_eq!(receipt.id, id);
        assert_eq!(receipt.signature.signer.signing_algo, signing_algo);

        if !expects_model {
            assert_eq!(receipt.signature_kind(), CompletionSignatureKind::Gateway);
            assert!(super::same_signer(
                &verified.gateway.evidence.signer,
                &receipt.signature.signer,
            ));
        } else if e2ee_version == E2eeVersion::V4
            || (primary && e2ee && signing_algo == SigningAlgo::Ed25519 && !ohttp)
        {
            assert_eq!(
                receipt.signature_kind(),
                CompletionSignatureKind::ProviderTee
            );
        }

        if receipt.signature_kind() == CompletionSignatureKind::ProviderTee {
            let selected = verified
                .models
                .iter()
                .find(|report| {
                    report.evidence.signer.signing_algo == signing_algo
                        && report.signing_public_key.is_some()
                        && (!ephemeral
                            || super::same_signer(
                                &report.evidence.signer,
                                &receipt.signature.signer,
                            ))
                })
                .expect("Expected a verified model key");
            assert!(super::same_signer(
                &receipt.signature.signer,
                &selected.evidence.signer
            ));
            let expected: Vec<_> = verified
                .models
                .iter()
                .filter(|report| {
                    super::same_signer(&report.evidence.signer, &selected.evidence.signer)
                })
                .cloned()
                .collect();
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

pub(super) async fn verify_receipt_with_retry(
    client: &InferenceClient,
    id: &str,
) -> Result<VerifiedCompletionResult, InferenceError> {
    retry_receipt(|| client.verify_response(id)).await
}

async fn retry_receipt<T, F: Future<Output = Result<T, InferenceError>>>(
    mut lookup: impl FnMut() -> F,
) -> Result<T, InferenceError> {
    // Retry only receipt propagation. Never replay inference or retry a failed
    // cryptographic check; the integrated client classifies those as permanent.
    for backoff_ms in [500, 1_000, 2_000, 4_000] {
        match lookup().await {
            Err(InferenceError::Api(error))
                if error.retryable() || error.code() == "api.completion_signature_unavailable" =>
            {
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            }
            result => return result,
        }
    }
    lookup().await
}

#[tokio::main(flavor = "current_thread", start_paused = true)]
pub(super) async fn receipt_retry() {
    use nearai_inference_sdk::{ApiError, ApiResource, VerificationError};
    let unavailable = InferenceError::from(ApiError::CompletionSignatureUnavailable {
        provider_error_code: "not_ready".into(),
        provider_message: "not ready".into(),
    });
    let missing = ApiError::HttpStatus {
        resource: ApiResource::CompletionSignature,
        status: 404,
    }
    .into();
    let invalid = VerificationError::SignatureSignerMismatch.into();
    for (failure, failures, calls, delay) in [
        (&unavailable, 2, 3, 1500),
        (&unavailable, 5, 5, 7500),
        (&missing, 5, 5, 7500),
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
