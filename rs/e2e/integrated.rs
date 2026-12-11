//! Real Gateway coverage for the integrated transport; never use mock verifiers.
use super::{chat_chunks_id, checked_completion_id, required_env, select_models, LiveModel};
use futures_util::TryStreamExt;
use nearai_inference_sdk::{
    CompletionSignatureKind, E2eeVersion, GatewayTlsBinding, GpuEvidenceStatus, InferenceClient,
    InferenceClientOptions, InferenceError, SigningAlgo, VerifiedCompletionResult,
};
use serde_json::json;
use std::{error::Error, future::Future, time::Duration};

#[tokio::test]
#[ignore = "requires NEARAI_BASE_URL, NEARAI_API_KEY and NEARAI_E2E_MODELS"]
async fn chat() -> Result<(), Box<dyn Error>> {
    for case in super::cases().chat {
        let version = match case.version {
            3 => E2eeVersion::V3,
            4 => E2eeVersion::V4,
            v => panic!("unsupported E2EE version {v}"),
        };
        println!("chat/{}", case.receipt.id);
        verify_models(
            case.e2ee,
            case.receipt.signing_algo,
            case.receipt.ohttp,
            version,
        )
        .await?;
    }
    Ok(())
}

async fn verify_models(
    e2ee: bool,
    signing_algo: SigningAlgo,
    ohttp: bool,
    e2ee_version: E2eeVersion,
) -> Result<(), Box<dyn Error>> {
    let models = select_models(&required_env("NEARAI_E2E_MODELS")?, "chat")?;
    let selected: Vec<_> = if e2ee || ohttp {
        let selected: Vec<_> = models.iter().filter(|m| m.provider == "near").collect();
        assert!(
            !selected.is_empty(),
            "Expected a NEAR model for live encryption coverage"
        );
        selected
    } else {
        models.iter().collect()
    };

    for (index, model) in selected.into_iter().enumerate() {
        println!(
            "integrated {}: {}, {signing_algo}, e2ee={e2ee}, version={e2ee_version:?}, ohttp={ohttp}",
            model.provider, model.id
        );
        tokio::time::timeout(
            Duration::from_secs(180),
            verify_chat(model, e2ee, signing_algo, ohttp, e2ee_version, index == 0),
        )
        .await??;
    }

    Ok(())
}

async fn verify_chat(
    model: &LiveModel,
    e2ee: bool,
    signing_algo: SigningAlgo,
    ohttp: bool,
    e2ee_version: E2eeVersion,
    primary: bool,
) -> Result<(), Box<dyn Error>> {
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(required_env("NEARAI_API_KEY")?),
        base_url: required_env("NEARAI_BASE_URL")?,
        e2ee,
        e2ee_version,
        signing_algo,
        ohttp,
        ..Default::default()
    })?
    .with_max_retries(2);

    let verified = client.verify(&model.id).await?;
    assert!(matches!(
        verified.gateway.tls_binding,
        GatewayTlsBinding::Attested { .. }
    ));
    if model.provider == "near" {
        assert!(!verified.models.is_empty(), "Expected NEAR model evidence");
        for report in &verified.models {
            assert_eq!(report.gpu_evidence, GpuEvidenceStatus::Verified);
        }
    } else {
        assert!(
            verified.models.is_empty(),
            "Expected Gateway-only verification"
        );
    }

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

        assert_eq!(receipt.id, id);
        assert_eq!(receipt.signature.signer.signing_algo, signing_algo);
        if e2ee_version == E2eeVersion::V4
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
            let selected = verified
                .models
                .iter()
                .find(|report| {
                    report.evidence.signer.signing_algo == signing_algo
                        && report.signing_public_key.is_some()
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

#[tokio::test(start_paused = true)]
async fn receipt_retry() {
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
