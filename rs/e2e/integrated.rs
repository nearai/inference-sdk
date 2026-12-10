//! Real Gateway coverage for the integrated transport; never use mock verifiers.
use super::{chat_chunks_id, checked_completion_id, required_env, select_models, LiveModel};
use futures_util::TryStreamExt;
use nearai_inference_sdk::{
    CompletionSignatureKind, E2eeVersion, GatewayTlsBinding, GpuEvidenceStatus, InferenceClient,
    InferenceClientOptions, InferenceError, SigningAlgo, VerifiedCompletionResult,
};
use serde_json::json;
use std::{error::Error, time::Duration};

#[tokio::test]
#[ignore = "requires NEARAI_BASE_URL, NEARAI_API_KEY and NEARAI_E2E_MODELS"]
async fn unencrypted_chat_receipts() -> Result<(), Box<dyn Error>> {
    verify_models(false, SigningAlgo::Ed25519, false, E2eeVersion::V3).await
}

#[tokio::test]
#[ignore = "requires NEARAI_BASE_URL, NEARAI_API_KEY and NEARAI_E2E_MODELS"]
async fn ed25519_e2ee_chat_receipts() -> Result<(), Box<dyn Error>> {
    verify_models(true, SigningAlgo::Ed25519, false, E2eeVersion::V3).await
}

#[tokio::test]
#[ignore = "requires NEARAI_BASE_URL, NEARAI_API_KEY and NEARAI_E2E_MODELS"]
async fn ecdsa_e2ee_chat_receipts() -> Result<(), Box<dyn Error>> {
    verify_models(true, SigningAlgo::Ecdsa, false, E2eeVersion::V3).await
}

#[tokio::test]
#[ignore = "requires NEARAI_BASE_URL, NEARAI_API_KEY and NEARAI_E2E_MODELS"]
async fn ohttp_e2ee_chat_receipts() -> Result<(), Box<dyn Error>> {
    verify_models(true, SigningAlgo::Ed25519, true, E2eeVersion::V3).await
}

#[tokio::test]
#[ignore = "requires NEARAI_BASE_URL, NEARAI_API_KEY and NEARAI_E2E_MODELS"]
async fn ed25519_e2ee_v4_chat_receipts() -> Result<(), Box<dyn Error>> {
    verify_models(true, SigningAlgo::Ed25519, false, E2eeVersion::V4).await
}

#[tokio::test]
#[ignore = "requires NEARAI_BASE_URL, NEARAI_API_KEY and NEARAI_E2E_MODELS"]
async fn ecdsa_e2ee_v4_chat_receipts() -> Result<(), Box<dyn Error>> {
    verify_models(true, SigningAlgo::Ecdsa, false, E2eeVersion::V4).await
}

#[tokio::test]
#[ignore = "requires NEARAI_BASE_URL, NEARAI_API_KEY and NEARAI_E2E_MODELS"]
async fn ohttp_e2ee_v4_chat_receipts() -> Result<(), Box<dyn Error>> {
    verify_models(true, SigningAlgo::Ed25519, true, E2eeVersion::V4).await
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

async fn retry_chat<T, F: std::future::Future<Output = Result<T, InferenceError>>>(
    mut send: impl FnMut() -> F,
) -> Result<T, InferenceError> {
    match send().await {
        Err(InferenceError::Api(nearai_inference_sdk::ApiError::HttpStatus {
            status: 500 | 503,
            ..
        })) => {
            tokio::time::sleep(Duration::from_secs(1)).await;
            send().await
        }
        result => result,
    }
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
    })?;

    // Cover explicit preflight as well as automatic preflight on the first Chat.
    let preflight = if e2ee {
        None
    } else {
        Some(client.verify(&model.id).await?)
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
                retry_chat(|| client.create_chat_completion_stream(body.clone()))
                    .await?
                    .try_collect()
                    .await?,
            )?
        } else {
            checked_completion_id(
                &retry_chat(|| client.create_chat_completion(body.clone())).await?,
            )?
        };
        let receipt = verify_receipt_with_retry(&client, &id).await?;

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

        let cached_receipt = client.verify_response(&id).await?;
        assert_eq!(
            cached_receipt.signature.signature,
            receipt.signature.signature
        );

        let verified = client.verify(&model.id).await?;

        assert!(matches!(
            verified.gateway.tls_binding,
            GatewayTlsBinding::Attested { .. }
        ));
        if let Some(preflight) = &preflight {
            assert_eq!(verified.verified_at, preflight.verified_at);
        }
        assert_eq!(
            client.verify(&model.id).await?.verified_at,
            verified.verified_at
        );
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
            assert_eq!(cached_receipt.attestations, expected);
        } else {
            assert!(receipt.attestations.is_empty());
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
    // Retry only receipt propagation. Never replay inference or retry a failed
    // cryptographic check; the integrated client classifies those as permanent.
    for backoff_ms in [500, 1_000, 2_000, 4_000] {
        match client.verify_response(id).await {
            Err(error)
                if error.retryable() || error.code() == "api.completion_signature_unavailable" =>
            {
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            }
            result => return result,
        }
    }
    client.verify_response(id).await
}
