use super::{integrated::verify_receipt_with_retry, required_env};
use nearai_inference_sdk::{
    CompletionSignatureKind, InferenceClient, InferenceClientOptions, SigningAlgo,
};
use serde_json::json;
use std::error::Error;

pub(super) async fn verify(model: &str) -> Result<(), Box<dyn Error>> {
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(required_env("NEARAI_API_KEY")?),
        base_url: required_env("NEARAI_BASE_URL")?,
        e2ee: true,
        signing_algo: SigningAlgo::MlDsa65,
        ..Default::default()
    })?;
    let result = client
        .create_embedding(json!({
            "model": model,
            "input": ["hello", "world"],
        }))
        .await?;
    let data = result["data"].as_array().ok_or("missing embeddings")?;
    assert_eq!(data.len(), 2);
    for item in data {
        assert!(!item["embedding"]
            .as_array()
            .ok_or("missing vector")?
            .is_empty());
    }
    let id = result["id"].as_str().ok_or("missing receipt ID")?;
    let receipt = verify_receipt_with_retry(&client, id).await?;
    assert_eq!(receipt.id, id);
    assert_eq!(
        receipt.signature_kind(),
        CompletionSignatureKind::ProviderTee
    );
    assert_eq!(receipt.signature.signer.signing_algo, SigningAlgo::MlDsa65);
    Ok(())
}
