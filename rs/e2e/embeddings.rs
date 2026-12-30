use super::{integrated::verify_receipt_with_retry, required_env, EmbeddingMode};
use nearai_inference_sdk::{InferenceClient, InferenceClientOptions};
use serde_json::json;
use std::error::Error;

pub(super) async fn verify_embeddings(
    model: &str,
    mode: &EmbeddingMode,
) -> Result<(), Box<dyn Error>> {
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(required_env("NEARAI_API_KEY")?),
        base_url: required_env("NEARAI_BASE_URL")?,
        signing_algo: mode.signing_algo,
        e2ee: mode.e2ee,
        ..Default::default()
    })?;
    let result = client
        .create_embedding(json!({
            "model": model,
            "input": ["hello", "world"],
        }))
        .await?;
    let data = result["data"].as_array().ok_or("missing embeddings")?;
    let mut indices = Vec::with_capacity(data.len());
    for item in data {
        indices.push(item["index"].as_u64().ok_or("missing embedding index")?);
        let vector = item["embedding"].as_array().ok_or("missing vector")?;
        assert!(!vector.is_empty());
    }
    indices.sort_unstable();
    assert_eq!(indices, [0, 1]);
    let id = result["id"].as_str().ok_or("missing receipt ID")?;
    assert!(!id.is_empty());
    let receipt = verify_receipt_with_retry(&client, id).await?;
    assert_eq!(receipt.id, id);
    assert_eq!(receipt.signature_kind(), mode.signature_kind);
    assert_eq!(receipt.signature.signer.signing_algo, mode.signing_algo);
    Ok(())
}
