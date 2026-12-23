use nearai_inference_sdk::{InferenceClient, InferenceClientOptions, SigningAlgo};
use serde_json::json;
use std::error::Error;

pub(super) async fn verify_embeddings(model: &str) -> Result<(), Box<dyn Error>> {
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(super::required_env("NEARAI_API_KEY")?),
        base_url: super::required_env("NEARAI_BASE_URL")?,
        signing_algo: SigningAlgo::Ed25519,
        e2ee: false,
        ohttp: false,
        max_retries: 2,
        ..Default::default()
    })?;
    let reply = client
        .create_embedding(json!({"model": model, "input": "hello", "encoding_format": "float"}))
        .await?;
    let data = reply["data"].as_array().ok_or("missing embeddings")?;
    assert_eq!(data.len(), 1);
    let vector = data[0]["embedding"].as_array().ok_or("missing vector")?;
    assert!(!vector.is_empty() && vector.iter().all(|value| value.is_number()));

    if let Some(id) = reply.get("id") {
        assert!(!id.as_str().ok_or("invalid embedding ID")?.is_empty());
    }
    Ok(())
}
