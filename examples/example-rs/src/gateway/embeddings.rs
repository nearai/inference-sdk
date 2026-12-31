use example_rs::utils::*;
use nearai_inference_sdk::{InferenceClient, InferenceClientOptions, SigningAlgo};
use serde_json::json;

#[tokio::main]
async fn main() -> Result<()> {
    let model =
        std::env::var("NEARAI_MODEL").unwrap_or_else(|_| "Qwen/Qwen3-Embedding-0.6B".into());
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(api_key()?),
        base_url: gateway(),
        signing_algo: SigningAlgo::MlDsa65,
        e2ee: true,
        ..Default::default()
    })?;

    let result = client
        .create_embedding(json!({
            "model": model,
            "input": ["hello", "world"],
            "encoding_format": "float",
        }))
        .await?;
    if let Some(id) = result["id"].as_str() {
        let receipt = client.verify_response(id).await?;
        println!("Verified {:?} response.", receipt.signature_kind());
    }
    for item in result["data"].as_array().ok_or("missing embedding data")? {
        let vector = item["embedding"].as_array().ok_or("missing vector")?;
        println!("Embedding {}: {} dimensions", item["index"], vector.len());
    }
    Ok(())
}
