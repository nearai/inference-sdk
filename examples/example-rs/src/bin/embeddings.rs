use example_rs::utils::{api_key, base_url, model_or, Result};
use nearai_inference_sdk::*;
use serde_json::json;

#[tokio::main]
async fn main() -> Result<()> {
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(api_key()?),
        base_url: base_url(),
        signing_algo: SigningAlgo::MlDsa65,
        e2ee: true,
        ..Default::default()
    })?;
    let model = model_or("Qwen/Qwen3-Embedding-0.6B");
    let result = client
        .create_embedding(json!({
            "model": model,
            "input": ["hello", "world"],
            "encoding_format": "float"
        }))
        .await?;
    let id = result["id"].as_str().ok_or("missing receipt ID")?;
    client.verify_response(id).await?;
    for item in result["data"].as_array().ok_or("Missing embeddings")? {
        let dimensions = item["embedding"]
            .as_array()
            .ok_or("Expected a vector")?
            .len();
        println!("Embedding {} has {dimensions} dimensions.", item["index"]);
    }
    Ok(())
}
