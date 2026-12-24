use example_rs::utils::*;
use nearai_inference_sdk::{InferenceClient, InferenceClientOptions};
use serde_json::json;

#[tokio::main]
async fn main() -> Result<()> {
    let model = std::env::var("NEARAI_MODEL")
        .unwrap_or_else(|_| "black-forest-labs/FLUX.2-klein-4B".into());
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(api_key()?),
        base_url: gateway(),
        signing_algo: algo()?,
        e2ee: true,
        ohttp: ohttp(),
        ..Default::default()
    })?;
    let reply = client
        .generate_image(json!({
            "model": model,
            "prompt": "A small sailboat on a calm lake"
        }))
        .await?;
    if let Some(id) = reply["id"].as_str() {
        let receipt = client.verify_response(id).await?;
        println!("Verified {:?} response.", receipt.signature_kind());
    }
    let images = reply["data"].as_array().ok_or("missing images")?;
    println!("Generated images: {}", images.len());
    Ok(())
}
