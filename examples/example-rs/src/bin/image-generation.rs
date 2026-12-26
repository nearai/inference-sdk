use example_rs::utils::{api_key, base_url, model_or, Result};
use nearai_inference_sdk::*;
use serde_json::json;

#[tokio::main]
async fn main() -> Result<()> {
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(api_key()?),
        base_url: base_url(),
        e2ee: true,
        ..Default::default()
    })?;
    let model = model_or("black-forest-labs/FLUX.2-klein-4B");
    let result = client
        .generate_image(json!({
            "model": model,
            "prompt": "A small sailboat on a calm lake"
        }))
        .await?;
    let id = result["id"].as_str().ok_or("missing receipt ID")?;
    client.verify_response(id).await?;
    let images = result["data"].as_array().ok_or("missing images")?;
    println!("Generated images: {}", images.len());
    Ok(())
}
