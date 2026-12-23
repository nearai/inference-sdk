use example_rs::utils::*;
use nearai_inference_sdk::*;
use serde_json::json;

#[tokio::main]
async fn main() -> Result<()> {
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(api_key()?),
        base_url: gateway(),
        signing_algo: algo()?,
        e2ee: true,
        ohttp: ohttp(),
        ..Default::default()
    })?;
    let model =
        std::env::var("NEARAI_MODEL").unwrap_or_else(|_| "Qwen/Qwen3-Embedding-0.6B".into());
    let reply = client
        .create_embedding(json!({
            "model":model, "input":["hello","world"], "encoding_format":"float"
        }))
        .await?;
    if let Some(id) = reply.get("id") {
        let id = id
            .as_str()
            .filter(|id| !id.is_empty())
            .ok_or("Invalid embedding receipt ID")?;
        client.verify_response(id).await?;
    } else {
        println!("The provider returned no receipt ID.");
    }
    for item in reply["data"].as_array().ok_or("Missing embeddings")? {
        let dimensions = item["embedding"]
            .as_array()
            .ok_or("Expected a vector")?
            .len();
        println!("Embedding {} has {dimensions} dimensions.", item["index"]);
    }
    Ok(())
}
