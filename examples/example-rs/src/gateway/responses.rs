use example_rs::utils::*;
use futures_util::TryStreamExt;
use nearai_inference_sdk::openai::json;
use nearai_inference_sdk::{InferenceClient, InferenceClientOptions};
use std::io::{self, Write};

async fn run() -> Result<()> {
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(api_key()?),
        base_url: gateway(),
        signing_algo: algo()?,
        ohttp: ohttp(),
        ..Default::default()
    })?;
    let request = json!({
        "model": model(),
        "input": "Reply with the word ok.",
        "max_output_tokens": 1024,
        "store": false,
    });
    let response = client.create_response(request.clone()).await?;
    let id = response["id"].as_str().ok_or("missing response ID")?;
    let receipt = client.verify_response(id).await?;
    println!("Verified {:?} response.", receipt.signature_kind());
    println!(
        "{}",
        response["output"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|item| item["content"].as_array().into_iter().flatten())
            .filter_map(|block| block["text"].as_str())
            .collect::<String>()
    );

    let mut stream = client.create_response_stream(request).await?;
    let mut id = None;
    while let Some(event) = stream.try_next().await? {
        if let Some(value) = event["response"]["id"].as_str() {
            id.get_or_insert_with(|| value.to_owned());
        }
        if event["type"] == "response.output_text.delta" {
            print!("{}", event["delta"].as_str().unwrap_or_default());
            io::stdout().flush()?;
        }
    }
    println!();
    let receipt = client
        .verify_response(&id.ok_or("missing response ID")?)
        .await?;
    println!(
        "Verified {:?} streaming response.",
        receipt.signature_kind()
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    tokio::time::timeout(std::time::Duration::from_secs(120), run()).await?
}
