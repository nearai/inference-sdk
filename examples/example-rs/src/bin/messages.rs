use example_rs::utils::{api_key, base_url, model_or, Result};
use futures_util::TryStreamExt;
use nearai_inference_sdk::{CreateMessageParams, InferenceClient, InferenceClientOptions};
use serde_json::json;
use std::io::{self, Write};

#[tokio::main]
async fn main() -> Result<()> {
    tokio::time::timeout(std::time::Duration::from_secs(120), run()).await?
}

async fn run() -> Result<()> {
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(api_key()?),
        base_url: base_url(),
        ..Default::default()
    })?;
    let params = json!({
        "model": model_or("anthropic/claude-haiku-4-5"),
        "messages": [{"role": "user", "content": "Reply with the word ok."}],
        "max_tokens": 128
    });

    run_non_streaming_example(&client, params.clone()).await?;
    run_streaming_example(&client, params).await
}

async fn run_non_streaming_example(
    client: &InferenceClient,
    params: CreateMessageParams,
) -> Result<()> {
    let response = client.create_message(params).await?;
    let id = response["id"].as_str().ok_or("missing response ID")?;
    let verified = client.verify_response(id).await?;
    println!("Verified {:?} response.", verified.signature_kind());
    let content = response["content"]
        .as_array()
        .ok_or("missing message content")?;
    for block in content {
        if block["type"] == "text" {
            print!("{}", block["text"].as_str().unwrap_or_default());
        }
    }
    println!();
    Ok(())
}

async fn run_streaming_example(
    client: &InferenceClient,
    params: CreateMessageParams,
) -> Result<()> {
    let mut stream = client.create_message_stream(params).await?;
    let mut id = None;
    while let Some(event) = stream.try_next().await? {
        if event["type"] == "message_start" {
            id = event["message"]["id"].as_str().map(str::to_owned);
        }
        if event["type"] == "content_block_delta" && event["delta"]["type"] == "text_delta" {
            print!("{}", event["delta"]["text"].as_str().unwrap_or_default());
            io::stdout().flush()?;
        }
    }
    println!();
    let id = id.ok_or("Stream returned no response ID")?;
    let verified = client.verify_response(&id).await?;
    println!(
        "Verified {:?} streaming response.",
        verified.signature_kind()
    );
    Ok(())
}
