use example_rs::utils::*;
use futures_util::TryStreamExt;
use nearai_inference_sdk::{InferenceClient, InferenceClientOptions};
use std::io::{self, Write};

#[tokio::main]
async fn main() -> Result<()> {
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: Some(api_key()?),
        base_url: gateway(),
        e2ee: true,
        ..Default::default()
    })?;
    let model = model();
    client.verify_deployment(&model).await?;

    run_non_streaming_example(&client, &model).await?;
    run_streaming_example(&client, &model).await
}

async fn run_non_streaming_example(client: &InferenceClient, model: &str) -> Result<()> {
    let completion = client
        .create_chat_completion(chat_params_for(model))
        .await?;
    let id = completion["id"].as_str().ok_or("missing completion ID")?;
    let verified = client.verify_response(id).await?;
    println!("Verified {:?} response.", verified.signature_kind());
    println!(
        "{}",
        completion["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or_default()
    );
    Ok(())
}

async fn run_streaming_example(client: &InferenceClient, model: &str) -> Result<()> {
    let mut stream = client
        .create_chat_completion_stream(chat_params_for(model))
        .await?;
    let mut id = None;
    while let Some(chunk) = stream.try_next().await? {
        if id.is_none() {
            id = chunk["id"].as_str().map(str::to_owned);
        }
        if let Some(text) = chunk["choices"][0]["delta"]["content"].as_str() {
            print!("{text}");
            io::stdout().flush()?;
        }
    }
    println!();
    let id = id.ok_or("missing completion ID")?;
    let verified = client.verify_response(&id).await?;
    println!(
        "Verified {:?} streaming response.",
        verified.signature_kind()
    );
    Ok(())
}
