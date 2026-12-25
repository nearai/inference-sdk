use example_rs::utils::{api_key, base_url, chat_params, model_or, Result};
use nearai_inference_sdk::{
    DefaultGoldenMeasurementsVerifier, InferenceClient, InferenceClientOptions,
};
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<()> {
    let chat = std::env::args().any(|arg| arg == "--chat");
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: if chat { Some(api_key()?) } else { None },
        base_url: base_url(),
        golden_measurements: Some(Arc::new(DefaultGoldenMeasurementsVerifier::default())),
        ..Default::default()
    })?;
    let model = model_or("deepseek-ai/DeepSeek-V4.1-Flash-1017");
    let result = client.verify_deployment(&model).await?;
    let golden = result
        .golden_measurements
        .ok_or("Missing Golden Measurements result")?;
    println!("{golden:#?}");
    if !chat {
        return Ok(());
    }

    let completion = client.create_chat_completion(chat_params(&model)).await?;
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
