use example_rs::utils::{api_key, chat_params_for, gateway, golden_model, Result};
use nearai_inference_sdk::{
    DefaultGoldenMeasurementsVerifier, InferenceClient, InferenceClientOptions,
};
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<()> {
    let chat = std::env::args().any(|arg| arg == "--chat");
    let client = InferenceClient::with_options(InferenceClientOptions {
        api_key: if chat { Some(api_key()?) } else { None },
        base_url: gateway(),
        golden_measurements: Some(Arc::new(DefaultGoldenMeasurementsVerifier::default())),
        ..Default::default()
    })?;
    let model = golden_model();
    let result = client.verify_deployment(&model).await?;
    let golden = result.golden_measurements.ok_or("Missing Golden result")?;
    println!(
        "Catalog {} verified the Gateway and {} model reports.",
        golden.digest,
        golden.models.len()
    );
    if chat {
        let completion = client
            .create_chat_completion(chat_params_for(&model))
            .await?;
        let id = completion["id"].as_str().ok_or("missing completion ID")?;
        client.verify_response(id).await?;
        println!(
            "{}",
            completion["choices"][0]["message"]["content"]
                .as_str()
                .unwrap_or_default()
        );
    }
    Ok(())
}
