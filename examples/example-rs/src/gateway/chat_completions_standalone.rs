use example_rs::utils::*;
use futures_util::TryStreamExt;
use nearai_inference_sdk::*;
use std::{
    io::{self, Write},
    sync::Arc,
};

#[tokio::main]
async fn main() -> Result<()> {
    let config = InferenceConfig {
        base_url: gateway(),
        api_key: Some(api_key()?),
        signing_algo: algo()?,
        e2ee: true,
        ohttp: ohttp(),
        golden_measurements: Some(Arc::new(DefaultGoldenMeasurementsVerifier::default())),
        ..Default::default()
    };
    let model = golden_model();
    let preflight = PreflightOptions {
        config: config.clone(),
        ..Default::default()
    };
    let deployment = verify_deployment(&model, preflight).await?;
    let golden = deployment
        .golden_measurements
        .ok_or("Missing Golden Measurements result")?;
    println!(
        "Verified the Gateway and {} model reports against Golden catalog {}.",
        golden.models.len(),
        golden.digest
    );

    let request = chat_params_for(&model);

    // Each standalone Chat request verifies the deployment again.
    let receipt = ResponseReceipt::new();
    let options = InferenceOptions {
        config: config.clone(),
        ..Default::default()
    };
    let completion =
        create_chat_completion(request.clone(), options.with_receipt(&receipt)).await?;
    let verified = verify_response(&receipt).await?;
    println!("Verified {:?} response.", verified.signature_kind());
    println!(
        "{}",
        completion["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or_default()
    );

    let stream_receipt = ResponseReceipt::new();
    let options = InferenceOptions {
        config,
        ..Default::default()
    };
    let mut stream =
        create_chat_completion_stream(request, options.with_receipt(&stream_receipt)).await?;
    // Streamed text is provisional until the stream ends and the receipt verifies.
    while let Some(chunk) = stream.try_next().await? {
        if let Some(text) = chunk["choices"][0]["delta"]["content"].as_str() {
            print!("{text}");
            io::stdout().flush()?;
        }
    }
    println!();
    let verified = verify_response(&stream_receipt).await?;
    println!(
        "Verified {:?} streaming response.",
        verified.signature_kind()
    );
    Ok(())
}
