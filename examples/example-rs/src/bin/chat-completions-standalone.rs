use example_rs::utils::{api_key, base_url, chat_params, model_or, Result};
use futures_util::TryStreamExt;
use nearai_inference_sdk::*;
use std::io::{self, Write};
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<()> {
    let api_key = api_key()?;
    let model = model_or("deepseek-ai/DeepSeek-V4.1-Flash-1017");
    let base_url = base_url();

    // 1. Verify the deployment

    let deployment_options = VerifyDeploymentOptions {
        base_url: base_url.clone(),
        golden_measurements: Some(Arc::new(DefaultGoldenMeasurementsVerifier::default())),
        ..Default::default()
    };
    let deployment = verify_deployment(&model, deployment_options).await?;
    let golden_measurements = deployment
        .golden_measurements
        .as_ref()
        .ok_or("Missing Golden Measurements result")?;
    println!(
        "Verified the Gateway and {} model reports against Golden catalog {}.",
        golden_measurements.models.len(),
        golden_measurements.digest
    );

    let GatewayTlsBinding::Attested { spki_fingerprint } = &deployment.gateway.tls_binding else {
        return Err("Missing verified Gateway TLS pin".into());
    };
    if deployment.model_key.is_none() {
        return Err("Missing verified model key".into());
    }

    // Pin both inference and signature lookups to the verified Gateway.
    let pinned = create_pinned_tls_client(std::slice::from_ref(spki_fingerprint))?;
    let connection = CloudApiOptions {
        base_url,
        http_client: Some(pinned),
        ..CloudApiOptions::new(api_key)
    };
    let options = ChatCompletionOptions {
        connection: connection.clone(),
        model_key: deployment.model_key,
        e2ee: true,
        ..Default::default()
    };
    let verification = VerifyResponseOptions {
        signature: SignatureSource::Online(&connection),
        gateway: &deployment.gateway,
        models: &deployment.models,
    };

    // Reuse the deployment for both requests. Each gets its own receipt.
    run_non_streaming_example(&model, options.clone(), verification).await?;
    run_streaming_example(&model, options, verification).await
}

async fn run_non_streaming_example(
    model: &str,
    options: ChatCompletionOptions<'_>,
    verification: VerifyResponseOptions<'_>,
) -> Result<()> {
    // 2. Send an encrypted Chat request

    let receipt = ResponseReceipt::new();
    let completion =
        create_chat_completion(chat_params(model), options.with_receipt(&receipt)).await?;

    // 3. Verify the response signature

    let verified = verify_response(&receipt, verification).await?;
    println!("Verified {:?} response.", verified.signature_kind());
    println!(
        "{}",
        completion["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or_default()
    );
    Ok(())
}

async fn run_streaming_example(
    model: &str,
    options: ChatCompletionOptions<'_>,
    verification: VerifyResponseOptions<'_>,
) -> Result<()> {
    // 2. Send an encrypted Chat request

    let receipt = ResponseReceipt::new();
    let mut stream =
        create_chat_completion_stream(chat_params(model), options.with_receipt(&receipt)).await?;

    // Streamed text is provisional until the stream ends and the receipt verifies.
    while let Some(chunk) = stream.try_next().await? {
        if let Some(text) = chunk["choices"][0]["delta"]["content"].as_str() {
            print!("{text}");
            io::stdout().flush()?;
        }
    }
    println!();

    // 3. Verify the response signature

    let verified = verify_response(&receipt, verification).await?;
    println!(
        "Verified {:?} streaming response.",
        verified.signature_kind()
    );
    Ok(())
}
