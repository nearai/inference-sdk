use example_rs::utils::*;
use futures_util::TryStreamExt;
use nearai_inference_sdk::*;
use std::io::{self, Write};
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<()> {
    let api_key = api_key()?;
    let model = golden_model();
    let base_url = gateway();

    // Verify once and explicitly reuse this deployment for both requests.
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

    let GatewayTlsBinding::Attested { spki_fingerprint } = deployment.gateway.tls_binding.clone()
    else {
        return Err("Missing Gateway TLS binding".into());
    };
    let connection = CloudApiOptions {
        base_url,
        http_client: Some(create_pinned_tls_client(&[spki_fingerprint])?),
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

    run_non_streaming_example(&model, options.clone(), verification).await?;
    run_streaming_example(&model, options, verification).await
}

async fn run_non_streaming_example(
    model: &str,
    options: ChatCompletionOptions<'_>,
    verification: VerifyResponseOptions<'_>,
) -> Result<()> {
    let receipt = ResponseReceipt::new();
    let completion =
        create_chat_completion(chat_params_for(model), options.with_receipt(&receipt)).await?;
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
    let receipt = ResponseReceipt::new();
    let mut stream =
        create_chat_completion_stream(chat_params_for(model), options.with_receipt(&receipt))
            .await?;
    // Streamed text is provisional until the stream ends and the receipt verifies.
    while let Some(chunk) = stream.try_next().await? {
        if let Some(text) = chunk["choices"][0]["delta"]["content"].as_str() {
            print!("{text}");
            io::stdout().flush()?;
        }
    }
    println!();
    let verified = verify_response(&receipt, verification).await?;
    println!(
        "Verified {:?} streaming response.",
        verified.signature_kind()
    );
    Ok(())
}
