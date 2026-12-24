use example_rs::utils::*;
use nearai_inference_sdk::*;
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<()> {
    let model = golden_model();
    let mut connection = CloudApiOptions {
        base_url: gateway(),
        ..CloudApiOptions::new(api_key()?)
    };

    // Verify once and explicitly reuse this deployment for both requests.
    let preflight = PreflightOptions {
        config: InferenceConfig {
            base_url: connection.base_url.clone(),
            api_key: connection.api_key.clone(),
            signing_algo: algo()?,
            e2ee: true,
            ohttp: ohttp(),
            golden_measurements: Some(Arc::new(DefaultGoldenMeasurementsVerifier::default())),
            ..Default::default()
        },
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

    let GatewayTlsBinding::Attested { spki_fingerprint } = deployment.gateway.tls_binding.clone()
    else {
        return Err("Missing Gateway TLS binding".into());
    };
    let http = create_pinned_tls_client(&[spki_fingerprint])?;
    connection.http_client = Some(http.clone());
    let ohttp_client = deployment
        .ohttp_key_config
        .map(|config| create_ohttp_client(&config, &connection.base_url, http, vec![]))
        .transpose()?;
    let options = InferenceOptions {
        connection: connection.clone(),
        e2ee: true,
        model_key: deployment.model_key,
        ohttp_client,
        ..Default::default()
    };
    let verify = VerifyResponseOptions {
        connection: &connection,
        gateway: &deployment.gateway,
        models: &deployment.models,
    };

    run_non_streaming_example(&model, options.clone(), verify).await?;
    run_streaming_example(&model, options, verify).await
}

async fn run_non_streaming_example(
    model: &str,
    options: InferenceOptions<'_>,
    verify: VerifyResponseOptions<'_>,
) -> Result<()> {
    let request = chat_params_for(model);
    let receipt = ResponseReceipt::new();
    let completion = create_chat_completion(request, options.with_receipt(&receipt)).await?;
    let verified = verify_response(&receipt, verify).await?;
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
    options: InferenceOptions<'_>,
    verify: VerifyResponseOptions<'_>,
) -> Result<()> {
    let request = chat_params_for(model);
    let receipt = ResponseReceipt::new();
    let stream = create_chat_completion_stream(request, options.with_receipt(&receipt)).await?;
    // Streamed text is provisional until the stream ends and the receipt verifies.
    display_chat_stream(stream).await?;
    let verified = verify_response(&receipt, verify).await?;
    println!(
        "Verified {:?} streaming response.",
        verified.signature_kind()
    );
    Ok(())
}
