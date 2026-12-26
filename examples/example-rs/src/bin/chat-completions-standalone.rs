use example_rs::utils::{api_key, base_url, chat_params, model_or, Result};
use nearai_inference_sdk::*;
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

    // 2. Send an encrypted Chat request

    // Pin both inference and signature lookups to the verified Gateway.
    let pinned = create_pinned_tls_client(std::slice::from_ref(spki_fingerprint))?;
    let connection = CloudApiOptions {
        base_url,
        http_client: Some(pinned),
        ..CloudApiOptions::new(api_key)
    };
    let receipt = ResponseReceipt::new();
    let completion = create_chat_completion(
        chat_params(&model),
        ChatCompletionOptions {
            connection: connection.clone(),
            model_key: deployment.model_key,
            e2ee: true,
            receipt: Some(&receipt),
            ..Default::default()
        },
    )
    .await?;

    // 3. Verify the response signature

    let verified = verify_response(
        &receipt,
        VerifyResponseOptions {
            signature: SignatureSource::Online(&connection),
            gateway: &deployment.gateway,
            models: &deployment.models,
        },
    )
    .await?;

    println!("Verified {:?} response.", verified.signature_kind());
    println!(
        "{}",
        completion["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or_default()
    );
    Ok(())
}
