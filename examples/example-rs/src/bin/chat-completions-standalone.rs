use example_rs::utils::*;
use nearai_inference_sdk::*;
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<()> {
    let model = golden_model();
    let base_url = gateway();

    // Verify once and explicitly reuse this deployment for both requests.
    let preflight = PreflightOptions {
        base_url: base_url.clone(),
        golden_measurements: Some(Arc::new(DefaultGoldenMeasurementsVerifier::default())),
        ..Default::default()
    };
    let deployment = verify_deployment(&model, preflight).await?;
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
        ..CloudApiOptions::new(api_key()?)
    };

    run_non_streaming_example(&model, &connection, &deployment).await?;
    run_streaming_example(&model, &connection, &deployment).await
}

async fn run_non_streaming_example(
    model: &str,
    connection: &CloudApiOptions,
    deployment: &AttestationVerificationResult,
) -> Result<()> {
    let receipt = ResponseReceipt::new();
    let options = ChatCompletionOptions {
        connection: connection.clone(),
        e2ee: true,
        model_key: deployment.model_key.clone(),
        receipt: Some(&receipt),
        ..Default::default()
    };
    let completion = create_chat_completion(chat_params_for(model), options).await?;
    let verified = verify_response(
        &receipt,
        VerifyResponseOptions {
            signature: SignatureSource::Online(connection),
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

async fn run_streaming_example(
    model: &str,
    connection: &CloudApiOptions,
    deployment: &AttestationVerificationResult,
) -> Result<()> {
    let receipt = ResponseReceipt::new();
    let options = ChatCompletionOptions {
        connection: connection.clone(),
        e2ee: true,
        model_key: deployment.model_key.clone(),
        receipt: Some(&receipt),
        ..Default::default()
    };
    let stream = create_chat_completion_stream(chat_params_for(model), options).await?;
    // Streamed text is provisional until the stream ends and the receipt verifies.
    display_chat_stream(stream).await?;
    // Fetch the signature once, then verify the receipt offline.
    let signature = fetch_completion_signature(
        connection,
        CompletionSignatureQuery {
            completion_id: receipt.id()?,
            signing_algo: Some(deployment.gateway.evidence.signer.signing_algo),
        },
    )
    .await?;
    let verified = verify_response(
        &receipt,
        VerifyResponseOptions {
            signature: SignatureSource::Offline(&signature),
            gateway: &deployment.gateway,
            models: &deployment.models,
        },
    )
    .await?;
    println!(
        "Verified {:?} streaming response.",
        verified.signature_kind()
    );
    Ok(())
}
