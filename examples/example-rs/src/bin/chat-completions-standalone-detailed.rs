use example_rs::utils::{api_key, base_url, chat_params, model_or, Result};
use nearai_inference_sdk::*;

#[tokio::main]
async fn main() -> Result<()> {
    let api_key = api_key()?;
    let model = model_or("deepseek-ai/DeepSeek-V4.1-Flash-1017");
    let cloud = CloudApiOptions {
        base_url: base_url(),
        ..Default::default()
    };
    let signing_algo = SigningAlgo::Ed25519;
    let sources = HardwareSources::default();

    // 1. Verify the deployment

    // 1.1 Verify the Gateway and pin its TLS key.
    let fetched_gateway = fetch_gateway_attestation(
        &cloud,
        GatewayAttestationFetchOptions {
            signing_algo: Some(signing_algo),
            ..Default::default()
        },
    )
    .await?;
    let gateway_collateral = fetch_gateway_collateral(
        &fetched_gateway.attestation,
        &fetched_gateway.client_binding,
        &sources,
    )
    .await?;

    // Check the report locally against the nonce we sent and the TLS key we saw.
    let gateway = verify_gateway_attestation(
        &fetched_gateway.attestation,
        &fetched_gateway.client_binding,
        GatewayAttestationOptions::offline(&gateway_collateral),
        GatewayAttestationVerifiers::default(),
    )
    .await?;

    if gateway.evidence.signer.signing_algo != signing_algo {
        return Err("Unexpected Gateway signing algorithm".into());
    }
    let GatewayTlsBinding::Attested { spki_fingerprint } = &gateway.tls_binding else {
        return Err("Missing verified Gateway TLS pin".into());
    };

    // Use the attested TLS key for every subsequent Gateway request.
    let pinned = create_pinned_tls_client(std::slice::from_ref(spki_fingerprint))?;
    let gateway_connection = CloudApiOptions {
        http_client: Some(pinned),
        ..cloud
    };

    // 1.2 Verify each model replica.
    let fetched_models = fetch_model_attestations(
        &gateway_connection,
        ModelAttestationFetchOptions {
            signing_algo: Some(signing_algo),
            ..ModelAttestationFetchOptions::new(&model)
        },
    )
    .await?;

    // The reports share a nonce. Fetch collateral for each replica's hardware.
    let mut models = Vec::new();
    for attestation in &fetched_models.attestations {
        let collateral =
            fetch_model_collateral(attestation, &fetched_models.client_binding, &sources).await?;

        // Supplying collateral keeps this check local, including any GPU evidence.
        let verified = verify_model_attestation(
            attestation,
            &fetched_models.client_binding,
            ModelAttestationOptions::offline(&collateral),
            ModelAttestationVerifiers::default(),
        )
        .await?;
        models.push(verified);
    }

    // 1.3 Check the Gateway and model reports against Golden Measurements.
    let catalog =
        fetch_golden_measurements_catalog(&gateway, &models, &GoldenMeasurementsSource::default())
            .await?;

    // The catalog includes the Compose files needed for this local check.
    let golden_measurements = verify_golden_measurements(&gateway, &models, Some(&catalog)).await?;

    println!(
        "Verified the Gateway and {} model reports against Golden catalog {}.",
        models.len(),
        golden_measurements.digest
    );

    // 1.4 Select a verified model key for routing and encryption.
    let public_key = models
        .iter()
        .filter(|report| report.evidence.signer.signing_algo == signing_algo)
        .find_map(|report| report.signing_public_key.as_ref())
        .ok_or("No verified Ed25519 model key")?;

    // Pin the request to one verified replica. The SDK derives the encryption
    // key from that replica's Ed25519 signing key.
    let model_key = ModelKey {
        signing_algo,
        public_key: public_key.clone(),
        key_mode: Some(ModelKeyMode::Standard),
        xwing: None,
    };

    // 2. Send an encrypted Chat request

    // 2.1 Use the pinned connection and a fresh receipt for this request.
    let connection = CloudApiOptions {
        api_key: Some(api_key),
        ..gateway_connection
    };
    let receipt = ResponseReceipt::new();

    // 2.2 Encrypt the prompt for the selected replica. The receipt records
    // the response ID and the exact encrypted request and response bytes.
    let completion = create_chat_completion(
        chat_params(&model),
        ChatCompletionOptions {
            connection: connection.clone(),
            model_key: Some(model_key),
            e2ee: true,
            receipt: Some(&receipt),
            ..Default::default()
        },
    )
    .await?;

    // 3. Verify the response signature

    // 3.1 Fetch the signature by the response ID stored in the receipt.
    let signature = fetch_completion_signature(
        &connection,
        CompletionSignatureQuery {
            completion_id: receipt.id()?,
            signing_algo: Some(signing_algo),
        },
    )
    .await?;

    // 3.2 Verify the recorded bytes locally with the signer's attested key.
    let verified = verify_response(
        &receipt,
        VerifyResponseOptions {
            signature: SignatureSource::Offline(&signature),
            gateway: &gateway,
            models: &models,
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
