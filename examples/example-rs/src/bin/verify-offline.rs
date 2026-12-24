use example_rs::utils::{api_key, chat_params_for, gateway, golden_model, Result};
use nearai_inference_sdk::*;

#[tokio::main]
async fn main() -> Result<()> {
    let chat = std::env::args().any(|arg| arg == "--chat");
    let chat_key = if chat { Some(api_key()?) } else { None };
    let cloud = CloudApiOptions {
        base_url: gateway(),
        ..Default::default()
    };
    let model = golden_model();
    let materials = fetch_attestation_materials(&model, &cloud).await?;
    let (gateway, models) = verify_attestations_offline(materials).await?;

    // The verified reports determine which Compose files to download.
    let files = fetch_golden_measurements_materials(
        &gateway,
        &models,
        &GoldenMeasurementsSource::default(),
    )
    .await?;
    let result = verify_golden_measurements_offline(&gateway, &models, files).await?;
    println!("{result:#?}");

    if let Some(key) = chat_key {
        let connection = CloudApiOptions {
            api_key: Some(key),
            ..cloud
        };
        let (receipt, signature) =
            fetch_response_materials(&model, &connection, gateway.evidence.signer.signing_algo)
                .await?;
        let verified = verify_response(
            &receipt,
            VerifyResponseOptions {
                signature: SignatureSource::Offline(&signature),
                gateway: &gateway,
                models: &models,
            },
        )
        .await?;
        println!("Verified {:?} response offline.", verified.signature_kind());
    }
    Ok(())
}

struct AttestationMaterials {
    gateway: FetchedGatewayAttestation,
    gateway_collateral: GatewayCollateral,
    models: Vec<(ModelAttestation, ModelCollateral)>,
    model_binding: ModelClientBinding,
}

async fn fetch_attestation_materials(
    model: &str,
    cloud: &CloudApiOptions,
) -> Result<AttestationMaterials> {
    let sources = HardwareSources::default();
    let gateway =
        fetch_gateway_attestation(cloud, GatewayAttestationFetchOptions::default()).await?;
    let fetched = fetch_model_attestations(cloud, ModelAttestationFetchOptions::new(model)).await?;
    if fetched.attestations.is_empty() {
        return Err("No model attestation returned".into());
    }

    let gateway_collateral =
        fetch_gateway_collateral(&gateway.attestation, &gateway.client_binding, &sources).await?;
    let model_binding = fetched.client_binding;
    let mut models = Vec::new();
    for report in fetched.attestations {
        let collateral = fetch_model_collateral(&report, &model_binding, &sources).await?;
        models.push((report, collateral));
    }
    Ok(AttestationMaterials {
        gateway,
        gateway_collateral,
        models,
        model_binding,
    })
}

async fn verify_attestations_offline(
    materials: AttestationMaterials,
) -> Result<(VerifiedGatewayAttestation, Vec<VerifiedModelAttestation>)> {
    let gateway = verify_gateway_attestation(
        &materials.gateway.attestation,
        &materials.gateway.client_binding,
        GatewayAttestationOptions::offline(&materials.gateway_collateral),
        GatewayAttestationVerifiers::default(),
    )
    .await?;
    let mut models = Vec::new();
    for (report, collateral) in &materials.models {
        let model = verify_model_attestation(
            report,
            &materials.model_binding,
            ModelAttestationOptions::offline(collateral),
            ModelAttestationVerifiers::default(),
        )
        .await?;
        models.push(model);
    }
    Ok((gateway, models))
}

async fn verify_golden_measurements_offline(
    gateway: &VerifiedGatewayAttestation,
    models: &[VerifiedModelAttestation],
    files: GoldenMeasurementsMaterials,
) -> Result<GoldenMeasurementsResult> {
    let catalog = GoldenMeasurementsCatalog::from_signed(
        &files.catalog_json,
        &files.signature_bundle,
        files.compose_files,
    )?;
    Ok(verify_golden_measurements(gateway, models, Some(&catalog)).await?)
}

async fn fetch_response_materials(
    model: &str,
    cloud: &CloudApiOptions,
    signing_algo: SigningAlgo,
) -> Result<(ResponseReceipt, CompletionSignature)> {
    let receipt = ResponseReceipt::new();
    let options = ChatCompletionOptions {
        connection: cloud.clone(),
        receipt: Some(&receipt),
        ..Default::default()
    };
    create_chat_completion(chat_params_for(model), options).await?;
    let signature = fetch_completion_signature(
        cloud,
        CompletionSignatureQuery {
            completion_id: receipt.id()?,
            signing_algo: Some(signing_algo),
        },
    )
    .await?;
    Ok((receipt, signature))
}
