use example_rs::utils::{gateway, golden_model, Result};
use nearai_inference_sdk::*;

#[tokio::main]
async fn main() -> Result<()> {
    // Only prepare() needs network access.
    let materials = prepare().await?;
    let result = verify(materials).await?;
    println!("{result:#?}");
    Ok(())
}

struct Materials {
    gateway: FetchedGatewayAttestation,
    gateway_collateral: GatewayCollateral,
    models: Vec<(ModelAttestation, ModelCollateral)>,
    model_binding: ModelClientBinding,
    golden: GoldenMeasurementsMaterials,
}

async fn prepare() -> Result<Materials> {
    let mut cloud = CloudApiOptions {
        base_url: gateway(),
        ..Default::default()
    };
    let sources = HardwareSources::default();
    let gateway =
        fetch_gateway_attestation(&cloud, GatewayAttestationFetchOptions::default()).await?;
    let gateway_collateral =
        fetch_gateway_collateral(&gateway.attestation, &gateway.client_binding, &sources).await?;
    let (verified_gateway, pin) = check_gateway(&gateway, &gateway_collateral).await?;

    cloud.http_client = Some(create_pinned_tls_client(&[pin])?);
    let fetched =
        fetch_model_attestations(&cloud, ModelAttestationFetchOptions::new(&golden_model()))
            .await?;
    let model_binding = fetched.client_binding;
    let mut models = Vec::new();
    for report in fetched.attestations {
        let collateral = fetch_model_collateral(&report, &model_binding, &sources).await?;
        models.push((report, collateral));
    }
    let verified_models = check_models(&models, &model_binding).await?;
    let golden = fetch_golden_measurements_materials(
        &verified_gateway,
        &verified_models,
        &GoldenMeasurementsSource::default(),
    )
    .await?;

    Ok(Materials {
        gateway,
        gateway_collateral,
        models,
        model_binding,
        golden,
    })
}

async fn verify(materials: Materials) -> Result<GoldenMeasurementsResult> {
    let (gateway, _) = check_gateway(&materials.gateway, &materials.gateway_collateral).await?;
    let models = check_models(&materials.models, &materials.model_binding).await?;
    let files = materials.golden;
    let catalog = GoldenMeasurementsCatalog::from_signed(
        &files.catalog_json,
        &files.signature_bundle,
        files.compose_files,
    )?;
    Ok(verify_golden_measurements(&gateway, &models, Some(&catalog)).await?)
}

async fn check_gateway(
    gateway: &FetchedGatewayAttestation,
    collateral: &GatewayCollateral,
) -> Result<(VerifiedGatewayAttestation, String)> {
    let checked = verify_gateway_attestation(
        &gateway.attestation,
        &gateway.client_binding,
        GatewayAttestationOptions::offline(collateral),
        GatewayAttestationVerifiers::default(),
    )
    .await?;
    let pin = match &checked.tls_binding {
        GatewayTlsBinding::Attested { spki_fingerprint } if !spki_fingerprint.is_empty() => {
            spki_fingerprint.clone()
        }
        _ => return Err("Missing attested Gateway TLS fingerprint".into()),
    };
    Ok((checked, pin))
}

async fn check_models(
    models: &[(ModelAttestation, ModelCollateral)],
    binding: &ModelClientBinding,
) -> Result<Vec<VerifiedModelAttestation>> {
    if models.is_empty() {
        return Err("No model attestation returned".into());
    }
    let mut checked = Vec::new();
    for (report, collateral) in models {
        let model = verify_model_attestation(
            report,
            binding,
            ModelAttestationOptions::offline(collateral),
            ModelAttestationVerifiers::default(),
        )
        .await?;
        checked.push(model);
    }
    Ok(checked)
}
