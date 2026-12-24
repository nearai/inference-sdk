use example_rs::utils::*;
use nearai_inference_sdk::*;

#[tokio::main]
async fn main() -> Result<()> {
    let cloud = CloudApiOptions {
        base_url: gateway(),
        ..Default::default()
    };
    let available = list_models(&cloud).await?;
    println!("Available models: {}", available.data.len());

    let page = list_model_catalog(
        ModelCatalogParams {
            limit: Some(5),
            offset: Some(0),
        },
        &cloud,
    )
    .await?;
    for entry in page.models {
        println!("{} ({})", entry.model_id, entry.metadata.provider_type);
    }
    let entry = retrieve_model(&model(), &cloud).await?;
    // Catalog flags describe capabilities. Use verify_deployment to check the actual deployment.
    println!(
        "{} advertises attestation support: {}",
        entry.model_id, entry.metadata.attestation_supported
    );
    Ok(())
}
