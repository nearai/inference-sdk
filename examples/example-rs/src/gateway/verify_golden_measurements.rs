use example_rs::utils::{gateway, model, Result};
use nearai_inference_sdk::{
    DefaultGoldenMeasurementsVerifier, InferenceClient, InferenceClientOptions,
};
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<()> {
    let client = InferenceClient::with_options(InferenceClientOptions {
        base_url: gateway(),
        golden_measurements: Some(Arc::new(DefaultGoldenMeasurementsVerifier::default())),
        ..Default::default()
    })?;
    let result = client.verify(&model()).await?;
    println!("{:#?}", result.golden_measurements);
    Ok(())
}
