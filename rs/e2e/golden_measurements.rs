use super::required_env;
use nearai_inference_sdk::{
    DefaultGoldenMeasurementsVerifier, InferenceClient, InferenceClientOptions,
};
use std::{error::Error, sync::Arc};

pub(super) async fn verify(model: &str) -> Result<(), Box<dyn Error>> {
    let client = InferenceClient::with_options(InferenceClientOptions {
        base_url: required_env("NEARAI_BASE_URL")?,
        golden_measurements: Some(Arc::new(DefaultGoldenMeasurementsVerifier::default())),
        ..Default::default()
    })?;
    let result = client.verify_deployment(model).await?;
    let golden = result.golden_measurements.expect("Golden Measurements");
    assert_eq!(golden.schema_version, 1);
    assert_eq!(hex::decode(golden.digest)?.len(), 32);
    assert_eq!(golden.gateway.boot, "verified");
    assert!(!result.models.is_empty());
    assert_eq!(golden.models.len(), result.models.len());
    for report in golden.models {
        assert_eq!(report.boot, "verified");
    }
    Ok(())
}
