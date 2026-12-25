use example_rs::utils::*;
use nearai_inference_sdk::*;
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<()> {
    // Cloning the options shares the same verifier instances through Arc.
    let mut shared = InferenceClientOptions {
        base_url: gateway(),
        golden_measurements: Some(Arc::new(DefaultGoldenMeasurementsVerifier::default())),
        ..Default::default()
    };
    let intel = Arc::new(DefaultIntelCpuVerifier::default());
    shared.gateway_verification.cpu.intel = Some(intel.clone());
    shared.model_verification.cpu.intel = Some(intel);
    shared.model_verification.cpu.amd = Some(Arc::new(DefaultAmdCpuVerifier::default()));
    shared.model_verification.gpu.nvidia = Some(Arc::new(DefaultNvidiaGpuVerifier::default()));

    let model = golden_model();
    let client_a = InferenceClient::with_options(shared.clone())?;
    let client_b = InferenceClient::with_options(shared.clone())?;

    client_a.verify_deployment(&model).await?;
    client_b.verify_deployment(&model).await?;

    let options = VerifyDeploymentOptions {
        base_url: shared.base_url,
        gateway_verification: shared.gateway_verification,
        model_verification: shared.model_verification,
        golden_measurements: shared.golden_measurements,
        ..Default::default()
    };
    verify_deployment(&model, options.clone()).await?;
    verify_deployment(&model, options).await?;
    Ok(())
}
