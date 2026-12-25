use example_rs::utils::{base_url, model_or, Result};
use nearai_inference_sdk::*;
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<()> {
    // Both clients and standalone calls share the same verifier instances.
    let cpu: CpuVerifiers = CpuVerifiers {
        intel: Some(Arc::new(DefaultIntelCpuVerifier::default())),
        amd: Some(Arc::new(DefaultAmdCpuVerifier::default())),
    };
    let gpu: GpuVerifiers = GpuVerifiers {
        nvidia: Some(Arc::new(DefaultNvidiaGpuVerifier::default())),
    };
    let golden_measurements = Arc::new(DefaultGoldenMeasurementsVerifier::default());

    let shared = InferenceClientOptions {
        base_url: base_url(),
        gateway_verification: GatewayVerificationOptions {
            cpu: cpu.clone(),
            ..Default::default()
        },
        model_verification: ModelVerificationOptions {
            cpu,
            gpu,
            ..Default::default()
        },
        golden_measurements: Some(golden_measurements),
        ..Default::default()
    };

    let model = model_or("deepseek-ai/DeepSeek-V4.1-Flash-1017");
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
