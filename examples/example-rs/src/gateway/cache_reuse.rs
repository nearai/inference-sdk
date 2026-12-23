use example_rs::utils::*;
use nearai_inference_sdk::*;
use std::sync::Arc;

fn show(label: &str, report: AttestationVerificationResult) -> Result<()> {
    let golden = report.golden_measurements.ok_or("Missing Golden result")?;
    println!(
        "{label}    Gateway nonce {}    catalog {}",
        report.gateway.report.evidence.nonce, golden.digest
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut shared = InferenceConfig {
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
    let a = InferenceClient::with_options(shared.clone().into())?;
    let b = InferenceClient::with_options(shared.clone().into())?;
    let options = PreflightOptions {
        config: shared,
        ..Default::default()
    };
    // Only A's second call reuses a session. Every call checks the Golden policy.
    show("Client A", a.verify_deployment(&model).await?)?;
    show("Client A again", a.verify_deployment(&model).await?)?;
    show("Client B", b.verify_deployment(&model).await?)?;
    show(
        "Standalone 1",
        verify_deployment(&model, options.clone()).await?,
    )?;
    show("Standalone 2", verify_deployment(&model, options).await?)?;
    Ok(())
}
