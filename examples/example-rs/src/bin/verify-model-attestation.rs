use example_rs::utils::{gateway, nonempty_env, Result, MODEL};
use nearai_inference_sdk::*;

async fn verify(model: &str) -> Result<()> {
    let cloud = CloudApiOptions {
        base_url: gateway(),
        ..Default::default()
    };
    let fetched =
        fetch_model_attestations(&cloud, ModelAttestationFetchOptions::new(model)).await?;
    if fetched.attestations.is_empty() {
        return Err("No model attestation returned".into());
    }
    for report in &fetched.attestations {
        let collateral =
            fetch_model_collateral(report, &fetched.client_binding, &HardwareSources::default())
                .await?;
        let checked = verify_model_attestation(
            report,
            &fetched.client_binding,
            ModelAttestationOptions::offline(&collateral),
            ModelAttestationVerifiers::default(),
        )
        .await?;
        println!(
            "{model}    TCB {:?}    GPU {:?}    Compose Manager verified {}",
            checked.evidence.tcb_status,
            checked.gpu_evidence,
            checked.evidence.deployment.compose_manager.is_some()
        );
        println!("{:#?}", checked.evidence.deployment.runtime_measurements);
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    if let Some(model) = nonempty_env("NEARAI_MODEL") {
        return verify(&model).await;
    }
    let mut failed = false;
    for model in [MODEL, "deepseek-ai/DeepSeek-V4.1-Flash-1214"] {
        if let Err(error) = verify(model).await {
            eprintln!("Attestation rejected for {model}: {error}");
            failed = true;
        }
    }
    if failed {
        return Err("One or more model checks failed".into());
    }
    Ok(())
}
