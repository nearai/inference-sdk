use example_rs::utils::{base_url, Result};
use nearai_inference_sdk::*;

#[tokio::main]
async fn main() -> Result<()> {
    let selected = std::env::var("NEARAI_MODEL").unwrap_or_default();
    let models = if selected.is_empty() {
        vec!["z-ai/glm-5.3-flash", "deepseek-ai/DeepSeek-V4.1-Flash-1214"]
    } else {
        vec![selected.as_str()]
    };

    let mut failed = false;
    for model in models {
        if let Err(error) = verify_model(model).await {
            eprintln!("Attestation rejected for {model}: {error}");
            failed = true;
        }
    }
    if failed {
        return Err("One or more model checks failed".into());
    }
    Ok(())
}

async fn verify_model(model: &str) -> Result<()> {
    let cloud = CloudApiOptions {
        base_url: base_url(),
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
        let verified = verify_model_attestation(
            report,
            &fetched.client_binding,
            ModelAttestationOptions::offline(&collateral),
            ModelAttestationVerifiers::default(),
        )
        .await?;
        let cpu = match collateral.cpu {
            CpuCollateral::Intel(_) => "intel",
            CpuCollateral::Amd(_) => "amd",
            _ => "unknown",
        };
        println!(
            "{model}: CPU {cpu}, TCB {:?}, GPU {:?}, Compose Manager verified: {}",
            verified.evidence.tcb_status,
            verified.gpu_evidence,
            verified.evidence.deployment.compose_manager.is_some()
        );
        println!("{:#?}", verified.evidence.deployment.runtime_measurements);
    }
    Ok(())
}
