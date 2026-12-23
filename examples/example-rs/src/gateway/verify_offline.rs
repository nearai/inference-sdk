// Prepare evidence online. Keep the challenge and trusted NVIDIA keys under the verifier's control.
use example_rs::utils::{gateway, golden_model, Result};
use nearai_inference_sdk::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::Path,
};

#[derive(Serialize, Deserialize)]
struct Archive {
    gateway: GatewayAttestation,
    gateway_collateral: GatewayCollateral,
    reports: Vec<ModelAttestation>,
    collateral: Vec<ModelCollateral>,
    golden: GoldenMeasurementsMaterials,
}

#[derive(Serialize, Deserialize)]
struct Trust {
    gateway: GatewayClientBinding,
    model: ModelClientBinding,
    nvidia_jwks: Vec<Option<Value>>,
}

async fn check_gateway(
    report: &GatewayAttestation,
    binding: &GatewayClientBinding,
    collateral: &GatewayCollateral,
) -> Result<(VerifiedGatewayAttestation, String)> {
    let checked = verify_gateway_attestation(
        report,
        binding,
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
    reports: &[ModelAttestation],
    binding: &ModelClientBinding,
    collateral: &[ModelCollateral],
) -> Result<Vec<VerifiedModelAttestation>> {
    if reports.is_empty() || reports.len() != collateral.len() {
        return Err("Expected collateral for every model report".into());
    }
    let mut checked = Vec::new();
    for (report, material) in reports.iter().zip(collateral) {
        let model = verify_model_attestation(
            report,
            binding,
            ModelAttestationOptions::offline(material),
            ModelAttestationVerifiers::default(),
        )
        .await?;
        checked.push(model);
    }
    Ok(checked)
}

fn take_gpu_keys(collateral: &mut [ModelCollateral]) -> Result<Vec<Option<Value>>> {
    // Extract trusted keys before serializing the transferable evidence.
    let mut nvidia_jwks = Vec::new();
    for material in collateral {
        nvidia_jwks.push(match &mut material.gpu {
            Some(GpuCollateral::Nvidia { trusted_jwks, .. }) => Some(trusted_jwks.take()),
            None => None,
            _ => return Err("Unsupported GPU collateral".into()),
        });
    }
    Ok(nvidia_jwks)
}

fn restore_gpu_keys(collateral: &mut [ModelCollateral], keys: Vec<Option<Value>>) -> Result<()> {
    if collateral.len() != keys.len() {
        return Err("Wrong number of trusted model inputs".into());
    }
    for (material, key) in collateral.iter_mut().zip(keys) {
        match (&mut material.gpu, key) {
            (Some(GpuCollateral::Nvidia { trusted_jwks, .. }), Some(key))
                if trusted_jwks.is_null() =>
            {
                *trusted_jwks = key
            }
            (None, None) => {}
            _ => return Err("Expected NVIDIA keys from the trusted local file only".into()),
        }
    }
    Ok(())
}

async fn prepare() -> Result<(Archive, Trust)> {
    let mut cloud = CloudApiOptions {
        base_url: gateway(),
        ..Default::default()
    };
    let sources = HardwareSources::default();
    let fetched =
        fetch_gateway_attestation(&cloud, GatewayAttestationFetchOptions::default()).await?;
    let gateway_collateral =
        fetch_gateway_collateral(&fetched.attestation, &fetched.client_binding, &sources).await?;
    let (gateway, pin) = check_gateway(
        &fetched.attestation,
        &fetched.client_binding,
        &gateway_collateral,
    )
    .await?;
    cloud.http_client = Some(create_pinned_tls_client(&[pin])?);
    let fetched_models =
        fetch_model_attestations(&cloud, ModelAttestationFetchOptions::new(&golden_model()))
            .await?;
    let mut collateral = Vec::new();
    for report in &fetched_models.attestations {
        collateral
            .push(fetch_model_collateral(report, &fetched_models.client_binding, &sources).await?);
    }
    let models = check_models(
        &fetched_models.attestations,
        &fetched_models.client_binding,
        &collateral,
    )
    .await?;
    let golden = fetch_golden_measurements_materials(
        &gateway,
        &models,
        &GoldenMeasurementsSource::default(),
    )
    .await?;

    let nvidia_jwks = take_gpu_keys(&mut collateral)?;
    let archive = Archive {
        gateway: fetched.attestation,
        gateway_collateral,
        reports: fetched_models.attestations,
        collateral,
        golden,
    };
    let trust = Trust {
        gateway: fetched.client_binding,
        model: fetched_models.client_binding,
        nvidia_jwks,
    };
    Ok((archive, trust))
}

async fn verify(mut archive: Archive, trust: Trust) -> Result<GoldenMeasurementsResult> {
    let (gateway, _) = check_gateway(
        &archive.gateway,
        &trust.gateway,
        &archive.gateway_collateral,
    )
    .await?;
    restore_gpu_keys(&mut archive.collateral, trust.nvidia_jwks)?;
    let models = check_models(&archive.reports, &trust.model, &archive.collateral).await?;
    let files = archive.golden;
    let catalog = GoldenMeasurementsCatalog::from_signed(
        &files.catalog_json,
        &files.signature_bundle,
        files.compose_files,
    )?;
    Ok(verify_golden_measurements(&gateway, &models, Some(&catalog)).await?)
}

fn create(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    Ok(options.open(path)?)
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [command, evidence, trust] = args.as_slice() else {
        return Err(
            "Usage: gateway-verify-offline <prepare|verify> evidence.json trusted.json".into(),
        );
    };
    match command.as_str() {
        "prepare" => {
            if evidence == trust
                || Path::new(evidence).try_exists()?
                || Path::new(trust).try_exists()?
            {
                return Err("Choose two distinct new file paths".into());
            }
            let (archive, inputs) = prepare().await?;
            let encoded = serde_json::to_vec(&archive)?;
            let trusted = serde_json::to_vec(&inputs)?;
            let mut archive_file = create(Path::new(evidence))?;
            let mut trust_file = create(Path::new(trust))?;
            trust_file.write_all(&trusted)?;
            archive_file.write_all(&encoded)?;
            println!("Evidence saved to {evidence}. Keep {trust} with the verifier.");
        }
        "verify" => {
            let archive = serde_json::from_slice(&std::fs::read(evidence)?)?;
            let inputs = serde_json::from_slice(&std::fs::read(trust)?)?;
            let result = verify(archive, inputs).await?;
            println!(
                "Verified Gateway and {} model reports against catalog {}.",
                result.models.len(),
                result.digest
            );
        }
        _ => return Err("Expected prepare or verify".into()),
    }
    Ok(())
}

#[test]
fn replay_uses_only_verifier_held_gpu_keys() {
    let mut materials = [ModelCollateral {
        cpu: CpuCollateral::Amd(AmdSnpCollateral {
            crl: vec![1, 2, 3],
            vcek: None,
            chain: None,
        }),
        gpu: Some(GpuCollateral::Nvidia {
            request_payload: "request".into(),
            attestation_jwt: "verdict".into(),
            trusted_jwks: serde_json::json!({"keys":["verifier-controlled"]}),
        }),
        compose_manager: None,
    }];
    let original = serde_json::to_value(&materials).unwrap();
    let trusted = take_gpu_keys(&mut materials).unwrap();
    let evidence = serde_json::to_vec(&materials).unwrap();
    assert!(!std::str::from_utf8(&evidence)
        .unwrap()
        .contains("verifier-controlled"));
    let mut replay: Vec<ModelCollateral> = serde_json::from_slice(&evidence).unwrap();
    assert!(restore_gpu_keys(&mut replay, Vec::new()).is_err());
    restore_gpu_keys(&mut replay, trusted.clone()).unwrap();
    assert_eq!(serde_json::to_value(&replay).unwrap(), original);
    // Reject a bundle that supplies its own keys alongside the verifier's.
    assert!(restore_gpu_keys(&mut replay, trusted).is_err());
}
