use dcap_qvl::{intel, quote::Quote};
use example_rs::utils::{gateway, model, Result};
use nearai_inference_sdk::{
    verify_model_attestation_local, AttestationClient, CpuVerificationMaterials,
    GpuVerificationMaterials, IntelPcsResponse, IntelTdxCollateral, ModelVerificationMaterials,
    SigningAlgo,
};
use reqwest::{redirect::Policy, Client};
use serde_json::Value;
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<()> {
    let model = model();
    let http = Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(45))
        .build()?;
    let client = AttestationClient::with_base_url(None, &gateway())?.with_http_client(http.clone());
    let fetched = client
        .fetch_model_attestations(&model, Some(SigningAlgo::Ed25519), None)
        .await?;
    if fetched.attestations.is_empty() {
        return Err(format!("No attestation returned for {model}").into());
    }
    for report in &fetched.attestations {
        let cpu = intel_materials(&http, &report.evidence.intel_quote).await?;
        let gpu = match &report.nvidia_payload {
            Some(payload) => Some(nvidia_materials(&http, payload).await?),
            None => None,
        };
        let compose_manager = match &report.compose_manager_attestation {
            Some(manager) => Some(intel_materials(&http, &manager.intel_quote).await?),
            None => None,
        };
        let materials = ModelVerificationMaterials {
            cpu,
            gpu,
            compose_manager,
        };
        let verified =
            verify_model_attestation_local(report, &fetched.client_binding, &materials, None)
                .await?;
        println!(
            "{model}: TCB {:?}, GPU {:?}, Compose Manager verified: {}",
            verified.evidence.tcb_status,
            verified.gpu_evidence,
            verified.evidence.deployment.compose_manager.is_some()
        );
    }
    Ok(())
}

async fn pcs(http: &Client, url: &str) -> Result<IntelPcsResponse> {
    let response = http.get(url).send().await?.error_for_status()?;
    let headers = response
        .headers()
        .iter()
        .map(|(name, value)| Ok((name.to_string(), value.to_str()?.to_owned())))
        .collect::<Result<_>>()?;
    Ok(IntelPcsResponse {
        body: response.bytes().await?.to_vec(),
        headers,
    })
}

// The TDX quote carries the PCK certificate chain used to select PCS collateral.
async fn intel_materials(http: &Client, encoded: &str) -> Result<CpuVerificationMaterials> {
    let quote = Quote::parse(&hex::decode(encoded.trim_start_matches("0x"))?)?;
    let fmspc = hex::encode(intel::quote_fmspc(&quote)?);
    let ca = intel::quote_ca(&quote)?.as_id_str();
    let base = "https://api.trustedservices.intel.com";
    let pck_url = format!("{base}/sgx/certification/v4/pckcrl?ca={ca}&encoding=der");
    let tcb_url = format!("{base}/tdx/certification/v4/tcb?fmspc={fmspc}");
    let qe_url = format!("{base}/tdx/certification/v4/qe/identity?update=standard");
    let (pck_crl, tcb_info, qe_identity, root) = tokio::try_join!(
        pcs(http, &pck_url),
        pcs(http, &tcb_url),
        pcs(http, &qe_url),
        pcs(
            http,
            "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"
        )
    )?;
    Ok(CpuVerificationMaterials::Intel(IntelTdxCollateral {
        pck_crl,
        tcb_info,
        qe_identity,
        root_ca_crl: root.body,
        pck_certificate: None,
    }))
}

async fn nvidia_materials(http: &Client, payload: &str) -> Result<GpuVerificationMaterials> {
    let base = "https://nras.attestation.nvidia.com";
    let verdict: Value = http
        .post(format!("{base}/v3/attest/gpu"))
        .header("content-type", "application/json")
        .body(payload.to_owned())
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    if verdict.pointer("/0/0").and_then(Value::as_str) != Some("JWT") {
        return Err("Missing NRAS overall JWT".into());
    }
    let attestation_jwt = verdict
        .pointer("/0/1")
        .and_then(Value::as_str)
        .ok_or("Missing NRAS overall JWT")?
        .to_owned();
    let trusted_jwks = http
        .get(format!("{base}/.well-known/jwks.json"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    Ok(GpuVerificationMaterials::Nvidia {
        attestation_jwt,
        trusted_jwks,
    })
}
