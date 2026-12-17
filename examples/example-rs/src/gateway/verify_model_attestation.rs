use example_rs::utils::{gateway, model, Result};
use nearai_inference_sdk::{
    parse_model_collateral_params, verify_model_attestation, AmdSnpCollateral,
    AmdSnpCollateralParams, AttestationClient, AttestationOptions, CpuCollateral,
    CpuCollateralParams, GpuCollateral, IntelCollateralParams, IntelPcsResponse,
    IntelTdxCollateral, ModelCollateral, SigningAlgo,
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
        let params = parse_model_collateral_params(report)?;
        let cpu = match params.cpu {
            CpuCollateralParams::Intel(data) => intel_collateral(&http, data).await?,
            CpuCollateralParams::Amd(data) => amd_collateral(&http, data).await?,
        };
        let gpu = match &report.nvidia_payload {
            Some(payload) => Some(nvidia_collateral(&http, payload).await?),
            None => None,
        };
        let compose_manager = match params.compose_manager {
            Some(manager) => Some(intel_collateral(&http, manager).await?),
            None => None,
        };
        let collateral = ModelCollateral {
            cpu,
            gpu,
            compose_manager,
        };
        let verified = verify_model_attestation(
            report,
            &fetched.client_binding,
            AttestationOptions {
                policy: None,
                collateral: Some(&collateral),
            },
            Default::default(),
        )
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

async fn amd_collateral(http: &Client, params: AmdSnpCollateralParams) -> Result<CpuCollateral> {
    async fn get(http: &Client, path: &str) -> Result<Vec<u8>> {
        Ok(http
            .get(format!("https://kdsintf.amd.com{path}"))
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?
            .to_vec())
    }
    let crl = get(http, &params.crl_path).await?;
    let (vcek, chain) = match (params.vcek_path, params.chain_path) {
        (Some(vcek), Some(chain)) => (
            Some(get(http, &vcek).await?),
            Some(get(http, &chain).await?),
        ),
        (None, None) => (None, None),
        _ => return Err("missing AMD certificate path".into()),
    };
    Ok(CpuCollateral::Amd(AmdSnpCollateral { crl, vcek, chain }))
}

async fn intel_collateral(http: &Client, params: IntelCollateralParams) -> Result<CpuCollateral> {
    let IntelCollateralParams { fmspc, ca } = params;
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
    Ok(CpuCollateral::Intel(IntelTdxCollateral {
        pck_crl,
        tcb_info,
        qe_identity,
        root_ca_crl: root.body,
        pck_certificate: None,
    }))
}

async fn nvidia_collateral(http: &Client, payload: &str) -> Result<GpuCollateral> {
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
    Ok(GpuCollateral::Nvidia {
        request_payload: payload.to_owned(),
        attestation_jwt,
        trusted_jwks,
    })
}
