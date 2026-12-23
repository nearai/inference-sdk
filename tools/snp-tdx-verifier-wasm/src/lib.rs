#[path = "../../../rs/src/hardware/certificate.rs"]
mod certificate;
#[path = "../../../rs/src/hardware/dstack/mod.rs"]
mod dstack;
#[path = "../../../rs/src/hardware/snp/mod.rs"]
mod snp;

#[cfg(target_arch = "wasm32")]
#[link_section = "third_party_licenses"]
#[used]
static LICENSES: [u8; include_bytes!("../THIRD_PARTY_NOTICES").len()] =
    *include_bytes!("../THIRD_PARTY_NOTICES");

use anyhow::Result;
use dstack::{Evidence, HardwareClaims, Prepared};
use serde::Deserialize;
use serde_json::{json, Value};
use snp::{Collateral, SnpReportEvidence};

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Operation {
    Prepare {
        attestation: String,
    },
    VerifyDeployment {
        attestation: String,
        claims: HardwareClaims,
        app_compose: String,
    },
    SnpCollateralPaths {
        report: String,
        cert_chain: Vec<String>,
    },
    VerifySnpReport {
        report: String,
        cert_chain: Vec<String>,
        crl: String,
        vcek: Option<String>,
        chain: Option<String>,
        now: u64,
    },
}

fn snp_evidence(report: String, cert_chain: Vec<String>) -> Result<SnpReportEvidence> {
    Ok(SnpReportEvidence {
        report: hex::decode(report)?,
        cert_chain: cert_chain
            .into_iter()
            .map(hex::decode)
            .collect::<Result<_, _>>()?,
    })
}

fn evaluate(input: &[u8]) -> Result<Value> {
    Ok(match serde_json::from_slice(input)? {
        Operation::Prepare { attestation } => match Evidence::decode(&attestation)?.prepare()? {
            Prepared::Tdx { quote } => json!({ "kind": "tdx", "quote": quote }),
            Prepared::SevSnp(snp) => json!({
                "kind": "sev-snp",
                "report": hex::encode(snp.report),
                "cert_chain": snp.cert_chain.iter().map(hex::encode).collect::<Vec<_>>(),
            }),
        },
        Operation::VerifyDeployment {
            attestation,
            claims,
            app_compose,
        } => serde_json::to_value(
            Evidence::decode(&attestation)?.verify_deployment(&claims, &app_compose)?,
        )?,
        Operation::SnpCollateralPaths { report, cert_chain } => {
            serde_json::to_value(snp_evidence(report, cert_chain)?.collateral_paths()?)?
        }
        Operation::VerifySnpReport {
            report,
            cert_chain,
            crl,
            vcek,
            chain,
            now,
        } => {
            let chain = chain.map(hex::decode).transpose()?;
            let vcek = vcek.map(hex::decode).transpose()?;
            let claims = snp_evidence(report, cert_chain)?.verify_report(
                Collateral {
                    crl: &hex::decode(crl)?,
                    chain: chain.as_deref(),
                    vcek: vcek.as_deref(),
                },
                now,
            )?;
            serde_json::to_value(HardwareClaims::SevSnp(claims))?
        }
    })
}

// Each invocation owns a fresh Wasm instance and its linear memory.
#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    Box::into_raw(vec![0; len].into_boxed_slice()).cast::<u8>()
}

#[no_mangle]
pub unsafe extern "C" fn run(ptr: *const u8, len: usize) -> u64 {
    let input = unsafe { std::slice::from_raw_parts(ptr, len) };
    let reply = match evaluate(input) {
        Ok(result) => json!({ "result": result }),
        Err(error) => {
            json!({ "error": format!("{error:#}"), "check": error.downcast_ref::<dstack::CheckFailure>() })
        }
    };
    let out = reply.to_string().into_bytes().into_boxed_slice();
    let size = out.len() as u64;
    ((Box::into_raw(out).cast::<u8>() as u64) << 32) | size
}
