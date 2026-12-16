#[path = "../../../rs/src/dstack/mod.rs"]
mod dstack;
#[path = "../../../rs/src/snp/mod.rs"]
mod snp;

#[cfg(target_arch = "wasm32")]
#[link_section = "third_party_licenses"]
#[used]
static LICENSES: [u8; include_bytes!("../THIRD_PARTY_NOTICES").len()] =
    *include_bytes!("../THIRD_PARTY_NOTICES");

use anyhow::Result;
use dstack::{Evidence, HardwareClaims};
use serde::Deserialize;
use serde_json::{json, Value};
use snp::Collateral;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Operation {
    Prepare,
    VerifyDeployment {
        claims: HardwareClaims,
        app_compose: String,
    },
    VerifySnpReport {
        crl: String,
        vcek: Option<String>,
        chain: Option<String>,
        now: u64,
    },
}

#[derive(Deserialize)]
struct Request {
    attestation: String,
    #[serde(flatten)]
    operation: Operation,
}

fn evaluate(input: &[u8]) -> Result<Value> {
    let req: Request = serde_json::from_slice(input)?;
    let evidence = Evidence::decode(&req.attestation)?;
    Ok(match req.operation {
        Operation::Prepare => serde_json::to_value(evidence.prepare()?)?,
        Operation::VerifyDeployment {
            claims,
            app_compose,
        } => serde_json::to_value(evidence.verify_deployment(&claims, &app_compose)?)?,
        Operation::VerifySnpReport {
            crl,
            vcek,
            chain,
            now,
        } => {
            let chain = chain.map(hex::decode).transpose()?;
            let vcek = vcek.map(hex::decode).transpose()?;
            serde_json::to_value(evidence.verify_snp_report(
                Collateral {
                    crl: &hex::decode(crl)?,
                    chain: chain.as_deref(),
                    vcek: vcek.as_deref(),
                },
                now,
            )?)?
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
