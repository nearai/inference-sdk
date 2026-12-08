#[allow(unused_imports)]
#[path = "../../../rs/src/dstack/mod.rs"]
mod dstack;

#[cfg(target_arch = "wasm32")]
#[link_section = "third_party_licenses"]
#[used]
static LICENSES: [u8; include_bytes!("../THIRD_PARTY_NOTICES").len()] =
    *include_bytes!("../THIRD_PARTY_NOTICES");

use anyhow::Result;
use dstack::{Collateral, Evidence, SnpPolicy};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Operation {
    Prepare,
    VerifyTdx {
        report_data: String,
        rtmr3: String,
        mr_config_id: String,
        app_compose: String,
    },
    VerifySnp {
        policy: SnpPolicy,
        crl: String,
        vcek: Option<String>,
        chain: Option<String>,
        app_compose: String,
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
    let measurements = match req.operation {
        Operation::Prepare => {
            let mut result = serde_json::to_value(evidence.prepare()?)?;
            result["report_data"] = hex::encode(evidence.report_data()).into();
            return Ok(result);
        }
        Operation::VerifyTdx {
            report_data,
            rtmr3,
            mr_config_id,
            app_compose,
        } => evidence.verify_tdx(
            &hex::decode(report_data)?,
            &hex::decode(rtmr3)?,
            &hex::decode(mr_config_id)?,
            &app_compose,
        )?,
        Operation::VerifySnp {
            policy,
            crl,
            vcek,
            chain,
            app_compose,
            now,
        } => {
            let chain = chain.map(hex::decode).transpose()?;
            let vcek = vcek.map(hex::decode).transpose()?;
            evidence.verify_snp(
                Collateral {
                    crl: &hex::decode(crl)?,
                    chain: chain.as_deref(),
                    vcek: vcek.as_deref(),
                },
                &policy,
                &app_compose,
                now,
            )?
        }
    };
    Ok(serde_json::to_value(measurements)?)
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
