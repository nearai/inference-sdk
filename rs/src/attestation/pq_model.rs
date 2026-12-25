use crate::{
    algorithms::PqProfile, encryption::pq_model_key::PqModelKeys, utils::decode_hex,
    ModelAttestation, VerificationError,
};
use sha2::{Digest, Sha512};

fn mismatch() -> VerificationError {
    VerificationError::ReportDataMismatch {
        binding: "ephemeral_model",
    }
}

pub(super) fn verify_model_keys(
    profile: PqProfile,
    report: &ModelAttestation,
    model: &str,
    nonce: &str,
    data: &[u8],
) -> Result<String, VerificationError> {
    let key = |value: Option<&str>| decode_hex(value.ok_or_else(mismatch)?).map_err(|_| mismatch());
    let keys = PqModelKeys::new(
        profile,
        model,
        key(report.encryption_public_key.as_deref())?,
        key(report.signing_public_key.as_deref())?,
    )
    .map_err(|_| mismatch())?;
    let nonce = key(Some(nonce))?.try_into().map_err(|_| mismatch())?;
    verify_binding(&keys, &nonce, None, data)
}

fn verify_binding(
    keys: &PqModelKeys,
    nonce: &[u8; 32],
    tls: Option<&[u8; 32]>,
    report_data: &[u8],
) -> Result<String, VerificationError> {
    let mut hash = Sha512::new_with_prefix(&keys.bundle);
    hash.update([u8::from(tls.is_some())]);
    if let Some(fp) = tls {
        hash.update(fp);
    }
    hash.update(nonce);
    if &hash.finalize()[..] != report_data {
        return Err(mismatch());
    }
    Ok(keys.pin())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn shared_report_and_pin_vectors() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../../../test-fixtures/pq-v4.json")).unwrap();

        for case in cases {
            let profile = match case["algorithm"].as_str().unwrap() {
                "ml-dsa-65" => PqProfile::MlDsa65,
                "ml-dsa-87" => PqProfile::MlDsa87,
                _ => panic!("unknown suite"),
            };
            let model = case["model"].as_str().unwrap();
            let encryption = [0x11; 1216];
            let signing = vec![0x22; case["signing_size"].as_u64().unwrap() as usize];
            let report = hex::decode(case["report_data"].as_str().unwrap()).unwrap();
            let tls = case["tls"].as_bool().unwrap().then_some([0x44; 32]);
            let verify = |model, signing: &[u8], nonce| {
                let keys = PqModelKeys::new(profile, model, encryption.to_vec(), signing.to_vec())?;
                verify_binding(&keys, nonce, tls.as_ref(), &report)
            };

            let pin = verify(model, &signing, &[0x33; 32]).unwrap();

            assert_eq!(pin, case["pin"]);
            assert!(verify(model, &signing, &[0; 32]).is_err());
            assert!(verify("other", &signing, &[0x33; 32]).is_err());
            assert!(verify(model, &signing[1..], &[0x33; 32]).is_err());
        }
    }
}
