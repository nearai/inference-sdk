use crate::{
    utils::{decode_hex, errors::protocol},
    SigningAlgo, SigningIdentity, VerificationError,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OhttpAttestation {
    pub signing_algo: SigningAlgo,
    pub signing_key: String,
    pub key_config: String,
    pub signature: String,
}

/// Authenticate the raw key configuration against previously verified Gateway evidence.
pub fn verify_ohttp_key_config(
    attestation: &OhttpAttestation,
    signer: &SigningIdentity,
) -> Result<Vec<u8>, VerificationError> {
    let mismatch = || {
        protocol(
            "ohttp.signer_mismatch",
            "configuration signer differs from verified signer",
        )
    };
    if signer.signing_algo != SigningAlgo::Ed25519
        || attestation.signing_algo != SigningAlgo::Ed25519
    {
        return Err(mismatch());
    }
    let key = decode_hex(&attestation.signing_key).map_err(|_| mismatch())?;
    if key != decode_hex(&signer.signing_address).map_err(|_| mismatch())? {
        return Err(mismatch());
    }
    let key: [u8; 32] = key.try_into().map_err(|_| mismatch())?;
    let invalid = || {
        protocol(
            "ohttp.signature_invalid",
            "invalid key configuration signature",
        )
    };
    let config = decode_hex(&attestation.key_config).map_err(|_| invalid())?;
    let signature = decode_hex(&attestation.signature).map_err(|_| invalid())?;
    let signature = ed25519_dalek::Signature::from_slice(&signature).map_err(|_| invalid())?;
    ed25519_dalek::VerifyingKey::from_bytes(&key)
        .map_err(|_| invalid())?
        .verify_strict(&config, &signature)
        .map_err(|_| invalid())?;
    Ok(config)
}
