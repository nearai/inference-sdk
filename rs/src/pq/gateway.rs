use super::{verify_signature, MlDsa65, MlDsa87, Profile, VerificationError};
use crate::{CompletionSignature, GatewayAttestation, GatewayClientBinding, GatewayTlsBinding};
use serde_json::json;
use sha2::{Digest, Sha256, Sha512};

fn invalid() -> VerificationError {
    VerificationError::ReportDataMismatch {
        binding: "Gateway signing key",
    }
}

fn public_key(report: &GatewayAttestation, profile: Profile) -> Result<Vec<u8>, VerificationError> {
    let key = report.signing_public_key.as_deref().ok_or_else(invalid)?;
    let public = hex::decode(key).map_err(|_| invalid())?;
    let expected = match profile {
        Profile::MlDsa65 => 1952,
        Profile::MlDsa87 => 2592,
    };

    if public.len() != expected
        || report.evidence.signer.signing_address != hex::encode(Sha512::digest(&public))
    {
        return Err(invalid());
    }
    Ok(public)
}

pub(crate) fn verify_binding(
    profile: Profile,
    report: &GatewayAttestation,
    client: &GatewayClientBinding,
    data: &[u8],
) -> Result<GatewayTlsBinding, VerificationError> {
    let public = public_key(report, profile)?;
    let nonce = crate::util::decode_hex(&client.nonce).map_err(|_| invalid())?;
    if nonce.len() != 32 {
        return Err(invalid());
    }

    let mut hash = Sha512::new_with_prefix(b"nearai-gateway-key-v1\0");
    hash.update(profile.name());
    hash.update([0]);
    hash.update(public);
    let binding = match (&report.spki_fingerprint, &client.spki_fingerprint) {
        (Some(reported), Some(peer)) => {
            let digest = crate::util::decode_hex(reported).map_err(|_| invalid())?;
            if digest.len() != 32
                || digest != crate::util::decode_hex(peer).map_err(|_| invalid())?
            {
                return Err(VerificationError::SpkiFingerprintMismatch);
            }
            hash.update([1]);
            hash.update(&digest);
            GatewayTlsBinding::Attested {
                spki_fingerprint: hex::encode(digest),
            }
        }
        (None, None) => {
            hash.update([0]);
            GatewayTlsBinding::None
        }
        _ => return Err(VerificationError::SpkiFingerprintMismatch),
    };
    hash.update(nonce);
    if hash.finalize().as_slice() != data {
        return Err(invalid());
    }
    Ok(binding)
}

pub(crate) fn verify_receipt(
    profile: Profile,
    report: &GatewayAttestation,
    id: &str,
    request: &[u8],
    response: &[u8],
    receipt: &CompletionSignature,
) -> Result<(), VerificationError> {
    if report.evidence.signer != receipt.signer {
        return Err(VerificationError::SignatureSignerMismatch);
    }
    let public = public_key(report, profile)?;
    let text = json!([
        "nearai-gateway-receipt-v1",
        profile.name(),
        receipt.signer.signing_address,
        id,
        hex::encode(Sha256::digest(request)),
        hex::encode(Sha256::digest(response))
    ])
    .to_string();

    if receipt.signed_text != text {
        return Err(VerificationError::SignaturePayloadMismatch {
            reason: "text_mismatch",
        });
    }

    let invalid_signature = || VerificationError::SignatureInvalid {
        signing_algo: receipt.signer.signing_algo,
    };
    let signature = hex::decode(&receipt.signature).map_err(|_| invalid_signature())?;
    match profile {
        Profile::MlDsa65 => verify_signature::<MlDsa65>(&public, &text, &signature),
        Profile::MlDsa87 => verify_signature::<MlDsa87>(&public, &text, &signature),
    }
    .map_err(|_| invalid_signature())
}
