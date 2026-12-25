use crate::{
    algorithms::PqProfile, GatewayAttestation, GatewayClientBinding, GatewayTlsBinding,
    VerificationError,
};
use sha2::{Digest, Sha512};

fn invalid() -> VerificationError {
    VerificationError::ReportDataMismatch {
        binding: "Gateway signing key",
    }
}

fn public_key(
    report: &GatewayAttestation,
    profile: PqProfile,
) -> Result<Vec<u8>, VerificationError> {
    let key = report.signing_public_key.as_deref().ok_or_else(invalid)?;
    let public = hex::decode(key).map_err(|_| invalid())?;
    if public.len() != profile.signing_key_len()
        || report.evidence.signer.signing_address != hex::encode(Sha512::digest(&public))
    {
        return Err(invalid());
    }
    Ok(public)
}

pub(super) fn verify_binding(
    profile: PqProfile,
    report: &GatewayAttestation,
    client: &GatewayClientBinding,
    data: &[u8],
) -> Result<GatewayTlsBinding, VerificationError> {
    let public = public_key(report, profile)?;
    let nonce = crate::utils::decode_hex(&client.nonce).map_err(|_| invalid())?;
    if nonce.len() != 32 {
        return Err(invalid());
    }

    let mut hash = Sha512::new_with_prefix(b"nearai-gateway-key-v1\0");
    hash.update(profile.name());
    hash.update([0]);
    hash.update(public);
    let binding = match (&report.spki_fingerprint, &client.spki_fingerprint) {
        (Some(reported), Some(peer)) => {
            let digest = crate::utils::decode_hex(reported).map_err(|_| invalid())?;
            if digest.len() != 32
                || digest != crate::utils::decode_hex(peer).map_err(|_| invalid())?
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
