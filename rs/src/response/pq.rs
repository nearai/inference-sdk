//! Verify ML-DSA signatures over Gateway and encrypted model receipts.
use crate::{
    algorithms::PqProfile, encryption::v4, CompletionSignature, SigningIdentity, VerificationError,
    VerifiedGatewayAttestation, VerifiedModelAttestation,
};
use ml_dsa::{MlDsa65, MlDsa87, MlDsaParams, Signature, Verifier, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};

fn payload_mismatch() -> VerificationError {
    VerificationError::SignaturePayloadMismatch {
        reason: "text_mismatch",
    }
}

fn verify_signature<P: MlDsaParams>(key: &[u8], text: &str, signature: &[u8]) -> Result<(), ()> {
    let key = VerifyingKey::<P>::decode(key.try_into().map_err(|_| ())?);
    let signature = Signature::<P>::try_from(signature).map_err(|_| ())?;
    key.verify(text.as_bytes(), &signature).map_err(|_| ())
}

fn verify_receipt(
    profile: PqProfile,
    signer: &SigningIdentity,
    public_key: Option<&str>,
    signature: &CompletionSignature,
    expected: &str,
) -> Result<(), VerificationError> {
    super::signatures::verify_signature_matches_attestation(signature, signer)?;
    if signature.signed_text != expected {
        return Err(payload_mismatch());
    }
    let invalid = || VerificationError::SignatureInvalid {
        signing_algo: signer.signing_algo,
    };
    let key = hex::decode(public_key.ok_or_else(invalid)?).map_err(|_| invalid())?;
    if key.len() != profile.signing_key_len()
        || hex::encode(Sha512::digest(&key)) != signature.signer.signing_address
    {
        return Err(invalid());
    }
    let bytes = crate::utils::decode_hex(&signature.signature).map_err(|_| invalid())?;
    match profile {
        PqProfile::MlDsa65 => verify_signature::<MlDsa65>(&key, expected, &bytes),
        PqProfile::MlDsa87 => verify_signature::<MlDsa87>(&key, expected, &bytes),
    }
    .map_err(|_| invalid())
}

pub(super) fn verify_gateway_receipt(
    profile: PqProfile,
    attestation: &VerifiedGatewayAttestation,
    id: &str,
    request: &[u8],
    response: &[u8],
    signature: &CompletionSignature,
) -> Result<(), VerificationError> {
    let signer = &attestation.evidence.signer;
    let text = json!([
        "nearai-gateway-receipt-v1",
        profile.name(),
        signer.signing_address,
        id,
        hex::encode(Sha256::digest(request)),
        hex::encode(Sha256::digest(response))
    ])
    .to_string();

    if attestation.report.evidence.signer != *signer {
        return Err(VerificationError::SignatureSignerMismatch);
    }
    verify_receipt(
        profile,
        signer,
        attestation.report.signing_public_key.as_deref(),
        signature,
        &text,
    )
}

pub(super) fn verify_model_receipt(
    profile: PqProfile,
    attestation: &VerifiedModelAttestation,
    signature: &CompletionSignature,
    path: &str,
    nonce: &[u8; 16],
    request: &[u8],
    response: &[u8],
) -> Result<(), VerificationError> {
    let envelope: Value = serde_json::from_slice(request).map_err(|_| payload_mismatch())?;
    let model = envelope["model"].as_str().ok_or_else(payload_mismatch)?;
    let stream = match envelope.get("stream") {
        Some(Value::Bool(flag)) => *flag,
        None => false,
        _ => return Err(payload_mismatch()),
    };
    let pin = hex::decode(
        attestation
            .model_key_id
            .as_deref()
            .ok_or_else(payload_mismatch)?,
    )
    .map_err(|_| payload_mismatch())?;
    if pin.len() != 65
        || pin[0] != profile.suite()
        || attestation.report.model_name.as_deref() != Some(model)
        || envelope["encrypted_request"]
            .as_str()
            .is_none_or(str::is_empty)
        || !v4::supports_pq(path)
    {
        return Err(payload_mismatch());
    }

    let signer = &attestation.evidence.signer;
    let text = json!([
        "nearai-e2ee-receipt-v1",
        profile.name(),
        signature.signer.signing_address,
        hex::encode(&pin[1..]),
        hex::encode(nonce),
        path,
        model,
        stream,
        "success",
        hex::encode(Sha512::digest(request)),
        hex::encode(Sha512::digest(response))
    ])
    .to_string();
    verify_receipt(
        profile,
        signer,
        attestation.signing_public_key.as_deref(),
        signature,
        &text,
    )
}
