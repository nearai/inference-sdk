//! Key handling and shared primitives for both E2EE versions.
mod chat;
mod request;
#[cfg(test)]
mod tests;
pub(crate) mod v4;

pub(crate) use chat::decrypt_response;
pub(crate) use request::{prepare_decoded_request, remove_e2ee_headers};
pub use request::{
    prepare_e2ee_chat_request, prepare_e2ee_chat_request_with_key_mode,
    prepare_e2ee_chat_request_with_version, prepare_e2ee_v4_request,
    prepare_e2ee_v4_request_with_key_mode, PreparedE2eeRequest,
    PreparedE2eeRequest as PreparedE2eeChatRequest,
};

use super::protocol::{decode_request, invalid_response, json_bytes, remove_body_headers};
use crate::{
    utils::decode_hex, utils::errors::protocol, ApiError, InferenceError, SigningAlgo,
    VerificationError,
};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm,
};
use chacha20poly1305::XChaCha20Poly1305;
use k256::elliptic_curve::{sec1::ToSec1Point, Generate};
use rand::{rngs::OsRng, RngCore};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum E2eeVersion {
    V3,
    #[default]
    V4,
}

/// Public key used to pin a model route and, when enabled, encrypt a request.
#[derive(Clone, Debug)]
pub struct E2eeModelKey {
    pub signing_algo: SigningAlgo,
    pub public_key: String,
}

pub use E2eeModelKey as ModelKey;

impl E2eeModelKey {
    pub(super) fn canonical(mut self) -> Result<Self, VerificationError> {
        let (_, public) = canonical_reply_key(self.signing_algo, &self.public_key)?;
        self.public_key = hex::encode(if self.signing_algo == SigningAlgo::Ecdsa {
            &public[1..]
        } else {
            &public
        });
        Ok(self)
    }
}

// No Debug/Serialize implementation: response secrets must never enter logs.
pub(crate) enum ResponseKey {
    Ed25519(x25519_dalek::StaticSecret),
    Ecdsa(k256::SecretKey),
}

pub(crate) struct ResponseContext {
    pub(crate) key: ResponseKey,
    pub(crate) v4: Option<v4::V4DecryptContext>,
}

pub(crate) fn invalid() -> VerificationError {
    protocol("e2ee.model_public_key_invalid", "invalid model public key")
}

pub(crate) fn derive_hkdf_sha256(
    ikm: &[u8],
    salt: Option<&[u8]>,
    info: &[u8],
) -> Result<[u8; 32], VerificationError> {
    let mut key = [0u8; 32];
    hkdf::Hkdf::<Sha256>::new(salt, ikm)
        .expand(info, &mut key)
        .map_err(|_| invalid())?;
    Ok(key)
}

#[cfg(test)]
pub(crate) fn encrypt_symmetric(
    algo: SigningAlgo,
    key: &[u8; 32],
    nonce: Option<&[u8]>,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), VerificationError> {
    let nonce_len = match algo {
        SigningAlgo::Ecdsa => 12,
        SigningAlgo::Ed25519 => 24,
    };
    let nonce_vec = match nonce {
        Some(n) => {
            if n.len() != nonce_len {
                return Err(invalid());
            }
            n.to_vec()
        }
        None => {
            let mut n = vec![0u8; nonce_len];
            OsRng.fill_bytes(&mut n);
            n
        }
    };
    let ct = match algo {
        SigningAlgo::Ed25519 => XChaCha20Poly1305::new(key.into())
            .encrypt(
                nonce_vec.as_slice().into(),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| invalid())?,
        SigningAlgo::Ecdsa => Aes256Gcm::new(key.into())
            .encrypt(
                nonce_vec.as_slice().into(),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| invalid())?,
    };
    Ok((nonce_vec, ct))
}

pub(crate) fn decrypt_symmetric(
    algo: SigningAlgo,
    key: &[u8; 32],
    nonce: &[u8],
    ciphertext_with_tag: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, VerificationError> {
    let failed = || protocol("e2ee.decryption_failed", "symmetric authentication failed");
    let expected_nonce_len = match algo {
        SigningAlgo::Ecdsa => 12,
        SigningAlgo::Ed25519 => 24,
    };
    if nonce.len() != expected_nonce_len || ciphertext_with_tag.len() < 16 {
        return Err(failed());
    }
    match algo {
        SigningAlgo::Ed25519 => XChaCha20Poly1305::new(key.into())
            .decrypt(
                nonce.into(),
                Payload {
                    msg: ciphertext_with_tag,
                    aad,
                },
            )
            .map_err(|_| failed()),
        SigningAlgo::Ecdsa => Aes256Gcm::new(key.into())
            .decrypt(
                nonce.into(),
                Payload {
                    msg: ciphertext_with_tag,
                    aad,
                },
            )
            .map_err(|_| failed()),
    }
}

fn derive(shared: &[u8], algo: SigningAlgo) -> Result<[u8; 32], VerificationError> {
    if shared.iter().all(|b| *b == 0) {
        return Err(invalid());
    }
    let label: &[u8] = match algo {
        SigningAlgo::Ed25519 => b"ed25519_encryption",
        SigningAlgo::Ecdsa => b"ecdsa_encryption",
    };
    derive_hkdf_sha256(shared, None, label)
}

impl ResponseKey {
    pub(crate) fn generate(algo: SigningAlgo) -> (Self, String) {
        match algo {
            SigningAlgo::Ed25519 => {
                let mut seed = [0; 32];
                OsRng.fill_bytes(&mut seed);
                let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
                let hash = Sha512::digest(seed);
                let mut scalar = [0; 32];
                scalar.copy_from_slice(&hash[..32]);
                (
                    Self::Ed25519(x25519_dalek::StaticSecret::from(scalar)),
                    hex::encode(signing.verifying_key().as_bytes()),
                )
            }
            SigningAlgo::Ecdsa => {
                let secret = k256::SecretKey::generate();
                let public = hex::encode(&secret.public_key().to_sec1_point(false).as_bytes()[1..]);
                (Self::Ecdsa(secret), public)
            }
        }
    }
    fn decrypt(&self, value: &str) -> Result<String, VerificationError> {
        self.decrypt_with_aad(value, &[])
    }
    fn decrypt_with_aad(&self, value: &str, aad: &[u8]) -> Result<String, VerificationError> {
        if value.is_empty() {
            return Ok(String::new());
        }
        let failed = || protocol("e2ee.decryption_failed", "field authentication failed");
        let plaintext = self.decrypt_bytes_with_aad(value, aad)?;
        String::from_utf8(plaintext).map_err(|_| failed())
    }
    pub(crate) fn decrypt_bytes_with_aad(
        &self,
        value: &str,
        aad: &[u8],
    ) -> Result<Vec<u8>, VerificationError> {
        self.decrypt_bytes_with_aad_and_shared_secret(value, aad)
            .map(|(pt, _)| pt)
    }
    pub(crate) fn decrypt_bytes_with_aad_and_shared_secret(
        &self,
        value: &str,
        aad: &[u8],
    ) -> Result<(Vec<u8>, [u8; 32]), VerificationError> {
        let failed = || protocol("e2ee.decryption_failed", "field authentication failed");
        if value.is_empty() {
            return Err(failed());
        }
        let data = decode_hex(value).map_err(|_| failed())?;
        match self {
            Self::Ed25519(secret) => {
                if data.len() < 72 {
                    return Err(failed());
                }
                let public: [u8; 32] = data[..32].try_into().map_err(|_| failed())?;
                let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(public));
                let shared_bytes = *shared.as_bytes();
                let key = derive(&shared_bytes, SigningAlgo::Ed25519).map_err(|_| failed())?;
                let pt = XChaCha20Poly1305::new((&key).into())
                    .decrypt(
                        data[32..56].into(),
                        Payload {
                            msg: &data[56..],
                            aad,
                        },
                    )
                    .map_err(|_| failed())?;
                Ok((pt, shared_bytes))
            }
            Self::Ecdsa(secret) => {
                if data.len() < 93 || data[0] != 4 {
                    return Err(failed());
                }
                let public = k256::PublicKey::from_sec1_bytes(&data[..65]).map_err(|_| failed())?;
                let shared =
                    k256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
                let shared_bytes: [u8; 32] = (*shared.raw_secret_bytes()).into();
                let key = derive(&shared_bytes, SigningAlgo::Ecdsa).map_err(|_| failed())?;
                let pt = Aes256Gcm::new((&key).into())
                    .decrypt(
                        data[65..77].into(),
                        Payload {
                            msg: &data[77..],
                            aad,
                        },
                    )
                    .map_err(|_| failed())?;
                Ok((pt, shared_bytes))
            }
        }
    }
}

#[cfg(test)]
fn encrypt(value: &str, model: &E2eeModelKey) -> Result<String, VerificationError> {
    encrypt_with_aad(value, model, &[])
}

pub(crate) fn canonical_reply_key(
    algo: SigningAlgo,
    reply_public: &str,
) -> Result<(u8, Vec<u8>), VerificationError> {
    let mut public = decode_hex(reply_public).map_err(|_| invalid())?;
    let suite = match algo {
        SigningAlgo::Ecdsa => {
            if public.len() == 64 {
                public.insert(0, 4);
            }
            if public.len() != 65 || public[0] != 4 {
                return Err(invalid());
            }
            k256::PublicKey::from_sec1_bytes(&public).map_err(|_| invalid())?;
            1
        }
        SigningAlgo::Ed25519 => {
            let bytes: [u8; 32] = public.as_slice().try_into().map_err(|_| invalid())?;
            ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| invalid())?;
            2
        }
    };
    Ok((suite, public))
}

fn request_aad(algo: SigningAlgo, reply_public: &str) -> Result<Vec<u8>, VerificationError> {
    let (suite, public) = canonical_reply_key(algo, reply_public)?;
    let mut aad = b"nearai-e2ee-request-v3".to_vec();
    aad.push(suite);
    aad.extend(public);
    Ok(aad)
}

fn field_aad(aad: &[u8], field: &str) -> Vec<u8> {
    if aad.is_empty() {
        return Vec::new();
    }
    [aad, &[0], field.as_bytes()].concat()
}

fn encrypt_with_aad(
    value: &str,
    model: &E2eeModelKey,
    aad: &[u8],
) -> Result<String, VerificationError> {
    encrypt_bytes_with_aad(value.as_bytes(), model, aad)
}

pub(crate) fn encrypt_bytes_with_aad(
    value: &[u8],
    model: &E2eeModelKey,
    aad: &[u8],
) -> Result<String, VerificationError> {
    encrypt_bytes_with_aad_and_shared_secret(value, model, aad).map(|(ct, _)| ct)
}

pub(crate) fn encrypt_bytes_with_aad_and_shared_secret(
    value: &[u8],
    model: &E2eeModelKey,
    aad: &[u8],
) -> Result<(String, [u8; 32]), VerificationError> {
    let public = decode_hex(&model.public_key).map_err(|_| invalid())?;
    let (mut data, key, shared_bytes, size) = match model.signing_algo {
        SigningAlgo::Ed25519 => {
            let encoded: [u8; 32] = public.try_into().map_err(|_| invalid())?;
            let point = curve25519_dalek::edwards::CompressedEdwardsY(encoded)
                .decompress()
                .ok_or_else(invalid)?;
            if point.is_small_order() || !point.is_torsion_free() {
                return Err(invalid());
            }
            let secret = x25519_dalek::StaticSecret::random();
            let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(
                point.to_montgomery().to_bytes(),
            ));
            let shared_bytes = *shared.as_bytes();
            (
                x25519_dalek::PublicKey::from(&secret).as_bytes().to_vec(),
                derive(&shared_bytes, model.signing_algo)?,
                shared_bytes,
                24,
            )
        }
        SigningAlgo::Ecdsa => {
            let mut encoded = public;
            if encoded.len() == 64 {
                encoded.insert(0, 4);
            }
            if encoded.len() != 65 || encoded[0] != 4 {
                return Err(invalid());
            }
            let recipient = k256::PublicKey::from_sec1_bytes(&encoded).map_err(|_| invalid())?;
            let secret = k256::SecretKey::generate();
            let shared =
                k256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), recipient.as_affine());
            let shared_bytes: [u8; 32] = (*shared.raw_secret_bytes()).into();
            (
                secret.public_key().to_sec1_point(false).as_bytes().to_vec(),
                derive(&shared_bytes, model.signing_algo)?,
                shared_bytes,
                12,
            )
        }
    };
    let mut nonce = vec![0; size];
    OsRng.fill_bytes(&mut nonce);
    let encrypted = if size == 24 {
        XChaCha20Poly1305::new((&key).into())
            .encrypt(nonce.as_slice().into(), Payload { msg: value, aad })
    } else {
        Aes256Gcm::new((&key).into()).encrypt(nonce.as_slice().into(), Payload { msg: value, aad })
    }
    .map_err(|_| invalid())?;
    data.extend(nonce);
    data.extend(encrypted);
    Ok((hex::encode(data), shared_bytes))
}
