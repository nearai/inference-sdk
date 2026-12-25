//! Signing profiles shared by Gateway and model verification.
pub(crate) mod e2ee_v4;
pub(crate) mod gateway;

use crate::VerificationError;
use ml_dsa::{MlDsa65, MlDsa87, MlDsaParams, Signature, Verifier, VerifyingKey};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    MlDsa65,
    MlDsa87,
}

impl crate::SigningAlgo {
    pub(crate) fn pq_profile(self) -> Option<Profile> {
        match self {
            Self::MlDsa65 => Some(Profile::MlDsa65),
            Self::MlDsa87 => Some(Profile::MlDsa87),
            Self::Ed25519 | Self::Ecdsa => None,
        }
    }
}

impl Profile {
    fn signing_key_len(self) -> usize {
        match self {
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    fn verify(self, key: &[u8], text: &str, signature: &[u8]) -> Result<(), ()> {
        match self {
            Self::MlDsa65 => verify_signature::<MlDsa65>(key, text, signature),
            Self::MlDsa87 => verify_signature::<MlDsa87>(key, text, signature),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }
}

fn verify_signature<P: MlDsaParams>(key: &[u8], text: &str, signature: &[u8]) -> Result<(), ()> {
    let key = VerifyingKey::<P>::decode(key.try_into().map_err(|_| ())?);
    let signature = Signature::<P>::try_from(signature).map_err(|_| ())?;
    key.verify(text.as_bytes(), &signature).map_err(|_| ())
}
