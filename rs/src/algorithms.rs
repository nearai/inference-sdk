//! Signing identities and the algorithms used by attestation, encryption and receipts.
use serde::{Deserialize, Serialize};

/// Signature algorithms exposed by NEAR AI Cloud.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SigningAlgo {
    Ecdsa,
    Ed25519,
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
    #[serde(rename = "ml-dsa-87")]
    MlDsa87,
}

impl SigningAlgo {
    pub(crate) fn address_len(self) -> usize {
        match self {
            Self::Ecdsa => 20,
            Self::Ed25519 => 32,
            Self::MlDsa65 | Self::MlDsa87 => 64,
        }
    }

    pub(crate) fn pq_profile(self) -> Option<PqProfile> {
        match self {
            Self::MlDsa65 => Some(PqProfile::MlDsa65),
            Self::MlDsa87 => Some(PqProfile::MlDsa87),
            Self::Ed25519 | Self::Ecdsa => None,
        }
    }
}

impl std::fmt::Display for SigningAlgo {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ecdsa => formatter.write_str("ecdsa"),
            Self::Ed25519 => formatter.write_str("ed25519"),
            Self::MlDsa65 => formatter.write_str(PqProfile::MlDsa65.name()),
            Self::MlDsa87 => formatter.write_str(PqProfile::MlDsa87.name()),
        }
    }
}

/// Public identity of a key which signs a completion or attestation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SigningIdentity {
    pub signing_algo: SigningAlgo,
    pub signing_address: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PqProfile {
    MlDsa65,
    MlDsa87,
}

impl PqProfile {
    pub(crate) fn signing_key_len(self) -> usize {
        match self {
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    pub(crate) fn suite(self) -> u8 {
        match self {
            Self::MlDsa65 => 3,
            Self::MlDsa87 => 4,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }
}
