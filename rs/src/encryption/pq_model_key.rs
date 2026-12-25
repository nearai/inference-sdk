//! A routing pin identifies a model and both public keys from the same report.
use super::model_key::invalid;
use crate::{algorithms::PqProfile, VerificationError};
use sha2::{Digest, Sha512};

pub(crate) struct PqModelKeys {
    pub(super) profile: PqProfile,
    pub(super) model: String,
    pub(super) encryption: Vec<u8>,
    pub(crate) bundle: Vec<u8>,
    pub(super) digest: [u8; 64],
}

impl PqModelKeys {
    pub(crate) fn new(
        profile: PqProfile,
        model: &str,
        encryption: Vec<u8>,
        signing: Vec<u8>,
    ) -> Result<Self, VerificationError> {
        if model.is_empty()
            || model.len() > u32::MAX as usize
            || encryption.len() != 1216
            || signing.len() != profile.signing_key_len()
        {
            return Err(invalid());
        }
        let domain = format!("nearai-ephemeral-xwing-{}-model-key-v1\0", profile.name());
        let bundle = [
            domain.as_bytes(),
            &encryption,
            &signing,
            &(model.len() as u32).to_be_bytes(),
            model.as_bytes(),
        ]
        .concat();
        let digest = Sha512::new_with_prefix(b"nearai-e2ee-bundle-v1\0")
            .chain_update(&bundle)
            .finalize()
            .into();
        Ok(Self {
            profile,
            model: model.to_owned(),
            encryption,
            bundle,
            digest,
        })
    }

    pub(crate) fn pin(&self) -> String {
        format!("{:02x}{}", self.profile.suite(), hex::encode(self.digest))
    }
}
