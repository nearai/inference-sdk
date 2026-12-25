use crate::{
    utils::decode_hex, utils::errors::input, utils::errors::protocol, ApiError, ModelKeyMode,
    SigningAlgo, VerificationError,
};

/// Public key used to pin a model route and, when enabled, encrypt a request.
#[derive(Clone, Debug)]
pub struct ModelKey {
    pub signing_algo: SigningAlgo,
    pub public_key: String,
    /// Deployment verification sets the mode. Use None for a manually supplied key of unspecified scope.
    pub key_mode: Option<ModelKeyMode>,
}

impl ModelKey {
    pub(super) fn resolve_mode(
        &self,
        requested: Option<ModelKeyMode>,
    ) -> Result<Option<ModelKeyMode>, ApiError> {
        if self.key_mode.zip(requested).is_some_and(|(a, b)| a != b) {
            return Err(input("model_key_mode", "conflicts with selected model key"));
        }
        Ok(self.key_mode.or(requested))
    }

    pub(crate) fn matches_report(&self, model: &crate::VerifiedModelAttestation) -> bool {
        let ephemeral = self.key_mode == Some(ModelKeyMode::Ephemeral);
        model.evidence.signer.signing_algo == self.signing_algo
            && model.signing_public_key.as_ref() == Some(&self.public_key)
            && model.report.key_mode.as_deref() == ephemeral.then_some("ephemeral")
    }

    pub(super) fn canonical(mut self) -> Result<Self, VerificationError> {
        let public = canonical_public_key(self.signing_algo, &self.public_key)?;
        self.public_key = hex::encode(if self.signing_algo == SigningAlgo::Ecdsa {
            &public[1..]
        } else {
            &public
        });
        Ok(self)
    }
}

pub(super) fn invalid() -> VerificationError {
    protocol("e2ee.model_public_key_invalid", "invalid model public key")
}

pub(super) fn canonical_public_key(
    algo: SigningAlgo,
    public_key: &str,
) -> Result<Vec<u8>, VerificationError> {
    let mut public = decode_hex(public_key).map_err(|_| invalid())?;
    match algo {
        SigningAlgo::Ecdsa => {
            if public.len() == 64 {
                public.insert(0, 4);
            }
            if public.len() != 65 || public[0] != 4 {
                return Err(invalid());
            }
            k256::PublicKey::from_sec1_bytes(&public).map_err(|_| invalid())?;
        }
        SigningAlgo::Ed25519 => {
            let bytes: [u8; 32] = public.as_slice().try_into().map_err(|_| invalid())?;
            ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| invalid())?;
        }
    }
    Ok(public)
}
