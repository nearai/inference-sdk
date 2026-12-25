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
    /// ML-DSA keys also require a model-bound X-Wing encryption key.
    pub xwing: Option<XWingKey>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XWingKey {
    pub model: String,
    pub public_key: String,
}

impl ModelKey {
    pub(crate) fn from_report(model: &crate::VerifiedModelAttestation) -> Option<Self> {
        let signing_algo = model.evidence.signer.signing_algo;
        let xwing = if signing_algo.pq_profile().is_some() {
            Some(XWingKey {
                model: model.report.model_name.clone()?,
                public_key: hex::encode(
                    decode_hex(model.report.encryption_public_key.as_ref()?).ok()?,
                ),
            })
        } else {
            None
        };
        Some(Self {
            signing_algo,
            public_key: model.signing_public_key.clone()?,
            key_mode: Some(if model.report.key_mode.as_deref() == Some("ephemeral") {
                ModelKeyMode::Ephemeral
            } else {
                ModelKeyMode::Standard
            }),
            xwing,
        })
    }

    pub(super) fn pq_keys(&self) -> Result<crate::pq::e2ee_v4::ModelKeys, VerificationError> {
        let profile = self.signing_algo.pq_profile().ok_or_else(invalid)?;
        let key = self.xwing.as_ref().ok_or_else(invalid)?;
        let encryption = decode_hex(&key.public_key).map_err(|_| invalid())?;
        let signing = decode_hex(&self.public_key).map_err(|_| invalid())?;
        let (keys, _) = profile
            .model_keys(&key.model, &encryption, &signing)
            .map_err(|_| invalid())?;
        Ok(keys)
    }

    pub(super) fn resolve_mode(
        &self,
        requested: Option<ModelKeyMode>,
    ) -> Result<Option<ModelKeyMode>, ApiError> {
        if self.key_mode.zip(requested).is_some_and(|(a, b)| a != b) {
            return Err(input("model_key_mode", "conflicts with selected model key"));
        }
        let mode = self.key_mode.or(requested);
        if self.signing_algo.pq_profile().is_some() {
            if mode == Some(ModelKeyMode::Standard) {
                return Err(input(
                    "model_key_mode",
                    "ML-DSA requires ephemeral model keys",
                ));
            }
            return Ok(Some(ModelKeyMode::Ephemeral));
        }
        if self.xwing.is_some() {
            return Err(input("model_key", "X-Wing requires ML-DSA"));
        }
        Ok(mode)
    }

    pub(crate) fn matches_report(&self, model: &crate::VerifiedModelAttestation) -> bool {
        if self.signing_algo.pq_profile().is_some() {
            return self.pq_keys().is_ok_and(|keys| {
                model.model_key_id.as_deref() == Some(&keys.pin())
                    && model.evidence.signer.signing_algo == self.signing_algo
            });
        }
        let ephemeral = self.key_mode == Some(ModelKeyMode::Ephemeral);
        model.evidence.signer.signing_algo == self.signing_algo
            && model.signing_public_key.as_ref() == Some(&self.public_key)
            && model.report.key_mode.as_deref() == ephemeral.then_some("ephemeral")
    }

    pub(super) fn canonical(mut self) -> Result<Self, VerificationError> {
        if self.signing_algo.pq_profile().is_some() {
            self.pq_keys()?;
            return Ok(self);
        }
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
        SigningAlgo::MlDsa65 | SigningAlgo::MlDsa87 => return Err(invalid()),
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
