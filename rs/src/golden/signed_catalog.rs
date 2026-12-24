//! Verify the signature and release identity before parsing any measurements.
use super::{error, GoldenMeasurementsCatalog, ISSUER, PRODUCTION_CERTIFICATE_IDENTITY};
use crate::VerificationError;
use sigstore_verify::{
    trust_root::{TrustedRoot, SIGSTORE_PRODUCTION_TRUSTED_ROOT},
    types::{Bundle, SignatureContent},
    VerificationPolicy, Verifier,
};

impl GoldenMeasurementsCatalog {
    /// Verify the release and index the supplied Compose files by their original SHA-256.
    pub fn from_signed(
        catalog_json: &[u8],
        signature_bundle: &str,
        compose_files: Vec<Vec<u8>>,
    ) -> Result<Self, VerificationError> {
        Self::from_signed_with_identity(
            catalog_json,
            signature_bundle,
            compose_files,
            PRODUCTION_CERTIFICATE_IDENTITY,
        )
    }

    /// Require this exact certificate identity in both the signature and the catalog.
    pub fn from_signed_with_identity(
        catalog_json: &[u8],
        signature_bundle: &str,
        compose_files: Vec<Vec<u8>>,
        certificate_identity: &str,
    ) -> Result<Self, VerificationError> {
        let root = TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT)
            .map_err(|_| error("signature"))?;
        let bundle = Bundle::from_json(signature_bundle).map_err(|_| error("signature"))?;
        if matches!(&bundle.content, SignatureContent::DsseEnvelope(_)) {
            return Err(error("signature"));
        }
        let result = Verifier::new(&root)
            .verify(catalog_json, &bundle, &VerificationPolicy::default())
            .map_err(|_| error("signature"))?;
        if result.identity.as_deref() != Some(certificate_identity)
            || result.issuer.as_deref() != Some(ISSUER)
        {
            return Err(error("signature"));
        }
        Self::from_verified(
            catalog_json,
            signature_bundle,
            compose_files,
            certificate_identity,
        )
    }
}
