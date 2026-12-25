//! Deprecated entry points and aliases.
#[deprecated(note = "use SystemOneParams and SystemOneDecision for new calls")]
mod systemone;

use crate::{cloud_api, hardware, receipts, DefaultIntelCpuVerifier, DefaultNvidiaGpuVerifier};

#[deprecated(note = "use ModelKey")]
pub type E2eeModelKey = crate::ModelKey;
#[deprecated(note = "use PreparedE2eeRequest")]
pub type PreparedE2eeChatRequest = crate::PreparedE2eeRequest;
#[deprecated(note = "use standalone lookup functions with CloudApiOptions")]
pub type AttestationClient = cloud_api::CloudApiClient;
#[deprecated(note = "use ModelAttestationCapabilities")]
pub type ModelMetadata = cloud_api::ModelAttestationCapabilities;
#[allow(deprecated)]
pub use receipts::find_model_attestation_for_signature;
#[deprecated(note = "use DefaultIntelCpuVerifier")]
pub type DefaultTdxQuoteVerifier = DefaultIntelCpuVerifier;
#[deprecated(note = "use DefaultNvidiaGpuVerifier")]
pub type NrasGpuEvidenceVerifier = DefaultNvidiaGpuVerifier;
/// Deprecated alias for [`IntelCpuVerifier`](crate::IntelCpuVerifier).
#[deprecated(note = "use IntelCpuVerifier")]
pub use hardware::IntelCpuVerifier as TdxQuoteVerifier;
/// Deprecated alias for [`NvidiaGpuVerifier`](crate::NvidiaGpuVerifier).
#[deprecated(note = "use NvidiaGpuVerifier")]
pub use hardware::NvidiaGpuVerifier as GpuEvidenceVerifier;
#[allow(deprecated)]
pub use systemone::{
    SystemOneAnswer, SystemOneBoxCoordinates, SystemOneQuestion, SystemOneRequest,
    SystemOneResponse, SystemOneResult, SystemOneUsage,
};
