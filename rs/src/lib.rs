//! Verified Chat clients, encrypted transports, and verification primitives for
//! NEAR AI Cloud attestations and completion signatures.
//!
//! The public API deliberately separates three operations:
//! - fetch raw evidence from NEAR AI Cloud;
//! - verify a model or Gateway deployment; and
//! - verify an exact completion response against verified evidence.

mod attestation;
mod bindings;
mod cloud_api;
mod compose_manager;
mod compose_manager_provenance;
mod deployment_provenance;
mod deployment_verifier;
mod dstack;
mod errors;
mod event_log;
mod gateway;
#[cfg(test)]
mod golden_measurements;
mod intel_collateral;
mod local_model;
mod model;
mod model_hardware;
mod nvidia;
mod provenance;
mod quote;
mod response;
mod retry;
mod snp;
mod snp_collateral;
mod types;
mod util;
mod verified_cache;

#[allow(deprecated)]
pub use cloud_api::find_model_attestation_for_signature;
pub use cloud_api::{
    find_model_attestations_for_signature, supports_near_model_attestation, AttestationClient,
    DEFAULT_NEAR_AI_CLOUD_BASE_URL, NO_ALIASING_HEADER,
};
pub use compose_manager::{
    ComposeManagerAction, ComposeManagerActionValue, ComposeManagerAttestation,
    VerifiedComposeManagerAttestation,
};
pub use compose_manager_provenance::{
    verify_compose_manager_deployment_image_provenance,
    ComposeManagerDeploymentImageProvenanceOptions, ComposeManagerImagePolicy,
};
pub use deployment_provenance::{
    verify_deployment_image_provenance, verify_deployment_image_provenance_with_options,
    verify_deployment_image_provenance_with_signer_identities, DeploymentImageProvenanceOptions,
};
pub use errors::{ApiError, ApiResource, ApiTransportReason, InferenceError, VerificationError};
pub use gateway::verify_gateway_attestation;
#[cfg(test)]
pub use golden_measurements::{
    verify_golden_measurements, DefaultGoldenMeasurementsVerifier, GoldenMeasurementsCatalog,
    GoldenMeasurementsReport, GoldenMeasurementsResult, GoldenMeasurementsVerifier,
};
pub use intel_collateral::{
    parse_intel_collateral_params, IntelCollateralParams, IntelPcsResponse, IntelTdxCollateral,
};
pub use local_model::{
    AmdSnpCollateral, AttestationOptions, CpuCollateral, GatewayCollateral, GpuCollateral,
    ModelCollateral,
};
pub use model::verify_model_attestation;
pub use model_hardware::{
    model_intel_quote, parse_model_collateral_params, parse_model_cpu_collateral_params,
    CpuCollateralParams, ModelCollateralParams,
};
pub use nvidia::{DefaultNvidiaGpuVerifier, DEFAULT_NVIDIA_JWKS_URL, DEFAULT_NVIDIA_NRAS_URL};
pub use provenance::{
    fetch_image_provenance, fetch_image_provenance_with_options, verify_image_provenance,
    verify_image_provenance_with_signer_identity, ImageProvenanceFetchOptions,
};
pub use quote::{verify_tdx_quote, DefaultIntelCpuVerifier, DEFAULT_INTEL_PCCS_URL};
pub use response::{verify_gateway_response, verify_model_response, GatewayReceipt, ModelReceipt};
pub use snp::{
    Claims as SnpReportVerificationResult, CollateralPaths as AmdSnpCollateralParams,
    SnpReportEvidence,
};
pub use snp_collateral::{DefaultAmdCpuVerifier, DEFAULT_AMD_KDS_URL};

#[deprecated(note = "use DefaultIntelCpuVerifier")]
pub type DefaultTdxQuoteVerifier = DefaultIntelCpuVerifier;
#[deprecated(note = "use DefaultNvidiaGpuVerifier")]
pub type NrasGpuEvidenceVerifier = DefaultNvidiaGpuVerifier;

/// Deprecated alias for [`IntelCpuVerifier`].
#[deprecated(note = "use IntelCpuVerifier")]
pub use types::IntelCpuVerifier as TdxQuoteVerifier;
/// Deprecated alias for [`NvidiaGpuVerifier`].
#[deprecated(note = "use NvidiaGpuVerifier")]
pub use types::NvidiaGpuVerifier as GpuEvidenceVerifier;
pub use types::*;

mod e2ee;
mod pinned_tls;
mod pq;
pub use e2ee::{
    prepare_e2ee_chat_request, prepare_e2ee_chat_request_with_key_mode,
    prepare_e2ee_chat_request_with_version, prepare_e2ee_v4_request,
    prepare_e2ee_v4_request_with_key_mode, E2eeModelKey, E2eeVersion, PreparedE2eeChatRequest,
};
pub use pinned_tls::create_pinned_tls_client;
mod direct;
mod inference;
mod ohttp;
mod sse;
pub use direct::{
    verify_direct_model_attestation, verify_direct_model_attestations,
    verify_direct_model_response, DirectAttestationClient, DirectAttestationVerificationResult,
    DirectClientBinding, DirectInferenceClient, DirectInferenceClientOptions,
    DirectModelAttestation, FetchedDirectModelAttestations, VerifiedDirectCompletionResult,
    VerifiedDirectModelAttestation,
};
pub use inference::{
    AttestationVerificationResult, ByteStream, ChatCompletionsStream, CreateChatCompletionParams,
    CreateMessageParams, CreateResponseParams, DeploymentPolicy, GatewayVerificationOptions,
    InferenceClient, InferenceClientOptions, InferenceResponse, MessagesStream,
    ModelVerificationOptions, ResponsesStream, VerifiedCompletionAttestation,
    VerifiedCompletionResult, VerifyOptions,
};
pub use ohttp::{create_ohttp_client, verify_ohttp_key_config, OhttpClient};

#[deprecated(note = "use SystemOneParams and SystemOneDecision for new calls")]
mod legacy_systemone;
#[allow(deprecated)]
pub use legacy_systemone::{
    SystemOneAnswer, SystemOneBoxCoordinates, SystemOneQuestion, SystemOneRequest,
    SystemOneResponse, SystemOneResult, SystemOneUsage,
};
mod systemone;
pub use systemone::*;
