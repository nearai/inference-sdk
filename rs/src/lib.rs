//! NEAR AI inference, deployment verification and completion receipts.
//!
//! [`InferenceClient`] verifies deployments before inference. Standalone inference
//! uses only the connection and optional model key supplied by the caller.

mod attestation;
mod boundaries;
mod cloud_api;
mod compat;
mod golden;
mod hardware;
mod inference;
mod inference_client;
mod receipts;
mod session;
mod transport;
mod utils;

// Client, inference and receipts
pub use inference::systemone::types::*;
pub use inference::{
    create_chat_completion, create_chat_completion_stream, create_embedding, create_message,
    create_message_stream, create_response, create_response_stream, system_one, verify_deployment,
    ByteStream, ChatCompletionOptions, ChatCompletionsStream, CreateChatCompletionParams,
    CreateEmbeddingParams, CreateMessageParams, CreateResponseParams, DeploymentPolicy,
    EmbeddingOptions, GatewayDeploymentPolicy, GatewayVerificationOptions,
    GatewayVerificationPolicy, InferenceClientOptions, InferenceResponse, MessageOptions,
    MessagesStream, ModelVerificationOptions, ModelVerificationPolicy, PreflightOptions,
    RequestOptions, ResponseOptions, ResponsesStream, SystemOneOptions, VerifyOptions,
};
pub use inference_client::InferenceClient;
pub use receipts::{
    find_model_attestations_for_signature, verify_response, ResponseReceipt, SignatureSource,
    VerifiedCompletionAttestation, VerifiedCompletionResult, VerifyResponseOptions,
};
pub use session::{AttestationVerificationResult, DeploymentEvidence};
pub use utils::errors::{
    ApiError, ApiResource, ApiTransportReason, InferenceError, VerificationError,
};

// Cloud API lookups
pub use cloud_api::models::*;
pub use cloud_api::{
    fetch_completion_signature, fetch_gateway_attestation, fetch_model_attestations,
    list_model_catalog, list_models, retrieve_model, supports_near_model_attestation,
    CloudApiOptions, CompletionSignatureQuery, FetchedGatewayAttestation, FetchedModelAttestations,
    GatewayAttestationFetchOptions, GatewayClientBinding, ModelAttestationFetchOptions,
    ModelClientBinding, DEFAULT_NEAR_AI_CLOUD_BASE_URL, NO_ALIASING_HEADER,
};

// Attestations, collateral and Golden Measurements
pub use attestation::*;
pub use golden::{
    fetch_golden_measurements_materials, verify_golden_measurements,
    verify_golden_measurements_with_options, DefaultGoldenMeasurementsVerifier,
    GoldenMeasurementsCatalog, GoldenMeasurementsMaterials, GoldenMeasurementsReport,
    GoldenMeasurementsResult, GoldenMeasurementsSource, GoldenMeasurementsVerifier,
    GoldenVerificationOptions,
};
pub use hardware::*;
pub use receipts::{
    verify_gateway_response, verify_model_response, CompletionSignature, CompletionSignatureKind,
    SigningAlgo, SigningIdentity,
};

// Transport and encryption
pub use inference::e2ee::{
    prepare_e2ee_chat_request, prepare_e2ee_chat_request_with_key_mode,
    prepare_e2ee_chat_request_with_version, prepare_e2ee_v4_request,
    prepare_e2ee_v4_request_with_key_mode, E2eeModelKey, E2eeVersion, PreparedE2eeChatRequest,
};
pub use transport::{create_ohttp_client, create_pinned_tls_client, OhttpClient};

// Compatibility
#[allow(deprecated)]
pub use compat::*;
