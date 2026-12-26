//! NEAR AI inference, deployment verification and completion receipts.
//!
//! [`InferenceClient`] verifies deployments before inference. Standalone inference
//! uses only the connection and optional model key supplied by the caller.

mod algorithms;
mod attestation;
mod boundaries;
mod client;
mod cloud_api;
mod compat;
mod deployment;
mod encryption;
mod golden;
mod hardware;
mod inference;
mod response;
mod transport;
mod utils;

// Client, inference and receipts
pub use client::InferenceClient;
pub use deployment::{
    verify_deployment, AttestationVerificationResult, DeploymentEvidence, VerifyDeploymentOptions,
};
pub use inference::systemone::types::*;
pub use inference::{
    create_chat_completion, create_chat_completion_stream, create_embedding, create_message,
    create_message_stream, create_response, create_response_stream, generate_image, system_one,
    ByteStream, ChatCompletion, ChatCompletionChunk, ChatCompletionOptions, ChatCompletionsStream,
    CreateChatCompletionParams, CreateEmbeddingParams, CreateEmbeddingResponse,
    CreateMessageParams, CreateResponseParams, DeploymentPolicy, EmbeddingOptions,
    GatewayDeploymentPolicy, GatewayVerificationOptions, GatewayVerificationPolicy,
    GenerateImageParams, ImageGenerationOptions, ImagesResponse, InferenceClientOptions,
    InferenceResponse, Message, MessageOptions, MessagesStream, ModelVerificationOptions,
    ModelVerificationPolicy, RawMessageStreamEvent, RequestOptions, Response, ResponseOptions,
    ResponseStreamEvent, ResponsesStream, SystemOneOptions, VerifyOptions,
};
pub use response::{
    find_model_attestations_for_signature, verify_response, ResponseReceipt, SignatureSource,
    VerifiedCompletionAttestation, VerifiedCompletionResult, VerifyResponseOptions,
};
pub use utils::errors::{
    ApiError, ApiResource, ApiTransportReason, InferenceError, VerificationError,
};

// Cloud API lookups
pub use cloud_api::{
    fetch_completion_signature, fetch_gateway_attestation, fetch_model_attestations,
    supports_near_model_attestation, CloudApiOptions, CompletionSignatureQuery,
    FetchedGatewayAttestation, FetchedModelAttestations, GatewayAttestationFetchOptions,
    GatewayClientBinding, ModelAttestationCapabilities, ModelAttestationFetchOptions,
    ModelClientBinding, DEFAULT_NEAR_AI_CLOUD_BASE_URL, NO_ALIASING_HEADER,
};

// Attestations, collateral and Golden Measurements
pub use algorithms::{SigningAlgo, SigningIdentity};
pub use attestation::*;
pub use golden::{
    fetch_golden_measurements_catalog, verify_golden_measurements,
    verify_golden_measurements_with_options, DefaultGoldenMeasurementsVerifier,
    GoldenMeasurementsCatalog, GoldenMeasurementsMaterials, GoldenMeasurementsReport,
    GoldenMeasurementsResult, GoldenMeasurementsSource, GoldenMeasurementsVerifier,
    GoldenVerificationOptions,
};
pub use hardware::*;
pub use response::{
    verify_gateway_response, verify_model_response, CompletionSignature, CompletionSignatureKind,
    GatewayReceipt, ModelReceipt,
};

// Transport and encryption
pub use encryption::{
    prepare_e2ee_chat_request, prepare_e2ee_chat_request_with_key_mode,
    prepare_e2ee_chat_request_with_version, prepare_e2ee_v4_request,
    prepare_e2ee_v4_request_with_key_mode, E2eeVersion, ModelKey, PreparedE2eeRequest, XWingKey,
};
pub use transport::{create_ohttp_client, create_pinned_tls_client, OhttpClient};

// Compatibility
#[allow(deprecated)]
pub use compat::*;
