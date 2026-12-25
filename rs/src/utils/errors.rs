use crate::{CompletionSignatureKind, SigningAlgo, TcbStatus};
use thiserror::Error;

/// External resource involved in an API failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApiResource {
    ModelAttestation,
    ModelMetadata,
    Completion,
    SystemOne,
    Ohttp,
    GatewayAttestation,
    CompletionSignature,
}

/// The external request stage that failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApiTransportReason {
    Request,
    ResponseBody,
}

impl std::fmt::Display for ApiTransportReason {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Request => "request",
            Self::ResponseBody => "response body",
        })
    }
}

impl std::fmt::Display for ApiResource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = match self {
            Self::ModelMetadata => "model metadata",
            Self::Completion => "completion",
            Self::SystemOne => "systemone",
            Self::Ohttp => "OHTTP",
            Self::ModelAttestation => "model attestation",
            Self::GatewayAttestation => "gateway attestation",
            Self::CompletionSignature => "completion signature",
        };
        formatter.write_str(value)
    }
}

/// Failures while retrieving or selecting external evidence.
#[derive(Clone, Debug, Error)]
pub enum ApiError {
    #[error("completion not retained; consume the entire response before verification")]
    CompletionNotFound,
    #[error("a response with this ID is already retained by this client")]
    DuplicateCompletionId,
    #[error("invalid API input {field}: {reason}")]
    InvalidInput {
        field: String,
        reason: String,
        expected: Option<String>,
        actual: Option<String>,
    },

    #[error("API {resource} {reason} failed")]
    Transport {
        resource: ApiResource,
        reason: ApiTransportReason,
    },

    #[error("API {resource} returned HTTP {status}")]
    HttpStatus {
        resource: ApiResource,
        status: u16,
        /// Whether the response permits another attempt, independent of the retry budget.
        retryable: bool,
    },

    /// The Gateway rejected the ephemeral key with HTTP 409. Managed requests can
    /// select another verified replica. Standalone callers must supply a replacement.
    #[error("model key is stale; refresh attestation before retrying")]
    StaleModelKey,

    #[error("API {resource} returned invalid JSON")]
    InvalidJson { resource: ApiResource },

    #[error("API {resource} response exceeds its byte limit")]
    BodyTooLarge { resource: ApiResource },

    #[error("API response has an invalid {path}: expected {expected}, received {actual}")]
    InvalidResponse {
        path: String,
        expected: String,
        actual: String,
    },

    #[error("{resource} response nonce does not match the request")]
    NonceMismatch { resource: ApiResource },

    #[error("Cloud API returned no model attestation for the requested signer")]
    ModelAttestationSignerNotFound,

    #[error(
        "Cloud API returned {matching_count} model attestations for the requested signer ({total_count} total)"
    )]
    AmbiguousModelAttestationSigner {
        matching_count: usize,
        total_count: usize,
    },

    #[error(
        "Cloud API did not provide a completion signature ({provider_error_code}): {provider_message}"
    )]
    CompletionSignatureUnavailable {
        provider_error_code: String,
        provider_message: String,
    },

    #[error("Encrypted stream aborted ({provider_error_type}): {provider_message}")]
    StreamAborted {
        provider_error_type: String,
        provider_error_code: String,
        provider_message: String,
    },
}

impl ApiError {
    pub(crate) fn model_receipt_unavailable() -> Self {
        Self::CompletionSignatureUnavailable {
            provider_error_code: "receipt_unavailable".into(),
            provider_message: "Model receipt unavailable".into(),
        }
    }

    /// Stable machine-readable error code shared with the TypeScript SDK.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::CompletionNotFound => "api.completion_not_found",
            Self::DuplicateCompletionId => "api.duplicate_completion_id",
            Self::InvalidInput { .. } => "api.invalid_input",
            Self::Transport { .. } => "api.transport_failed",
            Self::HttpStatus { .. } => "api.http_status",
            Self::StaleModelKey => "api.stale_model_key",
            Self::InvalidJson { .. } => "api.invalid_json",
            Self::BodyTooLarge { .. } => "api.body_too_large",
            Self::InvalidResponse { .. } => "api.invalid_response",
            Self::NonceMismatch { .. } => "api.nonce_mismatch",
            Self::ModelAttestationSignerNotFound => "api.model_attestation_signer_not_found",
            Self::AmbiguousModelAttestationSigner { .. } => {
                "api.ambiguous_model_attestation_signer"
            }
            Self::CompletionSignatureUnavailable { .. } => "api.completion_signature_unavailable",
            Self::StreamAborted { .. } => "api.stream_aborted",
        }
    }

    /// Whether retrying the same operation may reasonably succeed.
    pub const fn retryable(&self) -> bool {
        match self {
            Self::Transport { resource, .. } => !matches!(resource, ApiResource::SystemOne),
            Self::HttpStatus { retryable, .. } => *retryable,
            _ => false,
        }
    }
}

/// Local attestation, policy, measurement, or response-signature failure.
///
/// Consumers should branch on [`Self::code`] rather than the display message.
#[derive(Clone, Debug, Error)]
pub enum VerificationError {
    #[error("{code}: {reason}")]
    Protocol { code: &'static str, reason: String },
    #[error("invalid input {field}: {reason}")]
    InvalidInput { field: String, reason: String },

    #[error("CPU attestation collateral is unavailable")]
    QuoteCollateralUnavailable,

    #[error("Intel quote verification failed: {reason}")]
    QuoteVerificationFailed { reason: &'static str },

    #[error("Intel quote verifier returned an invalid result: {reason}")]
    QuoteInvalidResult { reason: String },

    #[error("Intel quote report type is unsupported; expected TD10")]
    QuoteUnsupportedReportType,

    #[error("quote was created with debug enabled")]
    DebugEnabled,
    #[error("Golden measurements check failed ({reason})")]
    GoldenMeasurements { reason: &'static str },

    #[error("Golden measurements check failed (unsupported_schema_version, actual {actual}, supported {supported:?})")]
    UnsupportedGoldenSchemaVersion {
        actual: u32,
        supported: &'static [u32],
    },

    #[error("TCB status {actual:?} is not accepted by policy")]
    TcbStatusNotAllowed {
        actual: TcbStatus,
        accepted: Vec<TcbStatus>,
        advisory_ids: Vec<String>,
    },

    #[error("GPU evidence is required by policy but was not provided")]
    GpuEvidenceRequired,

    #[error("Gateway attestation requires an observed TLS peer fingerprint")]
    SpkiFingerprintRequired,

    #[error("attestation nonce binding did not match ({binding})")]
    NonceMismatch { binding: &'static str },

    #[error("quote report data is invalid: {reason}")]
    ReportDataInvalid { reason: &'static str },

    #[error("quote report data binding did not match ({binding})")]
    ReportDataMismatch { binding: &'static str },

    #[error("attestation TLS SPKI fingerprint does not match the observed peer")]
    SpkiFingerprintMismatch,

    #[error("event log is invalid at {path}: {reason}")]
    EventLogInvalid { path: String, reason: &'static str },

    #[error("RTMR3 replay did not match: {reason}")]
    Rtmr3Mismatch { reason: &'static str },

    #[error("MRCONFIGID is invalid: {reason}")]
    MrConfigIdInvalid { reason: &'static str },

    #[error("app compose does not match the verified measurements")]
    AppComposeMrConfigIdMismatch,

    #[error("NVIDIA payload is invalid: {reason}")]
    GpuPayloadInvalid { reason: &'static str },

    #[error("NVIDIA NRAS request failed: {reason}")]
    NrasRequestFailed {
        reason: &'static str,
        status: Option<u16>,
        retryable: bool,
    },

    #[error("NVIDIA NRAS response is invalid: {reason}")]
    NrasResponseInvalid { reason: &'static str },

    #[error("NVIDIA JWKS request failed: {reason}")]
    NvidiaJwksRequestFailed {
        reason: &'static str,
        status: Option<u16>,
        retryable: bool,
    },

    #[error("NVIDIA JWT verification failed: {reason}")]
    NvidiaJwtVerificationFailed { reason: &'static str },

    #[error("NVIDIA attestation was rejected ({origin})")]
    GpuAttestationRejected { origin: &'static str },

    #[error("deployment rejected by policy")]
    DeploymentRejected {
        #[source]
        source: Box<VerificationError>,
    },

    #[error("Compose Manager actions do not match the quote-authenticated hash")]
    ComposeManagerActionsMismatch,

    #[error("completion signature kind {actual:?} cannot be used here; expected {expected:?}")]
    SignatureKindMismatch {
        expected: CompletionSignatureKind,
        actual: CompletionSignatureKind,
    },

    #[error("completion signed payload does not match ({reason})")]
    SignaturePayloadMismatch { reason: &'static str },

    #[error("completion signature format is invalid for {field}: {reason}")]
    SignatureFormatInvalid {
        field: &'static str,
        reason: &'static str,
    },

    #[error("completion signature is invalid for {signing_algo:?}")]
    SignatureInvalid { signing_algo: SigningAlgo },

    #[error("completion signature signer does not match verified attestation evidence")]
    SignatureSignerMismatch,
}

impl VerificationError {
    pub(crate) fn deployment_rejected(source: Self) -> Self {
        Self::DeploymentRejected {
            source: Box::new(source),
        }
    }

    /// Stable machine-readable error code shared with the TypeScript SDK.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Protocol { code, .. } => code,
            Self::InvalidInput { .. } => "input.invalid",
            Self::QuoteCollateralUnavailable => "quote.collateral_unavailable",
            Self::QuoteVerificationFailed { .. } => "quote.verification_failed",
            Self::QuoteInvalidResult { .. } => "quote.invalid_result",
            Self::QuoteUnsupportedReportType => "quote.unsupported_report_type",
            Self::GoldenMeasurements { .. } | Self::UnsupportedGoldenSchemaVersion { .. } => {
                "policy.golden_measurements"
            }
            Self::DebugEnabled => "policy.debug_enabled",
            Self::TcbStatusNotAllowed { .. } => "policy.tcb_status_not_allowed",
            Self::GpuEvidenceRequired => "policy.gpu_evidence_required",
            Self::SpkiFingerprintRequired => "binding.spki_fingerprint_required",
            Self::NonceMismatch { .. } => "binding.nonce_mismatch",
            Self::ReportDataInvalid { .. } => "binding.report_data_invalid",
            Self::ReportDataMismatch { .. } => "binding.report_data_mismatch",
            Self::SpkiFingerprintMismatch => "binding.spki_fingerprint_mismatch",
            Self::EventLogInvalid { .. } => "measurement.event_log_invalid",
            Self::Rtmr3Mismatch { .. } => "measurement.rtmr3_mismatch",
            Self::MrConfigIdInvalid { .. } => "measurement.mrconfigid_invalid",
            Self::AppComposeMrConfigIdMismatch => "measurement.app_compose_mrconfigid_mismatch",
            Self::GpuPayloadInvalid { .. } => "gpu.payload_invalid",
            Self::NrasRequestFailed { .. } => "gpu.nras_request_failed",
            Self::NrasResponseInvalid { .. } => "gpu.nras_response_invalid",
            Self::NvidiaJwksRequestFailed { .. } => "gpu.jwks_request_failed",
            Self::NvidiaJwtVerificationFailed { .. } => "gpu.jwt_verification_failed",
            Self::GpuAttestationRejected { .. } => "gpu.attestation_rejected",
            Self::DeploymentRejected { .. } => "policy.deployment_rejected",
            Self::ComposeManagerActionsMismatch => "binding.compose_manager_actions_mismatch",
            Self::SignatureKindMismatch { .. } => "signature.kind_mismatch",
            Self::SignaturePayloadMismatch { .. } => "signature.payload_mismatch",
            Self::SignatureFormatInvalid { .. } => "signature.format_invalid",
            Self::SignatureInvalid { .. } => "signature.invalid",
            Self::SignatureSignerMismatch => "signature.signer_mismatch",
        }
    }

    /// True only for failures where a retry might change the result.
    pub const fn retryable(&self) -> bool {
        match self {
            Self::QuoteCollateralUnavailable => true,
            Self::NrasRequestFailed { retryable, .. } => *retryable,
            Self::NvidiaJwksRequestFailed { retryable, .. } => *retryable,
            _ => false,
        }
    }
}

/// Integrated operations can fail at either the retrieval or verification stage.
#[derive(Clone, Debug, Error)]
pub enum InferenceError {
    #[error(transparent)]
    Api(#[from] ApiError),
    #[error(transparent)]
    Verification(#[from] VerificationError),
    /// Evidence authenticated before a subsequent deployment check failed.
    #[error("{source}")]
    DeploymentVerification {
        #[source]
        source: Box<InferenceError>,
        partial: std::sync::Arc<crate::DeploymentEvidence>,
    },
}
impl InferenceError {
    pub fn partial_result(&self) -> Option<&crate::DeploymentEvidence> {
        match self {
            Self::DeploymentVerification { partial, .. } => Some(partial),
            _ => None,
        }
    }

    pub fn root_error(&self) -> &Self {
        match self {
            Self::DeploymentVerification { source, .. } => source.root_error(),
            _ => self,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Api(e) => e.code(),
            Self::Verification(e) => e.code(),
            Self::DeploymentVerification { source, .. } => source.code(),
        }
    }
    pub fn retryable(&self) -> bool {
        match self {
            Self::Api(e) => e.retryable(),
            Self::Verification(e) => e.retryable(),
            Self::DeploymentVerification { source, .. } => source.retryable(),
        }
    }
}
pub(crate) fn protocol(code: &'static str, reason: impl Into<String>) -> VerificationError {
    VerificationError::Protocol {
        code,
        reason: reason.into(),
    }
}

pub(crate) fn input(field: &str, reason: &str) -> ApiError {
    ApiError::InvalidInput {
        field: field.into(),
        reason: reason.into(),
        expected: None,
        actual: None,
    }
}

pub(crate) fn invalid_api_input(
    field: impl Into<String>,
    reason: impl Into<String>,
    expected: Option<String>,
    actual: Option<String>,
) -> ApiError {
    ApiError::InvalidInput {
        field: field.into(),
        reason: reason.into(),
        expected,
        actual,
    }
}
