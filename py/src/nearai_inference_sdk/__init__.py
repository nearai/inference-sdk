"""NEAR AI inference, deployment verification, and response receipts."""

import anthropic as ant
import openai
import typesafe_sdk as typesafe

from .attestation.collateral import (
    ModelCollateralParams,
    fetch_gateway_collateral,
    fetch_model_collateral,
    model_intel_quote,
    parse_model_collateral_params,
    parse_model_cpu_collateral_params,
)
from .attestation.gateway import verify_gateway_attestation
from .attestation.model import verify_model_attestation
from .attestation.ohttp import verify_ohttp_key_config
from .cloud_api.attestation import fetch_gateway_attestation, fetch_model_attestations
from .cloud_api.models import (
    list_model_catalog,
    list_models,
    retrieve_model,
    supports_near_model_attestation,
)
from .cloud_api.signature import fetch_completion_signature
from .compat.attestation_client import AttestationClient
from .compat.receipts import find_model_attestation_for_signature
from .compat.verifiers import create_gpu_evidence_verifier, create_tdx_quote_verifier
from .golden.preflight import (
    GoldenMeasurementsVerifier,
    create_default_golden_measurements_verifier,
    fetch_golden_measurements_materials,
    verify_golden_measurements,
)
from .golden.signed_catalog import GoldenMeasurementsCatalog
from .hardware.amd import AmdSnpCollateralParams, create_default_amd_cpu_verifier
from .hardware.intel import (
    IntelCollateralParams,
    create_default_intel_cpu_verifier,
    parse_intel_collateral_params,
)
from .hardware.nvidia import (
    create_default_nvidia_gpu_verifier,
)
from .inference.e2ee_request import prepare_e2ee_chat_request, prepare_e2ee_v4_request
from .inference.options import (
    ChatCompletionOptions,
    EmbeddingOptions,
    MessageOptions,
    PreflightOptions,
    ResponseOptions,
    SystemOneOptions,
)
from .inference.standalone import (
    create_chat_completion,
    create_embedding,
    create_message,
    create_response,
    system_one,
)
from .inference_client import InferenceClient
from .receipts.receipt import ResponseReceipt, create_response_receipt, verify_response
from .receipts.signatures import verify_gateway_response, verify_model_response
from .receipts.signers import find_model_attestations_for_signature
from .session.preflight import verify_deployment
from .transport.ohttp import create_ohttp_client
from .transport.pinned_tls import create_pinned_tls_client
from .types.attestation_common import (
    AttestationEventLog,
    AttestationEvidence,
    SigningAlgo,
    SigningIdentity,
    TcbStatus,
)
from .types.attestation_gateway import GatewayAttestation
from .types.attestation_model import ModelAttestation
from .types.chat import (
    CompletionSignature,
    CompletionSignatureKind,
    CompletionSignatureReference,
)
from .types.cloud_api import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    NO_ALIASING_HEADER,
    DecimalPrice,
    FetchedGatewayAttestation,
    FetchedModelAttestations,
    Model,
    ModelArchitecture,
    ModelAttestationCapabilities,
    ModelCatalog,
    ModelCatalogEntry,
    ModelCatalogMetadata,
    ModelCatalogPricing,
    ModelDatacenter,
    ModelList,
    ModelMetadata,
    ModelOpenRouter,
    ModelPricing,
    ModelTopProvider,
    UpcomingCatalogPricing,
    UpcomingModelPricing,
)
from .types.collateral import (
    AmdSnpCollateral,
    CpuCollateral,
    GatewayCollateral,
    GpuCollateral,
    IntelPcsResponse,
    IntelTdxCollateral,
    ModelCollateral,
)
from .types.compose_manager import (
    ComposeManagerAction,
    ComposeManagerAttestation,
    VerifiedComposeManagerAttestation,
)
from .types.e2ee import (
    E2eeModelKey,
    E2eeV4EndpointPath,
    E2eeVersion,
    PreparedE2eeChatRequest,
)
from .types.golden_measurements import (
    GoldenMeasurementsMaterials,
    GoldenMeasurementsReport,
    GoldenMeasurementsResult,
)
from .types.inference_client import (
    AttestationVerificationResult,
    ChatCompletion,
    ChatCompletionChunk,
    ChatCompletionsCreateParams,
    ChatCompletionsStream,
    CreateEmbeddingResponse,
    DeploymentEvidence,
    DeploymentPolicy,
    EmbeddingCreateParams,
    GatewayVerificationOptions,
    GatewayVerificationPolicy,
    Message,
    MessagesCreateParams,
    MessagesStream,
    ModelVerificationOptions,
    ModelVerificationPolicy,
    RawMessageStreamEvent,
    Response,
    ResponsesCreateParams,
    ResponsesStream,
    ResponseStreamEvent,
    VerifiedCompletionResult,
    VerifiedGatewayCompletionResult,
    VerifiedModelCompletionResult,
)
from .types.legacy_systemone import (
    SystemOneAnswer,
    SystemOneBoxCoordinates,
    SystemOneImageAsset,
    SystemOneQuestion,
    SystemOneRequest,
    SystemOneResponse,
    SystemOneResult,
)
from .types.ohttp import OhttpAttestation
from .types.systemone import SystemOneDecision, SystemOneParams
from .types.verification import (
    AmdCpuVerifier,
    AttestationPolicy,
    CpuVerifiers,
    DeploymentVerifier,
    GatewayAttestationVerifiers,
    GatewayClientBinding,
    GatewayDeploymentPolicy,
    GatewayTlsBinding,
    GpuEvidenceVerifier,
    GpuVerifiers,
    IntelCpuVerifier,
    MeasuredDeployment,
    ModelAttestationPolicy,
    ModelAttestationVerifiers,
    ModelClientBinding,
    NvidiaGpuVerifier,
    RuntimeMeasurements,
    SnpReportEvidence,
    SnpReportVerificationResult,
    TdxBootMeasurements,
    TdxQuoteVerificationResult,
    TdxQuoteVerifier,
    VerifiedAttestationEvidence,
    VerifiedGatewayAttestation,
    VerifiedModelAttestation,
)
from .utils.errors import (
    ApiError,
    ApiFailure,
    VerificationError,
    VerificationFailure,
    get_sdk_error,
)

__all__ = [  # noqa: RUF022 - Group the public API by feature.
    # Gateway client and request options
    'InferenceClient',
    'PreflightOptions',
    'DEFAULT_NEAR_AI_CLOUD_BASE_URL',
    'NO_ALIASING_HEADER',
    # Models
    'list_models',
    'list_model_catalog',
    'retrieve_model',
    'supports_near_model_attestation',
    'Model',
    'ModelList',
    'ModelArchitecture',
    'ModelDatacenter',
    'ModelOpenRouter',
    'ModelPricing',
    'ModelTopProvider',
    'UpcomingModelPricing',
    'ModelCatalog',
    'ModelCatalogEntry',
    'ModelCatalogMetadata',
    'ModelCatalogPricing',
    'UpcomingCatalogPricing',
    'DecimalPrice',
    'ModelAttestationCapabilities',
    # Chat Completions
    'create_chat_completion',
    'ChatCompletionOptions',
    'ChatCompletionsCreateParams',
    'ChatCompletion',
    'ChatCompletionChunk',
    'ChatCompletionsStream',
    # Embeddings
    'create_embedding',
    'EmbeddingOptions',
    'EmbeddingCreateParams',
    'CreateEmbeddingResponse',
    # Responses
    'create_response',
    'ResponseOptions',
    'ResponsesCreateParams',
    'Response',
    'ResponseStreamEvent',
    'ResponsesStream',
    # Messages
    'create_message',
    'MessageOptions',
    'MessagesCreateParams',
    'Message',
    'RawMessageStreamEvent',
    'MessagesStream',
    # System One
    'system_one',
    'SystemOneOptions',
    'SystemOneParams',
    'SystemOneDecision',
    # Provider SDKs
    'openai',
    'ant',
    'typesafe',
    # Deployment verification
    'verify_deployment',
    'GatewayVerificationOptions',
    'GatewayVerificationPolicy',
    'GatewayDeploymentPolicy',
    'ModelVerificationOptions',
    'ModelVerificationPolicy',
    'AttestationVerificationResult',
    'DeploymentEvidence',
    'DeploymentPolicy',
    'MeasuredDeployment',
    'RuntimeMeasurements',
    # Response receipts
    'create_response_receipt',
    'verify_response',
    'ResponseReceipt',
    'VerifiedCompletionResult',
    'VerifiedGatewayCompletionResult',
    'VerifiedModelCompletionResult',
    # Attestations
    'fetch_gateway_attestation',
    'fetch_model_attestations',
    'verify_gateway_attestation',
    'verify_model_attestation',
    'AttestationEventLog',
    'AttestationEvidence',
    'AttestationPolicy',
    'GatewayAttestationVerifiers',
    'GatewayAttestation',
    'FetchedGatewayAttestation',
    'GatewayClientBinding',
    'GatewayTlsBinding',
    'ModelAttestation',
    'FetchedModelAttestations',
    'ModelClientBinding',
    'ModelAttestationPolicy',
    'ModelAttestationVerifiers',
    'ComposeManagerAction',
    'ComposeManagerAttestation',
    'VerifiedAttestationEvidence',
    'VerifiedComposeManagerAttestation',
    'VerifiedGatewayAttestation',
    'VerifiedModelAttestation',
    # Golden Measurements
    'create_default_golden_measurements_verifier',
    'fetch_golden_measurements_materials',
    'verify_golden_measurements',
    'GoldenMeasurementsCatalog',
    'GoldenMeasurementsMaterials',
    'GoldenMeasurementsReport',
    'GoldenMeasurementsResult',
    'GoldenMeasurementsVerifier',
    # Hardware verifiers and collateral
    'create_default_intel_cpu_verifier',
    'create_default_amd_cpu_verifier',
    'create_default_nvidia_gpu_verifier',
    'fetch_gateway_collateral',
    'fetch_model_collateral',
    'model_intel_quote',
    'parse_intel_collateral_params',
    'parse_model_collateral_params',
    'parse_model_cpu_collateral_params',
    'GatewayCollateral',
    'ModelCollateral',
    'ModelCollateralParams',
    'CpuCollateral',
    'GpuCollateral',
    'CpuVerifiers',
    'GpuVerifiers',
    'AmdCpuVerifier',
    'AmdSnpCollateral',
    'AmdSnpCollateralParams',
    'IntelCpuVerifier',
    'IntelCollateralParams',
    'IntelPcsResponse',
    'IntelTdxCollateral',
    'NvidiaGpuVerifier',
    'SnpReportEvidence',
    'SnpReportVerificationResult',
    'TcbStatus',
    'TdxBootMeasurements',
    'TdxQuoteVerificationResult',
    # Response signatures
    'fetch_completion_signature',
    'find_model_attestation_for_signature',
    'find_model_attestations_for_signature',
    'verify_gateway_response',
    'verify_model_response',
    'CompletionSignature',
    'CompletionSignatureKind',
    'CompletionSignatureReference',
    'SigningAlgo',
    'SigningIdentity',
    # Encryption and transport
    'prepare_e2ee_chat_request',
    'prepare_e2ee_v4_request',
    'create_pinned_tls_client',
    'create_ohttp_client',
    'verify_ohttp_key_config',
    'E2eeModelKey',
    'E2eeVersion',
    'E2eeV4EndpointPath',
    'PreparedE2eeChatRequest',
    'OhttpAttestation',
    # Errors
    'get_sdk_error',
    'ApiError',
    'ApiFailure',
    'VerificationError',
    'VerificationFailure',
    # Compatibility
    'DeploymentVerifier',
    'AttestationClient',
    'ModelMetadata',
    'create_tdx_quote_verifier',
    'create_gpu_evidence_verifier',
    'TdxQuoteVerifier',
    'GpuEvidenceVerifier',
    'SystemOneAnswer',
    'SystemOneBoxCoordinates',
    'SystemOneImageAsset',
    'SystemOneQuestion',
    'SystemOneRequest',
    'SystemOneResponse',
    'SystemOneResult',
]
