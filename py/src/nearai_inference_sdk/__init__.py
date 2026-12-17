"""Verification helpers for NEAR AI Cloud attestations and signatures."""

import anthropic as ant
import openai
import typesafe_sdk as typesafe

from .core.attestation_direct import (
    verify_direct_model_attestation,
    verify_direct_model_attestations,
)
from .core.attestation_gateway import (
    verify_gateway_attestation,
)
from .core.attestation_model import (
    verify_model_attestation,
)
from .core.chat import verify_gateway_response, verify_model_response
from .core.cloud_api import (
    AttestationClient,
    find_model_attestation_for_signature,
    find_model_attestations_for_signature,
    supports_near_model_attestation,
)
from .core.compose_manager_provenance import (
    verify_compose_manager_deployment_image_provenance,
)
from .core.direct_api import DirectAttestationClient
from .core.direct_inference_client import (
    DirectInferenceClient,
    verify_direct_model_response,
)
from .core.e2ee_request import prepare_e2ee_chat_request, prepare_e2ee_v4_request
from .core.inference_client import InferenceClient
from .core.model_hardware import (
    AmdSnpCollateralParams,
    ModelCollateralParams,
    model_intel_quote,
    parse_model_collateral_params,
    parse_model_cpu_collateral_params,
)
from .core.ohttp import create_ohttp_client
from .core.ohttp_attestation import verify_ohttp_key_config
from .core.pinned_tls import create_pinned_tls_client
from .core.pq_v4 import verify_pq_model_binding
from .core.provenance import (
    fetch_image_provenance,
    verify_deployment_image_provenance,
    verify_image_provenance,
)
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
    FetchedGatewayAttestation,
    FetchedModelAttestations,
    ModelMetadata,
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
    ComposeManagerImagePolicy,
    VerifiedComposeManagerAttestation,
)
from .types.direct import (
    DirectAttestationVerificationResult,
    DirectClientBinding,
    DirectModelAttestation,
    DirectModelVerificationOptions,
    DirectTlsBinding,
    FetchedDirectModelAttestations,
    VerifiedDirectCompletionResult,
    VerifiedDirectModelAttestation,
    VerifiedDirectModelAttestations,
)
from .types.e2ee import (
    E2eeModelKey,
    E2eeV4EndpointPath,
    E2eeVersion,
    PreparedE2eeChatRequest,
)
from .types.inference_client import (
    AttestationVerificationResult,
    ChatCompletion,
    ChatCompletionChunk,
    ChatCompletionsCreateParams,
    ChatCompletionsStream,
    DeploymentPolicy,
    GatewayVerificationOptions,
    Message,
    MessagesCreateParams,
    MessagesStream,
    ModelVerificationOptions,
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
from .types.provenance import ImageProvenancePolicy, VerifiedImageProvenance
from .types.systemone import SystemOneDecision, SystemOneParams
from .types.verification import (
    AttestationPolicy,
    AttestationVerifiers,
    DeploymentVerifier,
    GatewayClientBinding,
    GatewayTlsBinding,
    GpuEvidenceVerifier,
    MeasuredDeployment,
    ModelAttestationPolicy,
    ModelAttestationVerifiers,
    ModelClientBinding,
    RuntimeMeasurements,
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
from .utils.intel import (
    IntelCollateralParams,
    create_tdx_quote_verifier,
    parse_intel_collateral_params,
)
from .utils.nvidia import create_gpu_evidence_verifier

__all__ = [
    'DEFAULT_NEAR_AI_CLOUD_BASE_URL',
    'NO_ALIASING_HEADER',
    'AmdSnpCollateral',
    'AmdSnpCollateralParams',
    'ApiError',
    'ApiFailure',
    'AttestationClient',
    'AttestationEventLog',
    'AttestationEvidence',
    'AttestationPolicy',
    'AttestationVerificationResult',
    'AttestationVerifiers',
    'ChatCompletion',
    'ChatCompletionChunk',
    'ChatCompletionsCreateParams',
    'ChatCompletionsStream',
    'CompletionSignature',
    'CompletionSignatureKind',
    'CompletionSignatureReference',
    'ComposeManagerAction',
    'ComposeManagerAttestation',
    'ComposeManagerImagePolicy',
    'CpuCollateral',
    'DeploymentPolicy',
    'DeploymentVerifier',
    'DirectAttestationClient',
    'DirectAttestationVerificationResult',
    'DirectClientBinding',
    'DirectInferenceClient',
    'DirectModelAttestation',
    'DirectModelVerificationOptions',
    'DirectTlsBinding',
    'E2eeModelKey',
    'E2eeV4EndpointPath',
    'E2eeVersion',
    'FetchedDirectModelAttestations',
    'FetchedGatewayAttestation',
    'FetchedModelAttestations',
    'GatewayAttestation',
    'GatewayClientBinding',
    'GatewayCollateral',
    'GatewayTlsBinding',
    'GatewayVerificationOptions',
    'GpuCollateral',
    'GpuEvidenceVerifier',
    'ImageProvenancePolicy',
    'InferenceClient',
    'IntelCollateralParams',
    'IntelPcsResponse',
    'IntelTdxCollateral',
    'MeasuredDeployment',
    'Message',
    'MessagesCreateParams',
    'MessagesStream',
    'ModelAttestation',
    'ModelAttestationPolicy',
    'ModelAttestationVerifiers',
    'ModelClientBinding',
    'ModelCollateral',
    'ModelCollateralParams',
    'ModelMetadata',
    'ModelVerificationOptions',
    'OhttpAttestation',
    'PQError',
    'PQGatewayKey',
    'PreparedE2eeChatRequest',
    'RawMessageStreamEvent',
    'Response',
    'ResponseStreamEvent',
    'ResponsesCreateParams',
    'ResponsesStream',
    'RuntimeMeasurements',
    'SigningAlgo',
    'SigningIdentity',
    'SystemOneAnswer',
    'SystemOneBoxCoordinates',
    'SystemOneDecision',
    'SystemOneImageAsset',
    'SystemOneParams',
    'SystemOneQuestion',
    'SystemOneRequest',
    'SystemOneResponse',
    'SystemOneResult',
    'TcbStatus',
    'TdxQuoteVerificationResult',
    'TdxQuoteVerifier',
    'VerificationError',
    'VerificationFailure',
    'VerifiedAttestationEvidence',
    'VerifiedCompletionResult',
    'VerifiedComposeManagerAttestation',
    'VerifiedDirectCompletionResult',
    'VerifiedDirectModelAttestation',
    'VerifiedDirectModelAttestations',
    'VerifiedGatewayAttestation',
    'VerifiedGatewayCompletionResult',
    'VerifiedImageProvenance',
    'VerifiedModelAttestation',
    'VerifiedModelCompletionResult',
    'ant',
    'create_gpu_evidence_verifier',
    'create_ohttp_client',
    'create_pinned_tls_client',
    'create_tdx_quote_verifier',
    'fetch_image_provenance',
    'find_model_attestation_for_signature',
    'find_model_attestations_for_signature',
    'get_sdk_error',
    'model_intel_quote',
    'openai',
    'parse_intel_collateral_params',
    'parse_model_collateral_params',
    'parse_model_cpu_collateral_params',
    'pq_request',
    'prepare_e2ee_chat_request',
    'prepare_e2ee_v4_request',
    'supports_near_model_attestation',
    'typesafe',
    'verify_compose_manager_deployment_image_provenance',
    'verify_deployment_image_provenance',
    'verify_direct_model_attestation',
    'verify_direct_model_attestations',
    'verify_direct_model_response',
    'verify_gateway_attestation',
    'verify_gateway_response',
    'verify_image_provenance',
    'verify_model_attestation',
    'verify_model_response',
    'verify_ohttp_key_config',
    'verify_pq_gateway_attestation',
    'verify_pq_gateway_binding',
    'verify_pq_model_binding',
    'verify_pq_receipt',
]


def __getattr__(name: str):
    """Load optional post-quantum dependencies only on first use."""
    if name not in {
        'PQGatewayKey',
        'verify_pq_gateway_attestation',
        'verify_pq_gateway_binding',
        'pq_request',
        'PQError',
        'verify_pq_receipt',
    }:
        raise AttributeError(name)
    from importlib import import_module

    module = (
        'pq_gateway'
        if name
        in {
            'PQGatewayKey',
            'verify_pq_gateway_attestation',
            'verify_pq_gateway_binding',
        }
        else 'pq_request'
    )
    try:
        return getattr(import_module(f'.core.{module}', __name__), name)
    except ImportError as exc:
        raise ImportError(
            'Install nearai-inference-sdk[pq] to use post-quantum profiles'
        ) from exc
