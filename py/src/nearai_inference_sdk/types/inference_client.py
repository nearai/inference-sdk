"""Inference settings and successful attestation and response-verification results."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal

import anthropic as ant
import openai.types.chat
import openai.types.responses
from openai.types.create_embedding_response import Usage as EmbeddingUsage
from openai.types.image_generate_params import ImageGenerateParamsNonStreaming

from ..encryption.model_key import RoutingKey
from .chat import CompletionSignature
from .golden_measurements import GoldenMeasurementsResult
from .verification import (
    GatewayAttestationPolicy,
    GatewayAttestationVerifiers,
    GatewayDeploymentPolicy,
    MeasuredDeployment,
    ModelAttestationPolicy,
    ModelAttestationVerifiers,
    VerifiedGatewayAttestation,
    VerifiedModelAttestation,
)

EmbeddingCreateParams = openai.types.EmbeddingCreateParams
ImageGenerateParams = ImageGenerateParamsNonStreaming


class CreateEmbeddingResponse(openai.types.CreateEmbeddingResponse):
    id: str


class Base64Embedding(openai.BaseModel):
    embedding: str
    index: int
    object: Literal['embedding']


class Base64EmbeddingResponse(openai.BaseModel):
    data: list[Base64Embedding]
    model: str
    object: Literal['list']
    usage: EmbeddingUsage
    id: str


class ImagesResponse(openai.types.ImagesResponse):
    id: str


ChatCompletionsCreateParams = openai.types.chat.CompletionCreateParams
ChatCompletion = openai.types.chat.ChatCompletion
ChatCompletionChunk = openai.types.chat.ChatCompletionChunk
ChatCompletionsStream = openai.AsyncStream[ChatCompletionChunk]
ResponsesCreateParams = openai.types.responses.ResponseCreateParams
Response = openai.types.responses.Response
ResponseStreamEvent = openai.types.responses.ResponseStreamEvent
ResponsesStream = openai.AsyncStream[ResponseStreamEvent]
MessagesCreateParams = ant.types.MessageCreateParams
Message = ant.types.Message
RawMessageStreamEvent = ant.types.RawMessageStreamEvent
MessagesStream = ant.AsyncStream[RawMessageStreamEvent]


type DeploymentPolicy = Callable[[str, MeasuredDeployment], Awaitable[None] | None]


@dataclass(frozen=True, kw_only=True)
class GatewayVerificationPolicy(GatewayAttestationPolicy):
    """Apply a deployment check before sending requests through the Gateway."""

    deployment: GatewayDeploymentPolicy | None = None


@dataclass(frozen=True, kw_only=True)
class ModelVerificationPolicy(ModelAttestationPolicy):
    """Check each verified deployment against the requested model ID."""

    deployment: DeploymentPolicy | None = None


@dataclass(frozen=True, kw_only=True)
class GatewayVerificationOptions:
    include_spki_fingerprint: bool = True
    policy: GatewayVerificationPolicy | GatewayAttestationPolicy | None = None
    verifiers: GatewayAttestationVerifiers | None = None


@dataclass(frozen=True, kw_only=True)
class ModelVerificationOptions:
    policy: ModelVerificationPolicy | ModelAttestationPolicy | None = None
    verifiers: ModelAttestationVerifiers | None = None


@dataclass(frozen=True, kw_only=True)
class DeploymentEvidence:
    """Authenticated reports, including the verified subset on failed preflight."""

    gateway: VerifiedGatewayAttestation
    models: tuple[VerifiedModelAttestation, ...]
    # Unix milliseconds when verification completed.
    verified_at: int


@dataclass(frozen=True, kw_only=True)
class AttestationVerificationResult(DeploymentEvidence):
    golden_measurements: GoldenMeasurementsResult | None = None
    model_key: RoutingKey | None = None
    ohttp_key_config: bytes | None = None


@dataclass(frozen=True, kw_only=True)
class VerifiedModelCompletionResult:
    """Model receipt with all verified reports sharing the selected signer."""

    id: str
    signature: CompletionSignature
    attestations: tuple[VerifiedModelAttestation, ...]
    #: Deprecated: use ``attestations`` for all verified reports sharing the
    #: selected signer. This is the report used to select the request's model
    #: public key.
    attestation: VerifiedModelAttestation
    signature_kind: Literal['provider_tee'] = 'provider_tee'


@dataclass(frozen=True, kw_only=True)
class VerifiedGatewayCompletionResult:
    id: str
    signature: CompletionSignature
    attestation: VerifiedGatewayAttestation
    signature_kind: Literal['gateway'] = 'gateway'


type VerifiedCompletionResult = (
    VerifiedModelCompletionResult | VerifiedGatewayCompletionResult
)
