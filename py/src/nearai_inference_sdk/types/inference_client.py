"""Inference settings and successful attestation and response-verification results."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal

import anthropic as ant
import openai.types.chat
import openai.types.responses

from .chat import CompletionSignature
from .golden_measurements import GoldenMeasurementsResult
from .verification import (
    AttestationPolicy,
    AttestationVerifiers,
    MeasuredDeployment,
    ModelAttestationPolicy,
    ModelAttestationVerifiers,
    VerifiedGatewayAttestation,
    VerifiedModelAttestation,
)

ChatCompletionsCreateParams = openai.types.chat.CompletionCreateParams
ChatCompletion = openai.types.chat.ChatCompletion
ChatCompletionChunk = openai.types.chat.ChatCompletionChunk
ChatCompletionsStream = openai.AsyncStream[ChatCompletionChunk]
ImageGenerateParams = openai.types.ImageGenerateParams
ResponsesCreateParams = openai.types.responses.ResponseCreateParams
Response = openai.types.responses.Response
ResponseStreamEvent = openai.types.responses.ResponseStreamEvent
ResponsesStream = openai.AsyncStream[ResponseStreamEvent]
MessagesCreateParams = ant.types.MessageCreateParams
Message = ant.types.Message
RawMessageStreamEvent = ant.types.RawMessageStreamEvent
MessagesStream = ant.AsyncStream[RawMessageStreamEvent]


class ImagesResponse(openai.types.ImagesResponse):
    id: str | None = None


type DeploymentPolicy = Callable[[str, MeasuredDeployment], Awaitable[None] | None]


@dataclass(frozen=True, kw_only=True)
class GatewayVerificationOptions:
    include_spki_fingerprint: bool = True
    policy: AttestationPolicy | None = None
    verifiers: AttestationVerifiers | None = None


@dataclass(frozen=True, kw_only=True)
class ModelVerificationOptions:
    policy: ModelAttestationPolicy | None = None
    verifiers: ModelAttestationVerifiers | None = None


@dataclass(frozen=True, kw_only=True)
class AttestationVerificationResult:
    """Gateway and model results shared by verify() and Chat for this model."""

    gateway: VerifiedGatewayAttestation
    models: tuple[VerifiedModelAttestation, ...]
    # Unix milliseconds when verification completed.
    verified_at: int


@dataclass(frozen=True, kw_only=True)
class _GoldenAttestationVerificationResult(AttestationVerificationResult):
    golden_measurements: GoldenMeasurementsResult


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
