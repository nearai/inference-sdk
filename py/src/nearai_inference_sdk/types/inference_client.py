"""Inference settings and successful attestation and response-verification results."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal

import anthropic as anthropic_sdk
import anthropic.types as anthropic_types
import openai as openai_sdk
import openai.types.chat as openai_chat
import openai.types.responses as openai_responses

from .chat import CompletionSignature
from .verification import (
    AttestationPolicy,
    AttestationVerifiers,
    MeasuredDeployment,
    ModelAttestationPolicy,
    ModelAttestationVerifiers,
    VerifiedGatewayAttestation,
    VerifiedModelAttestation,
)

ChatCompletionsCreateParams = openai_chat.CompletionCreateParams
ChatCompletion = openai_chat.ChatCompletion
ChatCompletionChunk = openai_chat.ChatCompletionChunk
ChatCompletionsStream = openai_sdk.AsyncStream[ChatCompletionChunk]
ResponsesCreateParams = openai_responses.ResponseCreateParams
Response = openai_responses.Response
ResponseStreamEvent = openai_responses.ResponseStreamEvent
ResponsesStream = openai_sdk.AsyncStream[ResponseStreamEvent]
MessagesCreateParams = anthropic_types.MessageCreateParams
Message = anthropic_types.Message
RawMessageStreamEvent = anthropic_types.RawMessageStreamEvent
MessagesStream = anthropic_sdk.AsyncStream[RawMessageStreamEvent]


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
