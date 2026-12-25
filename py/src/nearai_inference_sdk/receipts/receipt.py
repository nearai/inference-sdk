"""Single-use handles for standalone requests."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Unpack

from ..cloud_api.signature import fetch_completion_signature
from ..inference.model_key import ModelKey
from ..types.chat import CompletionSignature
from ..types.cloud_api import CloudApiOptions
from ..types.inference_client import VerifiedCompletionResult
from ..types.verification import VerifiedGatewayAttestation, VerifiedModelAttestation
from ..utils.errors import (
    ApiError,
    ApiFailure,
    VerificationError,
    VerificationFailure,
    api_failure,
    error_from_failure,
)
from .verify import Binding, verify_signature


@dataclass(frozen=True)
class _Capture:
    request_body: bytes
    response_body: asyncio.Future[bytes]
    model_key: ModelKey | None
    ephemeral: bool
    requires_gateway_signature: bool


@dataclass(slots=True, eq=False)
class ResponseReceipt:
    """Single-use handle for one standalone request, including retries."""

    _claimed: bool = field(default=False, init=False, repr=False)
    _id: str | None = field(default=None, init=False, repr=False)
    _record: _Capture | ApiFailure | VerificationFailure | None = field(
        default=None, init=False, repr=False
    )

    @property
    def id(self) -> str:
        """Return the captured response ID, even if the stream later fails."""
        if self._id is None:
            raise api_failure('api.completion_not_found')
        return self._id

    def _on_body_done(self, body: asyncio.Future[bytes]) -> None:
        # Failed streams can retain the HTTP request through an exception traceback.
        if body.cancelled():
            self._record = None
        elif isinstance(error := body.exception(), (ApiError, VerificationError)):
            self._record = error.failure


def create_response_receipt() -> ResponseReceipt:
    return ResponseReceipt()


async def verify_response(
    receipt: ResponseReceipt,
    *,
    gateway: VerifiedGatewayAttestation,
    models: tuple[VerifiedModelAttestation, ...] | list[VerifiedModelAttestation] = (),
    signature: CompletionSignature | None = None,
    **options: Unpack[CloudApiOptions],
) -> VerifiedCompletionResult:
    """Verify the captured bytes using a supplied signature or fetch one online."""
    record = receipt._record
    if record is None:
        raise api_failure('api.completion_not_found')
    if not isinstance(record, _Capture):
        raise error_from_failure(record)
    response_id = receipt.id
    reports = tuple(models)
    response = await asyncio.shield(record.response_body)
    if signature is None:
        signature = await fetch_completion_signature(
            response_id, signing_algo=gateway.signer.signing_algo, **options
        )
    return verify_signature(
        Binding(
            gateway=gateway,
            models=reports,
            model_key=record.model_key,
            ephemeral=record.ephemeral,
            requires_gateway_signature=record.requires_gateway_signature,
        ),
        response_id,
        record.request_body,
        response,
        signature,
    )
