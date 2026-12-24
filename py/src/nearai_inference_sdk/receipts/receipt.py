"""Single-use handles for standalone requests."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Unpack

from ..cloud_api.signature import fetch_completion_signature
from ..types.cloud_api import CloudApiOptions
from ..types.e2ee import E2eeModelKey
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
    id: str
    request_body: bytes
    response_body: asyncio.Future[bytes]
    model_key: E2eeModelKey | None
    ephemeral: bool
    gateway_only: bool


@dataclass(slots=True, eq=False)
class ResponseReceipt:
    """Single-use handle for one standalone request, including retries."""

    _claimed: bool = field(default=False, init=False, repr=False)
    _record: _Capture | ApiFailure | VerificationFailure | None = field(
        default=None, init=False, repr=False
    )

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
    **options: Unpack[CloudApiOptions],
) -> VerifiedCompletionResult:
    """Fetch the signature and verify it against the supplied verified reports."""
    record = receipt._record
    if record is None:
        raise api_failure('api.completion_not_found')
    if not isinstance(record, _Capture):
        raise error_from_failure(record)
    reports = tuple(models)
    response = await asyncio.shield(record.response_body)
    signature = await fetch_completion_signature(
        record.id, signing_algo=gateway.signer.signing_algo, **options
    )
    return verify_signature(
        Binding(
            gateway=gateway,
            models=reports,
            model_key=record.model_key,
            ephemeral=record.ephemeral,
            gateway_only=record.gateway_only,
        ),
        record.id,
        record.request_body,
        response,
        signature,
    )
