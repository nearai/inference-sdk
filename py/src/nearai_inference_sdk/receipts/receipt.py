"""Single-use handles for standalone requests."""

from __future__ import annotations

from dataclasses import dataclass, field

from ..types.inference_client import VerifiedCompletionResult
from .records import _Record, _verify


@dataclass(slots=True, eq=False)
class ResponseReceipt:
    """Single-use handle for one standalone request, including retries."""

    _claimed: bool = field(default=False, init=False, repr=False)
    _record: _Record | None = field(default=None, init=False, repr=False)


def create_response_receipt() -> ResponseReceipt:
    return ResponseReceipt()


async def verify_response(receipt: ResponseReceipt) -> VerifiedCompletionResult:
    """Verify a standalone request after reading its response."""
    return await _verify(receipt._record)
