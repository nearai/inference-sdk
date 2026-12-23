"""Look up completion signatures for verified responses."""

from __future__ import annotations

from typing import Unpack

from ..types.attestation_common import SigningAlgo
from ..types.chat import CompletionSignature
from ..types.cloud_api import CloudApiOptions
from .connection import CloudApiConnection


async def fetch_completion_signature(
    completion_id: str,
    *,
    signing_algo: SigningAlgo | None = None,
    **options: Unpack[CloudApiOptions],
) -> CompletionSignature:
    """Look up the signature for a completed inference request."""
    return await CloudApiConnection(**options).fetch_completion_signature(
        completion_id,
        signing_algo=signing_algo,
    )
