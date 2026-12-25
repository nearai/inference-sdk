"""Keep captured request and response bodies until verification or expiry."""

from __future__ import annotations

import asyncio
from copy import deepcopy
from dataclasses import dataclass
from time import monotonic
from typing import TYPE_CHECKING

from ..inference.protocol import Exchange
from ..response.receipt import observe_receipt_exception
from ..response.verify import ClientBinding, bind_receipt, verify_signature
from ..types.inference_client import VerifiedCompletionResult
from ..utils.errors import (
    ApiError,
    VerificationError,
    api_failure,
    error_from_failure,
)

if TYPE_CHECKING:
    from ..deployment.session import Session


@dataclass
class _Record:
    id: str
    request_body: bytes
    response_body: asyncio.Future[bytes] | None
    binding: ClientBinding | None
    verification: asyncio.Task[VerifiedCompletionResult] | None = None
    expiry: asyncio.TimerHandle | None = None
    expires_at: float | None = None

    def discard_request(self):
        self.request_body = b''
        self.binding = None

    def on_body_done(self, future: asyncio.Future[bytes]) -> None:
        if future.cancelled() or future.exception() is not None:
            self.discard_request()


async def _verify(record: _Record | None) -> VerifiedCompletionResult:
    if record is None:
        raise api_failure('api.completion_not_found')
    task = record.verification
    if task is None:
        task = asyncio.create_task(_verify_record(record))
        # An eager lookup may have already failed and retained the body for retry.
        if not task.done() or record.response_body is None:
            record.verification = task
        task.add_done_callback(observe_receipt_exception)
    # Callers own their reports, even when they share an in-flight lookup.
    return deepcopy(await asyncio.shield(task))


async def _verify_record(record: _Record) -> VerifiedCompletionResult:
    retry_signature = False
    try:
        assert record.response_body is not None
        # Keep the bytes off this frame. A cached error retains its local variables.
        await record.response_body
        assert record.binding is not None
        try:
            signature = await record.binding.fetch_signature(record.id)
        except ApiError as error:
            retry_signature = (
                error.retryable
                or error.failure.code == 'api.completion_signature_unavailable'
            )
            raise
        return verify_signature(
            record.binding,
            record.id,
            record.request_body,
            record.response_body.result(),
            signature,
        )
    except (ApiError, VerificationError) as error:
        if retry_signature:
            raise
        # Cache a fresh exception without the frames holding the signed bytes.
        failure = error_from_failure(error.failure)
    finally:
        if retry_signature:
            record.verification = None
        else:
            record.discard_request()
            record.response_body = None
    raise failure


class Receipts:
    def __init__(self, ttl: float):
        self.ttl = ttl
        self.records: dict[str, _Record] = {}
        self.generation = 0
        self.closed = False

    @property
    def enabled(self) -> bool:
        return self.ttl > 0

    def clear(self):
        self.generation += 1
        for record in self.records.values():
            if record.expiry is not None:
                record.expiry.cancel()
        self.records.clear()

    async def aclose(self):
        self.closed = True
        pending = [
            r.verification for r in self.records.values() if r.verification is not None
        ]
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        self.clear()

    async def verify(self, id: str) -> VerifiedCompletionResult:
        return await _verify(self._get(id))

    def _get(self, id: str) -> _Record | None:
        record = self.records.get(id)
        if (
            record is not None
            and record.expires_at is not None
            and record.expires_at <= monotonic()
        ):
            del self.records[id]
            assert record.expiry is not None
            record.expiry.cancel()
            return None
        return record

    def register(
        self,
        exchange: Exchange,
        session: Session,
        *,
        generation: int,
        requires_gateway_signature: bool,
    ) -> None:
        if self.closed:
            raise RuntimeError('InferenceClient is closed')
        if generation != self.generation:
            return
        id = exchange.id
        response_body = exchange.response_body
        record = _Record(
            id,
            exchange.request_body,
            response_body,
            bind_receipt(
                session,
                requires_gateway_signature=requires_gateway_signature,
                endpoint_path=exchange.endpoint_path,
                request_nonce=exchange.request_nonce,
            ),
        )
        response_body.add_done_callback(record.on_body_done)
        if self._get(id) is not None:
            raise api_failure('api.duplicate_completion_id')
        self.records[id] = record

        def expire():
            if self.records.get(id) is record:
                del self.records[id]

        def settled(_future):
            if self.records.get(id) is record:
                record.expires_at = monotonic() + self.ttl
                record.expiry = asyncio.get_running_loop().call_later(self.ttl, expire)

        response_body.add_done_callback(settled)
