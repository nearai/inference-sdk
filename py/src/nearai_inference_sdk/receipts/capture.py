"""Capture wire bytes while exposing the provider's decoded stream."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable
from contextlib import suppress

import httpx

from ..inference.embeddings import embedding_receipt_id, invalid_embedding_response
from ..inference.endpoints import EMBEDDINGS, Endpoint
from ..inference.protocol import Reply
from ..transport.headers import (
    is_json_response,
    is_server_sent_event_response,
    transformed_body_headers,
)
from ..utils.errors import ApiError, VerificationError, api_failure
from ..utils.json import parse_json
from ..utils.sse import sse_record_ranges
from .events import invalid_completion_id, json_completion_id, observe_receipt_event
from .records import Receipts, observe_receipt_exception


async def receive(
    reply: Reply,
    endpoint: Endpoint,
    receipts: Receipts,
    generation: int,
    *,
    expected_stream: bool | None = None,
    pq: bool = False,
) -> httpx.Response:
    response, request = reply.response, reply.request
    encrypted = reply.encrypted
    decrypt_response = encrypted.decrypt_response if encrypted else None
    streaming = is_server_sent_event_response(response)
    if endpoint is EMBEDDINGS and not is_json_response(response):
        await response.aclose()
        raise invalid_embedding_response()
    if (
        expected_stream is not None
        and streaming != expected_stream
        and request.headers.get('x-encryption-version') != '4'
    ):
        await response.aclose()
        raise api_failure(
            'api.invalid_response',
            {
                'path': 'content-type',
                'expected': 'SSE' if expected_stream else 'non-SSE',
                'actual': 'SSE' if streaming else 'non-SSE',
            },
        )
    body: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()
    body.add_done_callback(observe_receipt_exception)
    request_body = await request.aread() if receipts.enabled else b''

    def register(completion_id: str) -> None:
        receipts.register(
            completion_id,
            request_body,
            body,
            reply.route,
            generation=generation,
            endpoint=endpoint,
            endpoint_path=encrypted.endpoint_path if encrypted else None,
            request_nonce=encrypted.request_nonce if encrypted else None,
        )

    if pq and not encrypted and endpoint.non_streaming:
        lookup = response.headers.get('inference-id', '')
        if not lookup.strip() or streaming:
            await response.aclose()
            raise invalid_completion_id()
        try:
            data = await response.aread()
        finally:
            await response.aclose()
        if endpoint is EMBEDDINGS:
            embedding_receipt_id(data)
        else:
            try:
                value = parse_json(data)
            except ValueError:
                value = None
            if not isinstance(value, dict):
                raise api_failure(
                    'api.invalid_response',
                    {
                        'path': endpoint.path,
                        'expected': 'a JSON object',
                        'actual': 'missing or invalid',
                    },
                )
        register(lookup)
        body.set_result(data)
        return response

    wire = None
    if decrypt_response is not None and receipts.enabled and (streaming or pq):
        wire = _WireStream(response)
        response = httpx.Response(
            response.status_code,
            headers=_decoded_headers(response.headers),
            stream=wire,
            extensions=response.extensions,
            request=request,
        )
    if not streaming and (decrypt_response is not None or endpoint is EMBEDDINGS):
        result = await decrypt_response(response) if decrypt_response else response
        try:
            data = await result.aread()
        finally:
            with suppress(Exception):
                await result.aclose()
        completion_id = (
            embedding_receipt_id(data)
            if endpoint is EMBEDDINGS
            else json_completion_id(data)
        )
        if pq and not completion_id:
            raise invalid_completion_id()
        if completion_id is not None:
            register(completion_id)
            if receipts.enabled:
                body.set_result(b''.join(wire.chunks) if wire else response.content)
        return result

    if decrypt_response is not None:
        response = await decrypt_response(response)
    return httpx.Response(
        response.status_code,
        headers=transformed_body_headers(response.headers)
        if streaming
        else _decoded_headers(response.headers),
        stream=_CapturedResponseStream(
            response,
            body,
            register,
            protocol=endpoint.path if streaming else None,
            wire=wire,
            capture=receipts.enabled,
        ),
        extensions=response.extensions,
        request=request,
    )


class _WireStream(httpx.AsyncByteStream):
    """Retain the signed representation while the E2EE reader decrypts it."""

    def __init__(self, response: httpx.Response):
        self.response = response
        self.chunks: list[bytes] = []

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self.response.aiter_bytes():
            self.chunks.append(chunk)
            yield chunk

    async def aclose(self) -> None:
        await self.response.aclose()


class _CapturedResponseStream(httpx.AsyncByteStream):
    """Expose the terminal event after capturing the complete signed response."""

    def __init__(
        self,
        response: httpx.Response,
        response_body: asyncio.Future[bytes],
        register: Callable[[str], None],
        *,
        protocol: str | None,
        wire: _WireStream | None,
        capture: bool,
    ) -> None:
        self._response = response
        self._response_body = response_body
        self._register = register
        self._protocol = protocol
        # Plain JSON needs the whole body to read its ID, even without a receipt.
        self._capture_plaintext = wire is None and (protocol is None or capture)
        self._chunks = [] if wire is None else wire.chunks
        self._id: str | None = None

    async def __aiter__(self) -> AsyncIterator[bytes]:
        terminal = None
        pending = b''
        first = True
        try:
            async for chunk in self._response.aiter_bytes():
                if self._capture_plaintext:
                    self._chunks.append(chunk)
                if self._protocol is None:
                    yield chunk
                    continue
                if terminal is not None:
                    continue
                data = pending + chunk
                end = 0
                for start, _, end in sse_record_ranges(data):
                    raw = data[start:end]
                    if self._observe(raw, first=first, complete=True):
                        terminal = raw
                        break
                    first = False
                    yield raw
                    if self._response_body.done():
                        self._response_body.result()
                pending = b'' if terminal is not None else data[end:]
            if pending:
                # Resolve a final CR as a line ending at EOF.
                complete = any(sse_record_ranges(pending, eof=True))
                if self._observe(pending, first=first, complete=complete):
                    terminal = pending
                else:
                    yield pending
            self._finish(terminal)
            if terminal is not None:
                yield terminal
        except BaseException as error:
            self._fail(error)
            raise
        finally:
            await self._response.aclose()

    def _finish(self, terminal: bytes | None) -> None:
        if self._response_body.done():
            self._response_body.result()
        body = b''.join(self._chunks)
        if self._protocol is None:
            self._register(json_completion_id(body))
        elif self._id is None or (self._protocol == 'messages' and terminal is None):
            raise invalid_completion_id()
        self._response_body.set_result(body)
        self._chunks.clear()

    def _observe(self, raw: bytes, *, first: bool, complete: bool) -> bool:
        assert self._protocol is not None
        event = observe_receipt_event(
            self._protocol, raw, self._id, first=first, complete=complete
        )
        if event.provider_error:
            # Preserve the native SDK error while rejecting the receipt.
            self._fail(invalid_completion_id())
            return False
        if event.id is not None and self._id is None:
            self._register(event.id)
            self._id = event.id
        if event.terminal and self._id is None:
            raise invalid_completion_id()
        return event.terminal

    def _fail(self, cause: BaseException) -> None:
        if not self._response_body.done():
            self._response_body.set_exception(
                cause
                if isinstance(cause, (ApiError, VerificationError))
                else api_failure(
                    'api.transport_failed',
                    {'resource': 'completion', 'reason': 'response_body'},
                    retryable=True,
                    cause=cause,
                )
            )
            self._chunks.clear()

    async def aclose(self) -> None:
        if not self._response_body.done():
            self._fail(RuntimeError('Response body was closed before completion'))
        await self._response.aclose()


def _decoded_headers(headers: httpx.Headers) -> httpx.Headers:
    result = httpx.Headers(headers)
    result.pop('content-encoding', None)
    result.pop('content-length', None)
    return result
