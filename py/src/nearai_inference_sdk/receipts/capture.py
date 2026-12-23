"""Capture wire bytes while exposing the provider's decoded stream."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable

import httpx

from ..inference.embeddings import embedding_receipt_id, invalid_embedding_response
from ..inference.protocol import parse_json
from ..schemas import CompletionResponseIdSchema
from ..session.gateway import Session
from ..transport.headers import (
    is_json_response,
    is_server_sent_event_response,
    transformed_body_headers,
)
from ..types.e2ee import PreparedE2eeChatRequest
from ..utils.errors import ApiError, VerificationError, api_failure
from ..utils.sse import split_sse_lines, sse_fields, sse_record_ranges
from .records import Receipts, observe_receipt_exception


async def receive(
    response: httpx.Response,
    prepared: PreparedE2eeChatRequest | None,
    request: httpx.Request,
    session: Session,
    endpoint: str,
    receipts: Receipts,
    generation: int,
) -> httpx.Response:
    streaming = is_server_sent_event_response(response)
    if endpoint == 'embeddings' and not is_json_response(response):
        await response.aclose()
        raise invalid_embedding_response()
    body: asyncio.Future[bytes] = asyncio.get_running_loop().create_future()
    body.add_done_callback(observe_receipt_exception)
    request_body = await request.aread() if receipts.enabled else b''

    def register(completion_id: str) -> None:
        receipts.register(
            completion_id,
            request_body,
            body,
            session,
            generation=generation,
            gateway_only=endpoint in ('responses', 'messages'),
        )

    if not streaming and (prepared is not None or endpoint == 'embeddings'):
        result = await prepared.decrypt_response(response) if prepared else response
        data = await result.aread()
        completion_id = (
            embedding_receipt_id(data)
            if endpoint == 'embeddings'
            else _json_completion_id(data)
        )
        if completion_id is not None:
            register(completion_id)
            body.set_result(response.content)
        return result

    wire = None
    if prepared is not None:
        if receipts.enabled:
            wire = _WireStream(response)
            response = httpx.Response(
                response.status_code,
                headers=_decoded_headers(response.headers),
                stream=wire,
                extensions=response.extensions,
                request=request,
            )
        response = await prepared.decrypt_response(response)
    return httpx.Response(
        response.status_code,
        headers=transformed_body_headers(response.headers)
        if streaming
        else _decoded_headers(response.headers),
        stream=_CapturedResponseStream(
            response,
            body,
            register,
            protocol=endpoint if streaming else None,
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
            self._register(_json_completion_id(body))
        elif self._id is None or (self._protocol == 'messages' and terminal is None):
            raise _invalid_completion_id()
        self._response_body.set_result(body)
        self._chunks.clear()

    def _observe(self, raw: bytes, *, first: bool, complete: bool) -> bool:
        messages = self._protocol == 'messages'
        try:
            text = raw.decode('utf-8-sig' if first else 'utf-8')
            if messages and not complete:
                raise ValueError
            name, fields = sse_fields(split_sse_lines(text))
            data = '\n'.join(fields)
            if name != 'error':
                if not data:
                    return False
                if data == '[DONE]' and not messages:
                    if self._id is None:
                        raise _invalid_completion_id()
                    return True
            event = parse_json(data)
            if not isinstance(event, dict):
                raise _invalid_completion_id()
            kind = event.get('type')
            if (
                name == 'error'
                or kind == 'error'
                or (not messages and 'error' in event)
            ):
                # Preserve the native SDK error while rejecting the receipt.
                self._fail(_invalid_completion_id())
                return False
            current_id, terminal = self._track(event, name, kind)
        except ValueError as error:
            raise _invalid_completion_id(error) from error
        if current_id is not None and self._id is None:
            self._register(current_id)
            self._id = current_id
        return terminal

    def _track(
        self, event: dict, name: str | None, kind: object
    ) -> tuple[str | None, bool]:
        """Only a response or message ID can identify the signed exchange."""
        terminal = False
        if self._protocol == 'messages':
            if (
                not isinstance(kind, str)
                or not kind
                or (name is not None and name != kind)
            ):
                raise ValueError
            if kind == 'message_stop':
                if self._id is None:
                    raise _invalid_completion_id()
                return None, True
            if kind != 'message_start':
                return None, False
            if self._id is not None:
                raise ValueError
            value = event.get('message')
        elif self._protocol == 'responses':
            terminal = kind in (
                'response.completed',
                'response.incomplete',
                'response.failed',
            )
            if not terminal and 'response' not in event:
                return None, False
            value = event.get('response')
        else:
            if 'id' not in event:
                return None, False
            value = event

        current_id = CompletionResponseIdSchema.model_validate(value).id
        if self._id is not None and current_id != self._id:
            raise ValueError
        return current_id, terminal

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


def _json_completion_id(body: bytes) -> str:
    try:
        return CompletionResponseIdSchema.model_validate(parse_json(body)).id
    except ValueError:
        raise _invalid_completion_id() from None


def _invalid_completion_id(cause: BaseException | None = None) -> ApiError:
    return api_failure(
        'api.invalid_response',
        {
            'path': 'completion response ID or SSE lifecycle',
            'expected': 'a non-empty ID and a complete valid stream',
            'actual': 'missing or invalid',
        },
        cause=cause,
    )


def _decoded_headers(headers: httpx.Headers) -> httpx.Headers:
    result = httpx.Headers(headers)
    result.pop('content-encoding', None)
    result.pop('content-length', None)
    return result
