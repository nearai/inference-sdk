"""HTTPX2 types over the shared verified HTTPX request pipeline."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import contextmanager

import httpx
import httpx2

from ..transport.retry import RetrySend
from ..utils.errors import ApiError

type _Send = Callable[[httpx.Request], Awaitable[httpx.Response]]

_REQUEST_ERRORS: dict[type[httpx.RequestError], type[httpx2.RequestError]] = {
    httpx.TransportError: httpx2.TransportError,
    httpx.TimeoutException: httpx2.TimeoutException,
    httpx.ConnectTimeout: httpx2.ConnectTimeout,
    httpx.ReadTimeout: httpx2.ReadTimeout,
    httpx.WriteTimeout: httpx2.WriteTimeout,
    httpx.PoolTimeout: httpx2.PoolTimeout,
    httpx.NetworkError: httpx2.NetworkError,
    httpx.ConnectError: httpx2.ConnectError,
    httpx.ReadError: httpx2.ReadError,
    httpx.WriteError: httpx2.WriteError,
    httpx.CloseError: httpx2.CloseError,
    httpx.ProtocolError: httpx2.ProtocolError,
    httpx.LocalProtocolError: httpx2.LocalProtocolError,
    httpx.RemoteProtocolError: httpx2.RemoteProtocolError,
    httpx.ProxyError: httpx2.ProxyError,
    httpx.UnsupportedProtocol: httpx2.UnsupportedProtocol,
    httpx.DecodingError: httpx2.DecodingError,
    httpx.TooManyRedirects: httpx2.TooManyRedirects,
}


@contextmanager
def _httpx2_errors(request: httpx2.Request) -> Iterator[None]:
    try:
        yield
    except RetrySend as retry:
        # The official clients classify network failures by the transport's
        # exception type. Keep the SDK failure available via get_sdk_error().
        failure = retry.error
        cause = failure.cause if isinstance(failure, ApiError) else failure
        error_type = _REQUEST_ERRORS.get(type(cause), httpx2.TransportError)
        raise error_type(str(failure), request=request) from failure
    except httpx.RequestError as error:
        error_type = _REQUEST_ERRORS.get(type(error), httpx2.RequestError)
        raise error_type(str(error), request=request) from error


class _RequestStream(httpx.AsyncByteStream):
    def __init__(self, stream: httpx2.AsyncByteStream) -> None:
        self._stream = stream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self._stream:
            yield chunk

    async def aclose(self) -> None:
        await self._stream.aclose()


class _ResponseStream(httpx2.AsyncByteStream):
    def __init__(self, response: httpx.Response, request: httpx2.Request) -> None:
        self._response = response
        self._request = request

    async def __aiter__(self) -> AsyncIterator[bytes]:
        try:
            with _httpx2_errors(self._request):
                async for chunk in self._response.aiter_raw():
                    yield chunk
        finally:
            await self.aclose()

    async def aclose(self) -> None:
        with _httpx2_errors(self._request):
            await self._response.aclose()


class _InferenceTransport(httpx2.AsyncBaseTransport):
    def __init__(self, send: _Send, endpoint: httpx.URL | None) -> None:
        self._send = send
        self._endpoint = endpoint

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        if self._endpoint is not None:
            request.url = httpx2.URL(str(self._endpoint))
        native = httpx.Request(
            request.method,
            str(request.url),
            headers=request.headers.raw,
            stream=_RequestStream(request.stream),
            extensions=dict(request.extensions),
        )
        with _httpx2_errors(request):
            response = await self._send(native)
            headers = response.headers.raw
            try:
                if response.is_stream_consumed:
                    # Buffered HTTPX content has already been decoded.
                    headers = [
                        (name, value)
                        for name, value in headers
                        if name.lower() not in (b'content-encoding', b'content-length')
                    ]
                    return httpx2.Response(
                        response.status_code,
                        headers=headers,
                        content=response.content,
                        extensions=dict(response.extensions),
                        request=request,
                    )
                return httpx2.Response(
                    response.status_code,
                    headers=headers,
                    stream=_ResponseStream(response, request),
                    extensions=dict(response.extensions),
                    request=request,
                )
            except BaseException:
                await response.aclose()
                raise
            finally:
                if response.is_stream_consumed:
                    await response.aclose()


def _create_httpx2_client(
    send: _Send, *, endpoint: httpx.URL | None = None
) -> httpx2.AsyncClient:
    return httpx2.AsyncClient(transport=_InferenceTransport(send, endpoint))
