"""Minimal asynchronous HTTP transport used by the default adapters."""

from __future__ import annotations

import asyncio
import hashlib
import ssl
from collections.abc import AsyncIterable, Callable, Mapping
from dataclasses import dataclass, field
from functools import cache
from typing import TYPE_CHECKING

import aiohttp
import httpx
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .retry import retry_fetch

if TYPE_CHECKING:
    from asyncio import BaseTransport

    from aiohttp.connector import Connection


class ResponseBodyInterrupted(ConnectionError):
    """Keep the server's retry instructions when the response ends early."""

    def __init__(self, headers: Mapping[str, str]) -> None:
        super().__init__('response body interrupted')
        self.headers = headers


class ResponseBodyTooLarge(ValueError):
    """A bounded response exceeded the requested byte budget."""


async def read_bounded_body(
    chunks: AsyncIterable[bytes], limit: int, headers: Mapping[str, str]
) -> bytes:
    body = bytearray()
    try:
        async for chunk in chunks:
            if len(chunk) > limit - len(body):
                raise ResponseBodyTooLarge('response exceeds configured byte limit')
            body.extend(chunk)
    except (
        aiohttp.ClientConnectionError,
        aiohttp.ClientPayloadError,
        httpx.TransportError,
        TimeoutError,
    ) as error:
        raise ResponseBodyInterrupted(headers) from error
    return bytes(body)


@dataclass(frozen=True, kw_only=True)
class FetchResponse:
    status: int
    body: bytes
    headers: Mapping[str, str] = field(default_factory=dict)
    peer_spki_fingerprint: str | None = None

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    def text(self) -> str:
        return self.body.decode('utf-8')


@cache
def _tls_context() -> ssl.SSLContext:
    """Use the same CA bundle and SSL_CERT_FILE / SSL_CERT_DIR settings as HTTPX."""
    return httpx.create_ssl_context()


async def fetch(
    url: str,
    *,
    method: str = 'GET',
    data: str | bytes | None = None,
    headers: Mapping[str, str] | None = None,
    _capture_peer_spki: bool = False,
    allow_redirects: bool = True,
    max_body_bytes: int | None = None,
    verification: bool = False,
) -> FetchResponse:
    """Send one request, optionally retaining its TLS peer SPKI fingerprint.

    ``_capture_peer_spki`` is used internally for the Gateway-attestation
    request. aiohttp normally releases a fully buffered response's connection
    before callers can inspect its certificate, so the response class captures
    the peer when the response starts.
    """

    # Verification material requests omit cookies and discard error bodies.
    response_class = (
        _PeerSpkiCapturingResponse if _capture_peer_spki else aiohttp.ClientResponse
    )
    async with (
        aiohttp.ClientSession(
            response_class=response_class,
            cookie_jar=aiohttp.DummyCookieJar() if verification else None,
        ) as session,
        session.request(
            method,
            url,
            data=data,
            headers=headers,
            allow_redirects=allow_redirects,
            ssl=_tls_context(),
        ) as response,
    ):
        if verification and not 200 <= response.status < 300:
            body = b''
        elif max_body_bytes is None:
            body = await response.read()
        else:
            body = await read_bounded_body(
                response.content.iter_chunked(65536), max_body_bytes, response.headers
            )
        return FetchResponse(
            status=response.status,
            body=body,
            headers=response.headers,
            peer_spki_fingerprint=(
                response.peer_spki_fingerprint
                if isinstance(response, _PeerSpkiCapturingResponse)
                else None
            ),
        )


class _PeerSpkiCapturingResponse(aiohttp.ClientResponse):
    """Record the peer before aiohttp releases a fully buffered response."""

    peer_spki_fingerprint: str | None = None

    async def start(self, connection: Connection) -> aiohttp.ClientResponse:
        self.peer_spki_fingerprint = _peer_spki_fingerprint(connection.transport)
        return await super().start(connection)


def _peer_spki_fingerprint(transport: BaseTransport | None) -> str | None:
    """Return the SPKI for the TLS transport that made this request."""

    if transport is None:
        return None
    ssl_object = transport.get_extra_info('ssl_object')
    if ssl_object is None:
        return None
    certificate_der = ssl_object.getpeercert(binary_form=True)
    if not isinstance(certificate_der, bytes):
        return None
    certificate = x509.load_der_x509_certificate(certificate_der)
    spki = certificate.public_key().public_bytes(
        Encoding.DER,
        PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(spki).hexdigest()


async def fetch_material(
    url: str,
    *,
    method: str = 'GET',
    data: str | None = None,
    allow_redirects: bool = True,
    deadline: float | None = None,
    rate_limit_delay: float | None = None,
    cached_response: Callable[[], FetchResponse | None] | None = None,
) -> FetchResponse:
    """Bound retries to one verification resource, before decoding its contents."""
    if deadline is None:
        deadline = asyncio.get_running_loop().time() + 30

    async def request() -> FetchResponse:
        if cached_response is not None and (hit := cached_response()) is not None:
            return hit
        return await fetch(
            url,
            method=method,
            data=data,
            headers={'content-type': 'application/json'} if data is not None else None,
            allow_redirects=allow_redirects,
            verification=True,
        )

    async with asyncio.timeout_at(deadline):
        return await retry_fetch(
            2,
            request,
            verification=True,
            deadline=deadline,
            rate_limit_delay=rate_limit_delay,
        )
