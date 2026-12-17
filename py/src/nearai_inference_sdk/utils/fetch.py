"""Minimal asynchronous HTTP transport used by the default adapters."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import aiohttp
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

if TYPE_CHECKING:
    from asyncio import BaseTransport

    from aiohttp.connector import Connection


class ResponseBodyTooLarge(ValueError):
    """A bounded response exceeded the requested byte budget."""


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


async def fetch(
    url: str,
    *,
    method: str = 'GET',
    data: str | bytes | None = None,
    headers: Mapping[str, str] | None = None,
    _capture_peer_spki: bool = False,
    allow_redirects: bool = True,
    max_body_bytes: int | None = None,
    read_error_body: bool = True,
) -> FetchResponse:
    """Send one request, optionally retaining its TLS peer SPKI fingerprint.

    ``_capture_peer_spki`` is used internally for the Gateway-attestation
    request. aiohttp normally releases a fully buffered response's connection
    before callers can inspect its certificate, so the response class captures
    the peer when the response starts.
    """

    response_class = (
        _PeerSpkiCapturingResponse if _capture_peer_spki else aiohttp.ClientResponse
    )
    async with (
        aiohttp.ClientSession(
            response_class=response_class,
        ) as session,
        session.request(
            method, url, data=data, headers=headers, allow_redirects=allow_redirects
        ) as response,
    ):
        if not read_error_body and not 200 <= response.status < 300:
            body = b''
        elif max_body_bytes is None:
            body = await response.read()
        else:
            body = bytearray()
            async for chunk in response.content.iter_chunked(65536):
                if len(chunk) > max_body_bytes - len(body):
                    raise ResponseBodyTooLarge('response exceeds configured byte limit')
                body.extend(chunk)
        return FetchResponse(
            status=response.status,
            body=bytes(body),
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
