"""HTTPX-compatible HTTPS transport pinned to supplied SPKI fingerprints."""

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

import httpx
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ..utils.common import require_byte_length
from ..utils.errors import VerificationError, verification_failure


def create_pinned_tls_client(
    spki_fingerprint: str | Sequence[str],
) -> httpx.AsyncClient:
    """Create an HTTP client with HTTPS connections pinned to the supplied SPKIs.

    Normal certificate-chain and hostname verification remain enabled. Use the
    returned client as an async context manager, or call ``await client.aclose()``
    when finished. It can also be passed to OpenAI's ``AsyncOpenAI(http_client=)``.
    Pinning checks peer identity; attestation verification establishes trust in it.
    """

    return httpx.AsyncClient(transport=pinned_transport(spki_fingerprint), timeout=None)


def pinned_transport(spki_fingerprint: str | Sequence[str]) -> httpx.AsyncBaseTransport:
    fingerprints = (
        (spki_fingerprint,) if isinstance(spki_fingerprint, str) else spki_fingerprint
    )
    if not fingerprints:
        raise verification_failure('binding.spki_fingerprint_required')
    expected = frozenset(
        require_byte_length(value, 32, 'spki_fingerprint') for value in fingerprints
    )
    return _PinnedTlsTransport(expected)


class _PinnedTlsTransport(httpx.AsyncHTTPTransport):
    def __init__(self, expected_spki_fingerprint: frozenset[bytes]) -> None:
        super().__init__()
        self._expected_spki_fingerprint = expected_spki_fingerprint

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.scheme != 'https':
            raise ValueError('Pinned TLS requests require an HTTPS URL')
        previous_trace = request.extensions.get('trace')

        async def trace(event: str, info: dict[str, Any]) -> None:
            if event == 'connection.start_tls.complete':
                stream = info['return_value']
                try:
                    # This awaited httpcore event follows certificate/hostname
                    # validation but precedes all HTTP writes. The pool belongs
                    # to this pin set, so reused connections are already checked.
                    ssl_object = stream.get_extra_info('ssl_object')
                    certificate = x509.load_der_x509_certificate(
                        ssl_object.getpeercert(binary_form=True)
                    )
                    spki = certificate.public_key().public_bytes(
                        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
                    )
                    if (
                        hashlib.sha256(spki).digest()
                        not in self._expected_spki_fingerprint
                    ):
                        raise verification_failure('binding.spki_fingerprint_mismatch')
                    if previous_trace is not None:
                        await previous_trace(event, info)
                except BaseException:
                    await stream.aclose()
                    raise
            elif previous_trace is not None:
                await previous_trace(event, info)

        request.extensions['trace'] = trace
        try:
            return await super().handle_async_request(request)
        finally:
            if previous_trace is None:
                request.extensions.pop('trace', None)
            else:
                request.extensions['trace'] = previous_trace


def open_gateway(fingerprint: str | None) -> httpx.AsyncClient:
    transport = pinned_transport(fingerprint) if fingerprint is not None else None
    return httpx.AsyncClient(transport=transport, timeout=None)


class GatewayConnections:
    """Keep the latest TLS pool warm and let older streams drain before closing."""

    def __init__(self, invalidate_pin: Callable[[str], None]):
        self.invalidate_pin = invalidate_pin
        self.unpinned: httpx.AsyncClient | None = None
        self.connections: dict[str, _Connection] = {}
        self.current_pin: str | None = None
        self.closed = False

    async def connect(self, pin: str | None) -> httpx.AsyncClient:
        if pin is None:
            if self.unpinned is None:
                self.unpinned = open_gateway(None)
            return self.unpinned
        previous, self.current_pin = self.current_pin, pin
        if previous is not None:
            await self.retire(previous)
        return httpx.AsyncClient(transport=_GatewayTransport(self, pin), timeout=None)

    async def retire(self, pin: str):
        connection = self.connections.get(pin)
        if pin != self.current_pin and connection and not connection.active:
            del self.connections[pin]
            await connection.transport.aclose()

    async def aclose(self):
        self.closed = True
        if self.unpinned is not None:
            await self.unpinned.aclose()
        await asyncio.gather(*(c.transport.aclose() for c in self.connections.values()))
        self.connections.clear()


@dataclass
class _Connection:
    transport: httpx.AsyncBaseTransport
    active: int = 0


class _GatewayTransport(httpx.AsyncBaseTransport):
    """A cached session or receipt keeps its pin even after its pool retires."""

    def __init__(self, owner: GatewayConnections, pin: str):
        self.owner = owner
        self.pin = pin

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if self.owner.closed:
            raise RuntimeError('InferenceClient is closed')
        connections = self.owner.connections
        if self.pin not in connections:
            connections[self.pin] = _Connection(pinned_transport(self.pin))
        connection = connections[self.pin]
        connection.active += 1
        try:
            response = await connection.transport.handle_async_request(request)
        except BaseException as error:
            if (
                isinstance(error, VerificationError)
                and error.failure.code == 'binding.spki_fingerprint_mismatch'
            ):
                self.owner.invalidate_pin(self.pin)
            await self.release()
            raise
        if response.is_closed:
            await self.release()
        else:
            response.stream = _GatewayStream(response.stream, self)
        return response

    async def release(self):
        if self.pin in self.owner.connections:
            self.owner.connections[self.pin].active -= 1
            await self.owner.retire(self.pin)


class _GatewayStream(httpx.AsyncByteStream):
    def __init__(self, stream: httpx.AsyncByteStream, transport: _GatewayTransport):
        self.stream = stream
        self.transport = transport

    def __aiter__(self):
        return self.stream.__aiter__()

    async def aclose(self):
        try:
            await self.stream.aclose()
        finally:
            await self.transport.release()
