"""Shared transport for the official SDKs and raw HTTP requests."""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import replace

import httpx

from ..response.capture import receive
from ..transport.retry import (
    RetrySend,
    dispatch,
    read_rejection_body,
    retry_inference,
)
from ..types.attestation_common import is_pq
from ..utils.errors import api_failure
from ..utils.json import parse_json
from .options import RequestOptions
from .plan import SYSTEM_ONE, create_router
from .protocol import Operation, Reply, SelectTarget, StartRequest, Target
from .request import parse_json_request
from .systemone import send_system_one


class _InferenceTransport(httpx.AsyncBaseTransport):
    def __init__(self, client: Inference) -> None:
        self._client = client

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self._client.send(request)


async def _key_rejected(response: httpx.Response) -> bool:
    if response.status_code not in (409, 429, 503):
        return False
    body = await read_rejection_body(response)
    try:
        data = parse_json(body)
    except ValueError:
        return False
    error = data.get('error') if isinstance(data, dict) else None
    if not isinstance(error, dict):
        return False
    expected = (
        'stale_model_key'
        if response.status_code == 409
        else 'ephemeral_replica_unavailable'
    )
    return error.get('code') == expected


class Inference:
    def __init__(
        self,
        options: RequestOptions,
        start_request: StartRequest,
        *,
        max_retries: int | None = None,
    ):
        self.options = options
        self.start_request = start_request
        self.base_url = options.base_url
        self._headers = httpx.Headers(options.headers)
        self._api_key = options.api_key
        self._e2ee = options.e2ee
        self.max_retries = options.max_retries if max_retries is None else max_retries
        self._pq = is_pq(options.signing_algo)
        self._route = create_router(options)

    def http_client(self):
        return httpx.AsyncClient(transport=_InferenceTransport(self))

    def provider_request(self) -> Callable[[httpx.Request], Awaitable[httpx.Response]]:
        """Each provider call keeps one receipt destination across native retries."""
        select = self.start_request()
        failure: Exception | None = None

        async def send(request: httpx.Request) -> httpx.Response:
            nonlocal failure
            if failure is not None:
                raise failure
            try:
                return await self.send(request, provider_target=select)
            except RetrySend:
                raise
            except Exception as error:
                # The provider treats local failures as connection errors. Never
                # submit the same prompt again after a failed local check.
                failure = error
                raise

        return send

    async def send(
        self, request: httpx.Request, *, provider_target: SelectTarget | None = None
    ) -> httpx.Response:
        plan = self._route(request)
        if plan.path == SYSTEM_ONE:
            return await send_system_one(self, request)
        provider = provider_target is not None
        select = provider_target or self.start_request()
        operation = await parse_json_request(
            request,
            self._request_headers(request.headers, provider=provider),
            plan,
            self.options,
        )
        reply = await self.exchange(operation, select, provider=provider)
        if not reply.response.is_success:
            return reply.response
        return await receive(
            reply,
            plan,
            expected_stream=operation.stream if provider else None,
            pq=self._pq,
        )

    async def exchange(
        self, operation: Operation, select: SelectTarget, *, provider: bool = False
    ) -> Reply:
        async def send_once() -> Reply:
            target = await select(operation.model, operation.plan)
            return await self._send_attempt(operation, target)

        if provider:
            reply = await send_once()
            if not reply.replay:
                reply.response.headers['x-should-retry'] = 'false'
            return reply
        return await retry_inference(self.max_retries, send_once)

    async def _send_attempt(self, operation: Operation, target: Target) -> Reply:
        wire, encrypted = operation.prepare(target)
        response = await dispatch(target.http_client, wire, operation.resource)
        reply = Reply(response, target, wire, encrypted)
        if target.model_key is None or not (target.retire_key or self._pq):
            return reply
        if not await _key_rejected(response):
            return reply
        if target.retire_key:
            target.retire_key()
        return replace(reply, replay=False) if self._pq else reply

    def _request_headers(
        self, request_headers: Mapping[str, str], *, provider: bool = False
    ) -> httpx.Headers:
        headers = httpx.Headers(self._headers)
        try:
            headers.update(request_headers)
        except UnicodeError:
            raise api_failure(
                'api.invalid_input',
                {'field': 'headers', 'reason': 'invalid_header_value'},
            ) from None
        # Use the same configured authorization for Chat and signatures,
        # including when an external OpenAI client supplies its own API key.
        if 'authorization' in self._headers:
            headers['authorization'] = self._headers['authorization']
        else:
            headers.pop('authorization', None)
        if self._api_key is not None:
            headers.pop('api-key', None)
        if provider:
            for name in ('api-key', 'x-api-key'):
                if name in self._headers:
                    headers[name] = self._headers[name]
                else:
                    headers.pop(name, None)
        if self._pq and self._e2ee:
            # Forward credentials only from the configured Gateway connection.
            for name in (
                'api-key',
                'x-api-key',
                'proxy-authorization',
                'cookie',
                'host',
            ):
                headers.pop(name, None)
                if name in self._headers:
                    headers[name] = self._headers[name]
        # HTTPX stores headers without checking the syntax sent on the wire.
        for name, value in headers.raw:
            if (
                not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name)
                or re.search(rb'[\x00-\x08\x0a-\x1f\x7f]', value)
                or value != value.strip(b' \t')
            ):
                raise api_failure(
                    'api.invalid_input',
                    {'field': 'headers', 'reason': 'invalid_header_value'},
                )
        return headers
