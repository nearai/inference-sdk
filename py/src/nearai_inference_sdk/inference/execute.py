"""Shared transport for the official SDKs and raw HTTP requests."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import replace
from typing import TypedDict, Unpack, overload

import anthropic as ant
import httpx
import httpx2
import openai
import typesafe_sdk as typesafe
from pydantic import BaseModel

from ..cloud_api.inference.anthropic import create_anthropic_client
from ..cloud_api.inference.openai import create_openai_client
from ..cloud_api.inference.typesafe import create_decision
from ..receipts.capture import receive
from ..receipts.records import Receipts
from ..session.deployment import Sessions
from ..transport.retry import (
    dispatch,
    read_rejection_body,
    retry_inference,
)
from ..types.attestation_common import is_pq
from ..types.systemone import SystemOneDecision
from ..utils.errors import api_failure
from ..utils.json import parse_json
from .endpoints import SYSTEM_ONE, create_router
from .options import ClientOptions
from .protocol import Operation, Reply, StandaloneRoute
from .request import parse_json_request
from .systemone import send_system_one


class _SystemOneOptions(TypedDict, total=False):
    retry: typesafe.RetryPolicy | None
    assets: Mapping[str, typesafe.Asset] | None
    timeout: float | httpx2.Timeout | None
    extra_headers: Mapping[str, str] | None
    extra_body: Mapping[str, typesafe.JSONValue | None] | None


class _InferenceTransport(httpx.AsyncBaseTransport):
    def __init__(self, client: Inference) -> None:
        self._client = client

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self._client.send(request)


async def _key_rejected(response: httpx.Response, *, pq: bool) -> bool:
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
    if pq:
        return error.get('code') == (
            'stale_model_key'
            if response.status_code == 409
            else 'ephemeral_replica_unavailable'
        )
    return error.get('code') in (
        'stale_model_key',
        'ephemeral_replica_unavailable',
    )


class Inference:
    def __init__(
        self,
        connection: Sessions[ClientOptions] | StandaloneRoute,
        receipts: Receipts,
        *,
        max_retries: int | None = None,
    ):
        self.connection = connection
        self.receipts = receipts
        options = connection.options
        self.base_url = options.base_url
        self._headers = httpx.Headers(options.headers)
        self._api_key = options.api_key
        self._e2ee = options.e2ee
        self._ohttp = isinstance(connection, Sessions) and connection.options.ohttp
        self.max_retries = options.max_retries if max_retries is None else max_retries
        self._pq = is_pq(options.signing_algo)
        self._route = create_router(self.base_url, pq=self._pq)
        self._openai: openai.AsyncOpenAI | None = None
        self._anthropic: ant.AsyncAnthropic | None = None

    @property
    def openai_client(self) -> openai.AsyncOpenAI:
        if self._openai is None:
            self._openai = create_openai_client(self)
        return self._openai

    @property
    def anthropic_client(self) -> ant.AsyncAnthropic:
        if self._anthropic is None:
            self._anthropic = create_anthropic_client(self)
        return self._anthropic

    def http_client(self):
        return httpx.AsyncClient(transport=_InferenceTransport(self))

    async def aclose(self) -> None:
        if self._anthropic is not None:
            await self._anthropic.close()
        if self._openai is not None:
            await self._openai.close()
        await self.receipts.aclose()
        await self.connection.aclose()

    async def send(
        self, request: httpx.Request, *, provider: bool = False
    ) -> httpx.Response:
        endpoint = self._route(request)
        if endpoint is SYSTEM_ONE:
            return await send_system_one(self, request)
        generation = self.receipts.generation
        operation = await parse_json_request(
            request,
            self._request_headers(request.headers),
            endpoint,
            self.connection.options,
        )
        reply = await self.exchange(operation)
        if not reply.response.is_success:
            return reply.response
        return await receive(
            reply,
            endpoint,
            self.receipts,
            generation,
            expected_stream=operation.stream if provider else None,
            pq=self._pq,
        )

    async def exchange(
        self, operation: Operation, max_retries: int | None = None
    ) -> Reply:
        async def send_once() -> Reply:
            route = self.connection
            if isinstance(route, Sessions):
                route = await route.for_request(
                    operation.model, pin_model_key=operation.pin_model_key
                )
            wire, encrypted = operation.prepare(route)
            response = await dispatch(route.http_client, wire, operation.resource)
            reply = Reply(response, route, wire, encrypted)
            if (
                route.ephemeral
                and (self._pq or isinstance(self.connection, Sessions))
                and await _key_rejected(response, pq=self._pq)
            ):
                if isinstance(self.connection, Sessions):
                    self.connection.reject_key(operation.model, route)
                if self._pq:
                    return replace(reply, replay=False)
            return reply

        return await retry_inference(
            self.max_retries if max_retries is None else max_retries, send_once
        )

    def _request_headers(self, request_headers: Mapping[str, str]) -> httpx.Headers:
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

    @overload
    async def system_one(
        self,
        state: typesafe.Content,
        questions: Mapping[str, typesafe.Question],
        *,
        model: str,
        response_model: None = None,
        **options: Unpack[_SystemOneOptions],
    ) -> SystemOneDecision: ...

    @overload
    async def system_one[Result: BaseModel](
        self,
        state: typesafe.Content,
        questions: Mapping[str, typesafe.Question],
        *,
        model: str,
        response_model: type[Result],
        **options: Unpack[_SystemOneOptions],
    ) -> Result: ...

    async def system_one(
        self,
        state: typesafe.Content,
        questions: Mapping[str, typesafe.Question],
        *,
        model: str,
        response_model: type[BaseModel] | None = None,
        **options,
    ) -> BaseModel:
        """Return a TypeSafe decision. Verify its decision_id with verify_response().

        For a custom response_model that exposes the receipt ID, subclass SystemOneDecision.
        """
        return await create_decision(
            self,
            state,
            questions,
            model=model,
            response_model=response_model,
            **options,
        )
