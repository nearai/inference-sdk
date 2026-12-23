"""Shared transport for the official SDKs and raw HTTP requests."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, TypedDict, Unpack, overload

import anthropic as ant
import httpx
import httpx2
import openai
import typesafe_sdk as typesafe
from pydantic import BaseModel

from ..cloud_api.inference.anthropic import create_anthropic_client
from ..cloud_api.inference.openai import create_openai_client
from ..cloud_api.inference.typesafe import native_system_one_client
from ..receipts.capture import receive
from ..receipts.records import Receipts
from ..session.gateway import Session
from ..session.preflight import Sessions
from ..transport.headers import remove_e2ee_headers
from ..transport.retry import (
    dispatch,
    read_rejection_body,
    retry_inference,
    validate_retries,
)
from ..types.cloud_api import NO_ALIASING_HEADER
from ..types.e2ee import PreparedE2eeChatRequest
from ..types.systemone import SystemOneDecision
from ..utils.errors import api_failure, verification_failure
from .e2ee_request import prepare_decoded_request
from .embeddings import validate_embedding_request
from .protocol import parse_json
from .request import decode_inference_request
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


_ENDPOINTS = ('chat/completions', 'embeddings', 'responses', 'messages', 'systemone')


async def _key_rejected(response: httpx.Response) -> bool:
    if response.status_code not in (409, 429, 503):
        return False
    body = await read_rejection_body(response)
    try:
        data = parse_json(body)
    except ValueError:
        return False
    error = data.get('error') if isinstance(data, dict) else None
    return isinstance(error, dict) and error.get('code') in (
        'stale_model_key',
        'ephemeral_replica_unavailable',
    )


class Inference:
    def __init__(
        self, sessions: Sessions, receipts: Receipts, *, max_retries: int | None = None
    ):
        self.sessions = sessions
        self.receipts = receipts
        options = sessions.options
        self.base_url = options.base_url
        self._headers = httpx.Headers(options.headers)
        self._api_key = options.api_key
        self._e2ee = options.e2ee
        self._ohttp = options.ohttp
        self.max_retries = options.max_retries if max_retries is None else max_retries
        self._endpoints = {
            httpx.URL(self.base_url).join(path): path for path in _ENDPOINTS
        }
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
        await self.sessions.aclose()

    async def send(self, request: httpx.Request) -> httpx.Response:
        endpoint = self._endpoints.get(request.url.copy_with(query=None))
        if request.method != 'POST' or endpoint is None:
            raise api_failure(
                'api.invalid_input',
                {
                    'field': 'request',
                    'reason': 'unsupported_value',
                    'expected': 'a POST to a supported inference creation endpoint',
                },
            )
        if endpoint == 'systemone':
            return await send_system_one(self, request)
        if endpoint in ('messages', 'responses') and self._e2ee:
            raise api_failure(
                'api.invalid_input',
                {
                    'field': 'e2ee',
                    'reason': 'unsupported_value',
                    'expected': 'field-level E2EE disabled for Responses and Messages',
                },
            )
        generation = self.receipts.generation
        return await retry_inference(
            self.max_retries,
            lambda: self._send_completion(request, endpoint, generation),
        )

    async def _send_completion(
        self, request: httpx.Request, endpoint: str, generation: int
    ) -> httpx.Response:
        # V3 transforms parsed fields in place. Each attempt reads the same buffered plaintext.
        parsed = await decode_inference_request(request)
        if endpoint == 'embeddings':
            options = self.sessions.options
            validate_embedding_request(
                parsed,
                e2ee_version=options.e2ee_version if self._e2ee else None,
                key_mode=options.model_key_mode,
            )
        wire = self._completion_request(request, endpoint)
        session = await self.sessions.for_request(parsed['model'])
        prepared = self._prepare_completion(wire, endpoint, parsed, session)
        if prepared is not None:
            wire = prepared.request
        response = await dispatch(session.http_client, wire, 'completion')
        if not response.is_success:
            if session.ephemeral and await _key_rejected(response):
                self.sessions.reject_key(parsed['model'], session)
            return response
        return await receive(
            response, prepared, wire, session, endpoint, self.receipts, generation
        )

    def _completion_request(
        self, request: httpx.Request, endpoint: str
    ) -> httpx.Request:
        headers = self._request_headers(request.headers)
        if endpoint == 'messages':
            headers.pop('x-api-key', None)
            if 'x-api-key' in self._headers:
                headers['x-api-key'] = self._headers['x-api-key']
            headers.setdefault('anthropic-version', '2023-06-01')
        headers.pop('transfer-encoding', None)
        headers.pop('trailer', None)
        return httpx.Request(
            request.method,
            request.url,
            headers=headers,
            content=request.content,
            extensions=request.extensions,
        )

    def _prepare_completion(
        self,
        wire: httpx.Request,
        endpoint: str,
        parsed: dict[str, Any],
        session: Session,
    ) -> PreparedE2eeChatRequest | None:
        if self._e2ee:
            if session.model_key is None:
                raise verification_failure('policy.model_attestation_required')
            options = self.sessions.options
            return prepare_decoded_request(
                wire,
                session.model_key,
                parsed,
                options.e2ee_version,
                endpoint_path='/v1/embeddings'
                if endpoint == 'embeddings'
                else '/v1/chat/completions',
                key_mode=options.model_key_mode,
            )
        remove_e2ee_headers(wire.headers)
        wire.headers[NO_ALIASING_HEADER] = 'true'
        if session.model_key is not None and endpoint != 'messages':
            wire.headers['x-model-pub-key'] = session.model_key.public_key
        return None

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
        retry = options.pop('retry', None)
        max_retries = validate_retries(retry.max_retries) if retry is not None else None
        async with native_system_one_client(self, max_retries) as client:
            return await client.system_one(
                state,
                questions,
                model=model,
                response_model=SystemOneDecision
                if response_model in (None, typesafe.SystemOneResponse)
                else response_model,
                **options,
            )
