"""Verified Chat Completions and an HTTP client usable by AsyncOpenAI."""

from __future__ import annotations

import asyncio
import math
import random
import re
import traceback
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from contextvars import ContextVar
from copy import deepcopy
from dataclasses import dataclass, replace
from functools import wraps
from time import monotonic, time
from typing import TYPE_CHECKING, Any, Literal, Self, TypedDict, Unpack, cast, overload

import anthropic as ant
import httpx
import httpx2
import openai
import typesafe_sdk as typesafe
from pydantic import BaseModel, ValidationError
from typing_extensions import deprecated

from ..integrations.httpx2 import _create_httpx2_client
from ..schemas import CompletionResponseIdSchema
from ..types.attestation_common import SigningAlgo
from ..types.chat import CompletionSignature
from ..types.cloud_api import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    NO_ALIASING_HEADER,
    FetchedGatewayAttestation,
)
from ..types.e2ee import E2eeModelKey, E2eeVersion
from ..types.inference_client import (
    AttestationVerificationResult,
    Base64EmbeddingResponse,
    CreateEmbeddingResponse,
    DeploymentPolicy,
    EmbeddingCreate,
    GatewayVerificationOptions,
    ImagesResponse,
    ModelVerificationOptions,
    VerifiedCompletionResult,
    VerifiedGatewayCompletionResult,
    VerifiedModelCompletionResult,
    _GoldenAttestationVerificationResult,
)
from ..types.systemone import SystemOneDecision
from ..types.verification import (
    MeasuredDeployment,
    ModelAttestationVerifiers,
    VerifiedGatewayAttestation,
    VerifiedModelAttestation,
)
from ..utils.common import gather_cancel_on_error, maybe_await
from ..utils.errors import (
    ApiError,
    VerificationError,
    api_failure,
    verification_failure,
)
from ..utils.sse import (
    get_sse_event,
    get_sse_record_data,
    parse_sse_json,
    take_complete_sse_records,
)
from .attestation_gateway import verify_gateway_attestation
from .attestation_model import verify_model_attestation
from .chat import verify_gateway_response, verify_model_response
from .cloud_api import (
    AttestationClient,
    _validate_base_url,
    find_model_attestations_for_signature,
    supports_near_model_attestation,
)
from .e2ee_request import (
    decode_chat_request,
    is_json_response,
    is_server_sent_event_response,
    prepare_decoded_request,
    reject_json_constant,
    remove_e2ee_headers,
    transformed_body_headers,
)
from .embeddings import embedding_receipt_id, invalid_embedding_response
from .golden_measurements import GoldenMeasurementsVerifier, run_golden_preflight
from .images import image_receipt_id, invalid_image_response
from .legacy_systemone import InferenceSystemOne
from .ohttp import create_ohttp_client
from .ohttp_attestation import verify_ohttp_key_config
from .pinned_tls import create_pinned_tls_client, pin_failures
from .retry import dispatch, retry_inference, validate_retries
from .systemone import native_system_one_client, send_system_one

if TYPE_CHECKING:
    from .pq_e2ee_v4 import _Selection


@dataclass(frozen=True, slots=True)
class _CreateResource[Create]:
    create: Create


@dataclass(frozen=True, slots=True)
class _Chat[Create]:
    completions: _CreateResource[Create]


def _embedding_resource[**P](
    create: Callable[P, Awaitable[Any]], *, gateway_receipt: bool
) -> _CreateResource[EmbeddingCreate[P]]:
    @wraps(create)
    async def embed(
        *args: P.args, **kwargs: P.kwargs
    ) -> CreateEmbeddingResponse | Base64EmbeddingResponse:
        response = await create(*args, **kwargs)
        if kwargs.get('encoding_format') == 'base64':
            result = response.parse(to=Base64EmbeddingResponse)
        else:
            result = response.parse(to=CreateEmbeddingResponse)
        if gateway_receipt:
            result.id = response.headers['Inference-Id']
        return result

    return _CreateResource(cast(EmbeddingCreate[P], embed))


@dataclass(frozen=True, slots=True)
class _Images[Generate]:
    generate: Generate


def _image_resource[**P](
    generate: Callable[P, Awaitable[Any]], *, gateway_receipt: bool
) -> _Images[Callable[P, Awaitable[ImagesResponse]]]:
    @wraps(generate)
    async def generate_image(*args: P.args, **kwargs: P.kwargs) -> ImagesResponse:
        response = await generate(*args, **kwargs)
        result = response.parse(to=ImagesResponse)
        if gateway_receipt:
            result.id = response.headers['Inference-Id']
        return result

    return _Images(generate_image)


class _GatewayCalls:
    def __init__(self, owner: InferenceClient, max_retries: int):
        self._count = validate_retries(max_retries)
        self._setting = owner._max_retries
        self.chat = _Chat(_CreateResource(self._bind(owner.chat.completions.create)))
        self.embeddings = _CreateResource(self._bind(owner.embeddings.create))
        self.images = _Images(self._bind(owner.images.generate))
        self.send = self._bind(owner.send)
        self.verify_response = owner.verify_response
        self.responses = _CreateResource(self._bind(owner.responses.create))
        self.messages = _CreateResource(self._bind(owner.messages.create))
        self.system_one = self._bind(owner.system_one)

    def _bind[F: Callable[..., Awaitable[Any]]](self, call: F) -> F:
        setting, count = self._setting, self._count

        @wraps(call)
        async def scoped(*args, **kwargs):
            token = setting.set(count)
            try:
                return await call(*args, **kwargs)
            finally:
                setting.reset(token)

        return cast(F, scoped)


class _SystemOneOptions(TypedDict, total=False):
    retry: typesafe.RetryPolicy | None
    assets: Mapping[str, typesafe.Asset] | None
    timeout: float | httpx2.Timeout | None
    extra_headers: Mapping[str, str] | None
    extra_body: Mapping[str, typesafe.JSONValue | None] | None


DEFAULT_CACHE_TIME_TO_LIVE_MS = 60 * 60 * 1000
_OPENAI_PLACEHOLDER = 'nearai-inference-sdk-internal'


@dataclass(frozen=True)
class _GatewaySession:
    gateway: VerifiedGatewayAttestation
    client: httpx.AsyncClient
    expires: float
    failures: int


@dataclass(frozen=True)
class _SelectedEvidence:
    attestation_result: AttestationVerificationResult
    client: httpx.AsyncClient
    selection: _Selection


@dataclass(frozen=True)
class _VerifiedSession:
    model_key: E2eeModelKey | None
    http_client: httpx.AsyncClient
    attestation_client: AttestationClient
    verify_response: Callable[
        [str, bytes, bytes, CompletionSignature], VerifiedCompletionResult
    ]
    attestation_result: AttestationVerificationResult
    next_candidate: Callable[[], _VerifiedSession | None] | None = None


@dataclass
class _ResponseRecord:
    request_body: bytes
    response_body: asyncio.Future[bytes] | None
    session: _VerifiedSession | None
    gateway_only: bool = False
    verification: asyncio.Task[VerifiedCompletionResult] | None = None
    verify_receipt: Callable[[], Awaitable[VerifiedCompletionResult]] | None = None
    expiry: asyncio.TimerHandle | None = None
    expires_at: float | None = None


class _InferenceTransport(httpx.AsyncBaseTransport):
    def __init__(self, client: InferenceClient, *, anthropic: bool = False) -> None:
        self._client = client
        self._anthropic = anthropic

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if self._anthropic:
            base = httpx.URL(self._client.base_url)
            if request.url.copy_with(query=None) == base.join('v1/messages'):
                request.url = base.join('messages').copy_with(
                    query=request.url.query or None
                )
        return await self._client.send(request)


class InferenceClient:
    """Gateway inference with preflight and explicit response verification.

    E2EE is opt-in. NEAR TEE models require model evidence.
    All calls share the configured authentication.
    Use ``async with`` or call ``aclose`` to release connections and caches.
    """

    def __init__(
        self,
        api_key: str | None = None,
        *,
        base_url: str = DEFAULT_NEAR_AI_CLOUD_BASE_URL,
        headers: Mapping[str, str] | None = None,
        max_retries: int = 0,
        e2ee: bool = False,
        e2ee_version: E2eeVersion = 4,
        model_key_mode: Literal['ephemeral'] | None = None,
        ohttp: bool = False,
        signing_algo: SigningAlgo = 'ed25519',
        attestation_cache_time_to_live_ms: float = DEFAULT_CACHE_TIME_TO_LIVE_MS,
        response_cache_time_to_live_ms: float = DEFAULT_CACHE_TIME_TO_LIVE_MS,
        gateway_verification: GatewayVerificationOptions | None = None,
        model_verification: ModelVerificationOptions | None = None,
        deployment_policy: DeploymentPolicy | None = None,
    ) -> None:
        count = validate_retries(max_retries)
        self._max_retries = ContextVar[int]('max_retries', default=count)
        for field, value in (
            ('attestation_cache_time_to_live_ms', attestation_cache_time_to_live_ms),
            ('response_cache_time_to_live_ms', response_cache_time_to_live_ms),
        ):
            if not math.isfinite(value) or value < 0:
                raise api_failure(
                    'api.invalid_input',
                    {
                        'field': field,
                        'reason': 'unsupported_value',
                        'expected': 'a finite non-negative duration in milliseconds',
                    },
                )
        pq = signing_algo in ('ml-dsa-65', 'ml-dsa-87')
        self._pq_algorithm = signing_algo if pq and e2ee else None
        if pq and (e2ee_version != 4 or ohttp):
            raise api_failure(
                'api.invalid_input',
                {
                    'field': 'signing_algo',
                    'reason': 'unsupported_value',
                    'expected': 'ML-DSA without OHTTP or E2EE v3',
                },
            )
        if pq:
            try:
                from . import pq_e2ee_v4  # noqa: F401
            except ImportError as exc:
                raise ImportError(
                    'Install nearai-inference-sdk[pq] to use post-quantum profiles'
                ) from exc

        self._gateway_receipt = pq and not e2ee
        if not pq and signing_algo not in ('ed25519', 'ecdsa'):
            raise api_failure(
                'api.invalid_input',
                {
                    'field': 'signing_algo',
                    'reason': 'unsupported_value',
                    'expected': 'ed25519, ecdsa, ml-dsa-65 or ml-dsa-87',
                },
            )
        if ohttp and signing_algo != 'ed25519':
            raise api_failure(
                'api.invalid_input',
                {
                    'field': 'signing_algo',
                    'reason': 'unsupported_value',
                    'expected': 'ed25519 when OHTTP is enabled',
                    'actual': signing_algo,
                },
            )
        self.base_url = _validate_base_url(base_url).rstrip('/') + '/'
        base = httpx.URL(self.base_url)
        paths = {
            'chat/completions',
            'responses',
            'messages',
            'embeddings',
            'images/generations',
        }
        if self._gateway_receipt:
            paths.update(('completions', 'rerank', 'score'))
        self._endpoints = {base.join(path): path for path in paths}
        self._api_key = api_key
        self._headers = httpx.Headers(headers)
        if api_key is not None:
            self._headers['authorization'] = f'Bearer {api_key}'
            self._headers.pop('api-key', None)
        if type(e2ee_version) is not int or e2ee_version not in (3, 4):
            raise api_failure(
                'api.invalid_input',
                {
                    'field': 'e2ee_version',
                    'reason': 'unsupported_value',
                    'expected': '3 or 4',
                    'actual': str(e2ee_version),
                },
            )
        self._signing_algo = signing_algo
        self._e2ee = e2ee
        self._e2ee_version: E2eeVersion = e2ee_version
        if model_key_mode is not None and (
            model_key_mode != 'ephemeral' or not e2ee or e2ee_version != 4
        ):
            raise api_failure(
                'api.invalid_input',
                {
                    'field': 'model_key_mode',
                    'reason': 'unsupported_value',
                    'expected': 'ephemeral with model E2EE v4 through the Gateway',
                },
            )
        self._model_key_mode: Literal['ephemeral'] | None = model_key_mode
        self._ohttp = ohttp
        self._attestation_ttl = attestation_cache_time_to_live_ms / 1000
        self._response_ttl = response_cache_time_to_live_ms / 1000
        self._golden: GoldenMeasurementsVerifier | None = None
        self._gateway_session: _GatewaySession | None = None
        self._gateway_task: asyncio.Task[_GatewaySession] | None = None
        self._gateway_options = gateway_verification or GatewayVerificationOptions()
        self._model_options = model_verification or ModelVerificationOptions()
        self._deployment_policy = deployment_policy
        self._model_verifiers: dict[
            str,
            tuple[
                ModelAttestationVerifiers | None,
                DeploymentPolicy,
                ModelAttestationVerifiers,
            ],
        ] = {}
        self._sessions: dict[str, tuple[float, _VerifiedSession]] = {}
        self._pending: dict[str, asyncio.Task[_VerifiedSession]] = {}
        self._http_clients: dict[str | None, httpx.AsyncClient] = {}
        self._responses: dict[str, _ResponseRecord] = {}
        self._response_generation = 0
        self._pending_ids: dict[str, object] = {}
        self._chat_client = httpx.AsyncClient(
            transport=_InferenceTransport(self), timeout=None
        )
        # The wrapper requires a key even when an aggregator uses custom
        # authentication. send() replaces its headers with this configuration.
        self._openai = openai.AsyncOpenAI(
            api_key=api_key or _OPENAI_PLACEHOLDER,
            base_url=self.base_url,
            http_client=self._chat_client,
            max_retries=0,
        )
        self.chat = _Chat(_CreateResource(self._openai.chat.completions.create))
        self.embeddings = _embedding_resource(
            self._openai.embeddings.with_raw_response.create,
            gateway_receipt=self._gateway_receipt,
        )
        self.images = _image_resource(
            self._openai.images.with_raw_response.generate,
            gateway_receipt=self._gateway_receipt,
        )
        self.responses = _CreateResource(self._openai.responses.create)
        self._anthropic = ant.AsyncAnthropic(
            api_key='@nearai/inference-sdk-internal',
            base_url=self.base_url,
            default_headers={
                'anthropic-version': self._headers.get(
                    'anthropic-version', '2023-06-01'
                ),
            },
            max_retries=0,
            http_client=httpx.AsyncClient(
                transport=_InferenceTransport(self, anthropic=True), timeout=None
            ),
        )
        self.messages = _CreateResource(self._anthropic.messages.create)
        self._attestation_client = AttestationClient(
            api_key, base_url=self.base_url, headers=self._headers
        )
        self._legacy_systemone = InferenceSystemOne(self)

    def with_options(self, *, max_retries: int) -> _GatewayCalls:
        """Return inference methods with a retry limit specific to these calls."""
        return _GatewayCalls(self, max_retries)

    @property
    def http_client(self) -> httpx.AsyncClient:
        """Return a non-owning HTTPX adapter for an external SDK.

        Each adapter may be closed independently; the inference client owns
        the connections, sessions, and response-verification records.
        """
        return httpx.AsyncClient(transport=_InferenceTransport(self), timeout=None)

    @property
    def httpx2_client(self) -> httpx2.AsyncClient:
        """Return a non-owning HTTPX2 adapter using the same request pipeline.

        The adapter shares this client's supported endpoints, verification,
        encryption, and receipts. Each access returns a new adapter that may be
        closed independently. Keep the owner open while sending and verifying.
        """
        return _create_httpx2_client(self.send)

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_args) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._anthropic.close()
        if self._gateway_task is not None:
            self._gateway_task.cancel()
            await asyncio.gather(self._gateway_task, return_exceptions=True)
        self._gateway_session = None
        await self._chat_client.aclose()
        await self._close_sessions()

    async def _close_sessions(self) -> None:
        pending: list[asyncio.Task[object]] = list(self._pending.values())
        pending.extend(
            record.verification
            for record in self._responses.values()
            if record.verification is not None
        )
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        self.clear_response_cache()
        await asyncio.gather(
            *(client.aclose() for client in self._http_clients.values())
        )
        self._http_clients.clear()
        self._model_verifiers.clear()
        self._sessions.clear()

    def clear_response_cache(self) -> None:
        """Clear captured response verification records."""
        self._response_generation += 1
        self._pending_ids.clear()
        for record in self._responses.values():
            if record.expiry is not None:
                record.expiry.cancel()
        self._responses.clear()

    async def verify(
        self, model: str, *, force_refresh: bool = False
    ) -> AttestationVerificationResult:
        """Verify this model's deployment, optionally refreshing its cached session."""
        preflight = self._pq_preflight if self._pq_algorithm else self._preflight
        session, summary = await preflight(model, force_refresh)
        if summary is None:
            return session.attestation_result
        result = deepcopy(session.attestation_result)
        return _GoldenAttestationVerificationResult(
            gateway=result.gateway,
            models=result.models,
            verified_at=result.verified_at,
            golden_measurements=summary,
        )

    async def send(self, request: httpx.Request) -> httpx.Response:
        """Send a verified inference request through the Gateway.

        Consume or close the response and finish streaming before calling verify_response.
        """
        if self._pq_algorithm:
            from .e2ee_v4 import E2EE_V4_SUPPORTED_ENDPOINTS

            base = httpx.URL(self.base_url)
            # Match the complete URL while retaining the canonical path for v4.
            path = next(
                (
                    route
                    for route in E2EE_V4_SUPPORTED_ENDPOINTS
                    if route != '/v1/completions'
                    and request.url == base.join(route.removeprefix('/v1/'))
                ),
                None,
            )
            if request.method != 'POST' or path is None:
                raise api_failure(
                    'api.invalid_input',
                    {
                        'field': 'request',
                        'reason': 'unsupported_value',
                        'expected': 'an E2EE v4 model request',
                    },
                )
            from .pq_e2ee_v4 import _validate_stream

            payload = await decode_chat_request(request)
            if path == '/v1/images/generations' and payload.get('stream') is False:
                del payload['stream']
            _validate_stream(path, payload)
            headers = transformed_body_headers(request.headers)
            remove_e2ee_headers(headers)
            if path in ('/v1/embeddings', '/v1/images/generations'):
                headers.pop('x-stainless-raw-response', None)
            for name in (
                'authorization',
                'api-key',
                'x-api-key',
                'proxy-authorization',
                'cookie',
                'host',
                'transfer-encoding',
                'trailer',
            ):
                headers.pop(name, None)
            generation = self._response_generation

            async def send():
                session, _ = await self._pq_preflight(payload['model'])
                client = session.client
                from .pq_e2ee_v4 import _exchange, _lookup

                def register(record, evidence):
                    async def verify():
                        receipt = await _lookup(client, record)
                        return VerifiedModelCompletionResult(
                            id=record['id'],
                            signature=CompletionSignature(
                                kind='provider_tee',
                                signer=evidence.signer,
                                signed_text=receipt['text'],
                                signature=receipt['signature'],
                            ),
                            attestation=evidence,
                            attestations=(evidence,),
                        )

                    ready = asyncio.get_running_loop().create_future()
                    ready.set_result(b'')
                    self._register_response(
                        record['id'],
                        b'',
                        ready,
                        None,
                        generation=generation,
                        verify_receipt=verify,
                    )

                return await _exchange(
                    client,
                    path,
                    payload,
                    algorithm=self._pq_algorithm,
                    register=register,
                    selection=session.selection,
                    reserve=lambda id: self._reserve_response_id(id, generation),
                    request_headers=headers,
                    policy=self._model_options.policy,
                    verifiers=self._get_model_verifiers(payload['model']),
                    attestation_cache_ttl=self._attestation_ttl,
                )

            return await retry_inference(self._max_retries.get(), send)

        base = httpx.URL(self.base_url)
        actual = request.url.copy_with(query=None)
        if request.method == 'POST' and actual == base.join('systemone'):
            return await send_system_one(self, request)

        generation = self._response_generation
        endpoint = self._endpoints.get(actual)
        if (
            request.method != 'POST'
            or (self._gateway_receipt and request.url.query)
            or endpoint is None
        ):
            raise api_failure(
                'api.invalid_input',
                {
                    'field': 'request',
                    'reason': 'unsupported_value',
                    'expected': 'a POST to a supported inference creation endpoint',
                },
            )
        if (
            endpoint in ('embeddings', 'images/generations')
            and self._e2ee
            and (self._e2ee_version != 4 or self._model_key_mode is not None)
        ):
            raise api_failure(
                'api.invalid_input',
                {
                    'field': 'e2ee',
                    'reason': 'unsupported_value',
                    'expected': f'E2EE v4 with the default model key for {endpoint}',
                },
            )
        if endpoint in ('responses', 'messages') and self._e2ee:
            raise api_failure(
                'api.invalid_input',
                {
                    'field': 'e2ee',
                    'reason': 'unsupported_value',
                    'expected': 'field-level E2EE disabled for Responses and Messages',
                },
            )
        return await retry_inference(
            self._max_retries.get(),
            lambda: self._send_completion(request, endpoint, generation),
        )

    async def _send_completion(
        self,
        request: httpx.Request,
        endpoint: str,
        generation: int,
    ) -> httpx.Response:
        embeddings = endpoint == 'embeddings'
        images = endpoint == 'images/generations'
        messages = endpoint == 'messages'
        responses = endpoint == 'responses'
        # E2EE v3 transforms the parsed fields in place. Start each attempt from the buffered plaintext.
        parsed = await decode_chat_request(request)
        if (images or embeddings) and parsed.get('stream', False) is not False:
            raise api_failure(
                'api.invalid_input',
                {
                    'field': 'stream',
                    'reason': 'unsupported_value',
                    'expected': f'non-streaming {endpoint}',
                },
            )
        body = request.content
        headers = self._request_headers(request.headers)
        if images or embeddings:
            headers.pop('x-stainless-raw-response', None)
        if messages:
            headers.pop('x-api-key', None)
            if 'x-api-key' in self._headers:
                headers['x-api-key'] = self._headers['x-api-key']
            headers.setdefault('anthropic-version', '2023-06-01')
        session = await self._start_verification(parsed['model'])
        # The async request body has been buffered; HTTPX sets Content-Length.
        headers.pop('transfer-encoding', None)
        headers.pop('trailer', None)
        prepared_request = httpx.Request(
            request.method,
            request.url,
            headers=headers,
            content=body,
            extensions=request.extensions,
        )
        prepared = None
        if self._e2ee:
            if session.model_key is None:
                raise verification_failure('policy.model_attestation_required')
            prepared = prepare_decoded_request(
                prepared_request,
                session.model_key,
                parsed,
                self._e2ee_version,
                f'/v1/{endpoint}' if images or embeddings else '/v1/chat/completions',
            )
            prepared_request = prepared.request
            if self._model_key_mode == 'ephemeral':
                prepared_request.headers['x-key-mode'] = 'ephemeral'
        else:
            remove_e2ee_headers(prepared_request.headers)
            if self._gateway_receipt:
                prepared_request.headers['x-signing-algo'] = self._signing_algo
            prepared_request.headers[NO_ALIASING_HEADER] = 'true'
            if session.model_key is not None and not messages:
                prepared_request.headers['x-model-pub-key'] = (
                    session.model_key.public_key
                )
        response = await dispatch(session.http_client, prepared_request, 'completion')
        if not response.is_success:
            if self._model_key_mode == 'ephemeral' and response.status_code in (
                409,
                429,
                503,
            ):
                await response.aread()
                try:
                    rejection = response.json()
                except ValueError:
                    rejection = None
                error = rejection.get('error') if isinstance(rejection, dict) else None
                if isinstance(error, dict) and error.get('code') in (
                    'stale_model_key',
                    'ephemeral_replica_unavailable',
                ):
                    cached = self._sessions.get(parsed['model'])
                    if cached is not None and cached[1] is session:
                        next_session = (
                            session.next_candidate() if session.next_candidate else None
                        )
                        if next_session is None:
                            self._sessions.pop(parsed['model'], None)
                        else:
                            self._sessions[parsed['model']] = (cached[0], next_session)
            return response
        response_body = asyncio.get_running_loop().create_future()
        response_body.add_done_callback(_observe_exception)
        request_body = await prepared_request.aread()

        def register(completion_id: str) -> None:
            self._register_response(
                completion_id,
                request_body,
                response_body,
                session,
                generation=generation,
                gateway_only=responses or messages or self._gateway_receipt,
            )

        if images or embeddings:
            invalid_response = (
                invalid_image_response if images else invalid_embedding_response
            )
            if not is_json_response(response):
                await response.aclose()
                raise invalid_response()
            visible = (
                await prepared.decrypt_response(response) if prepared else response
            )
            try:
                await visible.aread()
                result = visible.json(parse_constant=reject_json_constant)
            except ValueError:
                raise invalid_response() from None
            finally:
                await visible.aclose()
            gateway_id = (
                response.headers.get('Inference-Id', '')
                if self._gateway_receipt
                else None
            )
            receipt = image_receipt_id if images else embedding_receipt_id
            receipt_id = receipt(result, gateway_id=gateway_id)
            if receipt_id is not None:
                register(receipt_id)
                response_body.set_result(response.content)
            return visible

        if self._gateway_receipt and endpoint in ('rerank', 'score'):
            receipt_id = response.headers.get('Inference-Id', '')
            if not receipt_id.strip() or is_server_sent_event_response(response):
                await response.aclose()
                raise _invalid_completion_id()
            wire_body = await response.aread()
            register(receipt_id)
            response_body.set_result(wire_body)
            return response

        wire = None
        if prepared is not None:
            if not is_server_sent_event_response(response):
                decrypted = await prepared.decrypt_response(response)
                body = response.content
                register(_json_completion_id(decrypted.content))
                response_body.set_result(body)
                return decrypted
            wire = _WireStream(response)
            response = await prepared.decrypt_response(
                httpx.Response(
                    response.status_code,
                    headers=_decoded_headers(response.headers),
                    stream=wire,
                    extensions=response.extensions,
                    request=prepared_request,
                )
            )

        return httpx.Response(
            response.status_code,
            headers=(
                transformed_body_headers(response.headers)
                if is_server_sent_event_response(response)
                else _decoded_headers(response.headers)
            ),
            stream=_CapturedResponseStream(
                response,
                response_body,
                register,
                wire=wire,
                responses=responses,
                messages=messages,
            ),
            extensions=response.extensions,
            request=prepared_request,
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

    async def verify_response(self, id: str) -> VerifiedCompletionResult:
        """Verify a retained response against the evidence used before sending."""

        record = self._get_response_record(id)
        if record is None:
            raise api_failure('api.completion_not_found')
        if record.verification is None:
            record.verification = asyncio.create_task(self._verify_record(id, record))
            record.verification.add_done_callback(
                lambda task: self._release_verified_capture(record, task)
            )
        return await asyncio.shield(record.verification)

    def _release_verified_capture(
        self,
        record: _ResponseRecord,
        task: asyncio.Task[VerifiedCompletionResult],
    ) -> None:
        error = None if task.cancelled() else task.exception()
        # Retryable failures reset the task and still need the captured bytes.
        if record.verification is not task:
            return
        record.verify_receipt = None
        record.request_body = b''
        record.response_body = None
        record.session = None
        # A cached failed Task retains its traceback and the verifier's arguments.
        # Clear completed frame locals while preserving error and stack details.
        seen: set[int] = set()
        pending = [error] if error is not None else []
        while pending:
            error = pending.pop()
            if id(error) in seen:
                continue
            seen.add(id(error))
            traceback.clear_frames(error.__traceback__)
            pending.extend(
                cause
                for cause in (
                    error.__cause__,
                    error.__context__,
                    getattr(error, 'cause', None),
                )
                if isinstance(cause, BaseException)
            )

    def _get_response_record(self, id: str) -> _ResponseRecord | None:
        record = self._responses.get(id)
        if (
            record is not None
            and record.expires_at is not None
            and record.expires_at <= monotonic()
        ):
            del self._responses[id]
            if record.expiry is not None:
                record.expiry.cancel()
            return None
        return record

    async def _verify_record(
        self, id: str, record: _ResponseRecord
    ) -> VerifiedCompletionResult:
        if record.verify_receipt is not None:
            try:
                return await record.verify_receipt()
            except ApiError as exc:
                if (
                    exc.retryable
                    or exc.failure.code == 'api.completion_signature_unavailable'
                ):
                    record.verification = None
                raise

        # Only a record without a cached terminal task can start verification.
        assert record.response_body is not None and record.session is not None
        try:
            body = await record.response_body
            signature = (
                await record.session.attestation_client.fetch_completion_signature(
                    id, signing_algo=self._signing_algo
                )
            )
            if signature.signer.signing_algo != self._signing_algo:
                raise verification_failure('signature.signer_mismatch')
            if record.gateway_only and signature.kind != 'gateway':
                raise verification_failure(
                    'signature.kind_mismatch',
                    {'expected': 'gateway', 'actual': signature.kind},
                )
            result = record.session.verify_response(
                id, record.request_body, body, signature
            )
            # Later Golden checks reuse the session's reports. Detach the receipt once.
            return deepcopy(result) if self._golden is not None else result
        except ApiError as error:
            # Reset shared retry state even when every waiter has been cancelled.
            if (
                error.retryable
                or error.failure.code == 'api.completion_signature_unavailable'
            ):
                record.verification = None
            raise

    async def _preflight(self, model, force_refresh=False):
        if self._golden is None:
            return await self._attestation(model, force_refresh=force_refresh), None

        async def get_session(force):
            cached = self._sessions.get(model)
            session = await self._attestation(model, force_refresh=force)
            return session, not force and cached is not None and cached[1] is session

        return await run_golden_preflight(self._golden, get_session, force_refresh)

    async def _start_verification(self, model: str, *, force_refresh: bool = False):
        session, _ = await self._preflight(model, force_refresh)
        return session

    async def _attestation(
        self, model: str, *, force_refresh: bool = False
    ) -> _VerifiedSession:
        if model == '':
            raise api_failure(
                'api.invalid_input',
                {
                    'field': 'model',
                    'reason': 'missing_model',
                    'expected': 'a non-empty model ID',
                },
            )
        if self._chat_client.is_closed:
            raise RuntimeError('InferenceClient is closed')
        cache_key = model
        now = monotonic()
        self._sessions = {
            name: value for name, value in self._sessions.items() if value[0] > now
        }
        if not force_refresh and cache_key in self._sessions:
            return self._sessions[cache_key][1]
        task = self._pending.get(cache_key)
        if task is None:
            task = asyncio.create_task(self._create_session(model))
            self._pending[cache_key] = task

            def finished(completed: asyncio.Task[_VerifiedSession]) -> None:
                self._pending.pop(cache_key, None)
                if (
                    not completed.cancelled()
                    and completed.exception() is None
                    and self._attestation_ttl != 0
                ):
                    self._sessions[cache_key] = (
                        monotonic() + self._attestation_ttl,
                        completed.result(),
                    )

            task.add_done_callback(finished)
        # Cancelling one caller must not cancel shared verification for others.
        return await asyncio.shield(task)

    def _get_model_verifiers(self, model: str) -> ModelAttestationVerifiers | None:
        verifiers = self._model_options.verifiers
        check_deployment = self._deployment_policy
        if check_deployment is None:
            return verifiers
        # PQ evidence is scoped to verifier identity, including the model policy.
        cached = self._model_verifiers.get(model)
        if (
            cached is not None
            and cached[0] is verifiers
            and cached[1] is check_deployment
        ):
            return cached[2]
        original = None if verifiers is None else verifiers.deployment

        async def deployment_policy(deployment: MeasuredDeployment) -> None:
            if original is not None:
                await maybe_await(original(deployment))
            await maybe_await(check_deployment(model, deployment))

        wrapped = replace(
            verifiers if verifiers is not None else ModelAttestationVerifiers(),
            deployment=deployment_policy,
        )
        if cached is None and len(self._model_verifiers) >= 32:
            self._model_verifiers.pop(next(iter(self._model_verifiers)))
        self._model_verifiers[model] = (verifiers, check_deployment, wrapped)
        return wrapped

    def _completion_client(
        self, client: httpx.AsyncClient, key_config: bytes | None
    ) -> httpx.AsyncClient:
        if key_config is None:
            return client
        # The wrapper borrows this client's connections. Its session/response
        # records retain it only while needed; no separate owner registry is needed.
        return create_ohttp_client(
            key_config,
            base_url=self.base_url,
            http_client=client,
            forwarded_headers=tuple(self._headers),
        )

    def _reserve_response_id(self, id: str, generation: int) -> Callable[[], None]:
        if generation != self._response_generation or self._response_ttl == 0:
            return lambda: None
        if id in self._pending_ids or self._get_response_record(id) is not None:
            raise api_failure('api.duplicate_completion_id')
        token = object()
        self._pending_ids[id] = token

        def release() -> None:
            if self._pending_ids.get(id) is token:
                del self._pending_ids[id]

        return release

    def _register_response(
        self,
        id: str,
        request_body: bytes,
        response_body: asyncio.Future[bytes],
        session: _VerifiedSession | None,
        *,
        generation: int,
        gateway_only: bool = False,
        verify_receipt: Callable[[], Awaitable[VerifiedCompletionResult]] | None = None,
    ) -> None:
        """Retain exact wire bytes for expiry and independent verification retries."""

        if self._chat_client.is_closed:
            raise RuntimeError('InferenceClient is closed')
        if generation != self._response_generation:
            return
        if self._response_ttl == 0:
            return
        if id in self._pending_ids or self._get_response_record(id) is not None:
            raise api_failure('api.duplicate_completion_id')
        record = _ResponseRecord(
            request_body,
            response_body,
            session,
            gateway_only=gateway_only,
            verify_receipt=verify_receipt,
        )
        self._responses[id] = record

        def settled(_future: asyncio.Future[bytes]) -> None:
            # A completed future's callback may run after close or replacement.
            if self._chat_client.is_closed or self._responses.get(id) is not record:
                return

            def expire() -> None:
                if self._responses.get(id) is record:
                    del self._responses[id]

            record.expires_at = monotonic() + self._response_ttl
            record.expiry = asyncio.get_running_loop().call_later(
                self._response_ttl, expire
            )

        response_body.add_done_callback(settled)

    @property
    @deprecated('Use client.system_one() instead.', category=None)
    def systemone(self) -> InferenceSystemOne:
        return self._legacy_systemone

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

    async def _create_session(self, model: str) -> _VerifiedSession:
        gateway_attestation, key_config, fingerprint = await self._verified_gateway()
        client = self._http_clients.get(fingerprint)
        if client is None:
            client = self._create_gateway_client(fingerprint)
            self._http_clients[fingerprint] = client
        # Parse required OHTTP configuration before authenticated evidence requests.
        completion_client = self._completion_client(client, key_config)
        attestation_client = AttestationClient(
            api_key=self._api_key,
            base_url=self.base_url,
            headers=self._headers,
            http_client=client,
        )
        model_attestations = await self._verify_model_attestations(
            model, attestation_client
        )
        eligible_attestations = [
            attestation
            for attestation in model_attestations
            if attestation.signer.signing_algo == self._signing_algo
            and attestation.signing_public_key is not None
        ]

        verified_at = int(time() * 1000)

        def build_session(candidates):
            if not candidates and self._model_key_mode == 'ephemeral':
                return None
            selected_model_attestation = (
                random.choice(candidates)
                if self._model_key_mode == 'ephemeral' and len(candidates) > 1
                else next(iter(candidates), None)
            )
            model_key = None
            if (
                selected_model_attestation is not None
                and selected_model_attestation.signing_public_key is not None
            ):
                model_key = E2eeModelKey(
                    signing_algo=self._signing_algo,
                    public_key=selected_model_attestation.signing_public_key,
                )
            elif model_attestations:
                raise verification_failure('e2ee.model_public_key_required')

            def verify_response(
                id: str,
                request_body: bytes,
                response_body: bytes,
                signature: CompletionSignature,
            ) -> VerifiedCompletionResult:
                if (
                    self._model_key_mode == 'ephemeral'
                    and signature.kind != 'provider_tee'
                ):
                    raise verification_failure(
                        'signature.kind_mismatch',
                        {
                            'expected': 'provider_tee',
                            'actual': signature.kind,
                        },
                    )
                if signature.kind == 'provider_tee':
                    if selected_model_attestation is None:
                        raise verification_failure(
                            'signature.kind_mismatch',
                            {'expected': 'gateway', 'actual': signature.kind},
                        )
                    verify_model_response(
                        request_body,
                        response_body,
                        signature,
                        selected_model_attestation,
                    )
                    return VerifiedModelCompletionResult(
                        id=id,
                        signature=signature,
                        attestations=find_model_attestations_for_signature(
                            model_attestations, signature
                        ),
                        attestation=selected_model_attestation,
                    )
                verify_gateway_response(
                    request_body,
                    response_body,
                    signature,
                    gateway_attestation,
                    response_id=id,
                )
                return VerifiedGatewayCompletionResult(
                    id=id, signature=signature, attestation=gateway_attestation
                )

            return _VerifiedSession(
                next_candidate=(
                    lambda: build_session(
                        tuple(
                            candidate
                            for candidate in candidates
                            if candidate.signing_public_key
                            != selected_model_attestation.signing_public_key
                        )
                    )
                )
                if self._model_key_mode == 'ephemeral'
                else None,
                model_key=model_key,
                http_client=completion_client,
                attestation_client=attestation_client,
                verify_response=verify_response,
                attestation_result=AttestationVerificationResult(
                    gateway=gateway_attestation,
                    models=model_attestations,
                    verified_at=verified_at,
                ),
            )

        session = build_session(eligible_attestations)
        if session is None:
            raise verification_failure('e2ee.model_public_key_required')
        return session

    async def _verified_gateway(self):
        fetched = await self._attestation_client.fetch_gateway_attestation(
            signing_algo=self._signing_algo,
            include_spki_fingerprint=self._gateway_options.include_spki_fingerprint,
        )
        # Authenticate the Gateway before sending configured credentials to it.
        gateway_attestation, key_config = await self._verify_gateway(fetched)
        # Pin subsequent requests to the verified report's observed TLS peer.
        fingerprint = fetched.client_binding.spki_fingerprint
        if self._gateway_options.include_spki_fingerprint:
            if fingerprint is None:
                raise verification_failure('binding.spki_fingerprint_required')
        else:
            fingerprint = None
        return gateway_attestation, key_config, fingerprint

    async def _pq_preflight(self, model: str, force_refresh: bool = False):
        from .pq_e2ee_v4 import _prepare

        if not isinstance(model, str) or not model:
            raise verification_failure('binding.model_public_key_mismatch')

        async def load(force):
            previous = self._gateway_session
            gateway, client = await self._pq_transport(force)
            gateway_hit = (
                not force and previous is not None and previous is self._gateway_session
            )
            selection = await _prepare(
                client,
                model,
                self._pq_algorithm,
                self._model_options.policy,
                self._get_model_verifiers(model),
                self._attestation_ttl,
                force_refresh=force,
            )
            attestation = selection.keys[3]
            if attestation is None:
                raise verification_failure('binding.model_public_key_mismatch')
            result = AttestationVerificationResult(
                gateway=gateway,
                models=(deepcopy(attestation),),
                verified_at=int(time() * 1000),
            )
            return _SelectedEvidence(
                result, client, selection
            ), gateway_hit or selection.cached

        if self._golden is None:
            session, _ = await load(force_refresh)
            return session, None
        return await run_golden_preflight(self._golden, load, force_refresh)

    async def _pq_transport(self, force_refresh: bool = False):
        if self._chat_client.is_closed:
            raise RuntimeError('InferenceClient is closed')
        if (
            not self._gateway_options.include_spki_fingerprint
            or not self._attestation_ttl
        ):
            session = await self._open_gateway_session()
            return session.gateway, session.client

        session = self._gateway_session
        if (
            force_refresh
            or session is None
            or session.expires <= monotonic()
            or session.failures != pin_failures(session.client)
        ):
            if self._gateway_task is None:
                self._gateway_task = asyncio.create_task(self._open_gateway_session())
                self._gateway_task.add_done_callback(self._gateway_ready)
            session = await asyncio.shield(self._gateway_task)
        return deepcopy(session.gateway), session.client

    def _gateway_ready(self, task: asyncio.Task[_GatewaySession]) -> None:
        self._gateway_task = None
        if not task.cancelled() and task.exception() is None:
            self._gateway_session = task.result()

    async def _open_gateway_session(self) -> _GatewaySession:
        if self._chat_client.is_closed:
            raise RuntimeError('InferenceClient is closed')
        gateway, _, fingerprint = await self._verified_gateway()
        key = ('pq', fingerprint or '')
        if key not in self._http_clients:
            client = self._create_gateway_client(fingerprint)
            client.base_url = self.base_url
            client.headers.update(self._headers)
            self._http_clients[key] = client
        client = self._http_clients[key]
        return _GatewaySession(
            gateway, client, monotonic() + self._attestation_ttl, pin_failures(client)
        )

    async def _verify_gateway(
        self, fetched: FetchedGatewayAttestation
    ) -> tuple[VerifiedGatewayAttestation, bytes | None]:
        gateway = await verify_gateway_attestation(
            fetched.attestation,
            fetched.client_binding,
            policy=self._gateway_options.policy,
            verifiers=self._gateway_options.verifiers,
        )
        if gateway.signer.signing_algo != self._signing_algo:
            raise verification_failure('signature.signer_mismatch')
        key_config = None
        if self._ohttp:
            if fetched.attestation.ohttp_attestation is None:
                raise verification_failure('ohttp.attestation_required')
            key_config = verify_ohttp_key_config(
                fetched.attestation.ohttp_attestation, gateway.signer
            )
        return gateway, key_config

    async def _verify_model_attestations(
        self, model: str, client: AttestationClient
    ) -> tuple[VerifiedModelAttestation, ...]:
        if self._gateway_receipt or not supports_near_model_attestation(
            await client.fetch_model_metadata(model)
        ):
            if (
                self._e2ee
                or self._golden is not None
                or self._deployment_policy is not None
                or self._model_options.policy is not None
                or (
                    self._model_options.verifiers is not None
                    and self._model_options.verifiers.deployment is not None
                )
            ):
                raise verification_failure('policy.model_attestation_required')
            return ()
        fetched = await client.fetch_model_attestations(
            model, signing_algo=self._signing_algo, key_mode=self._model_key_mode
        )
        if not fetched.attestations:
            raise verification_failure('policy.model_attestation_required')
        verifiers = self._get_model_verifiers(model)
        pending = [
            verify_model_attestation(
                report,
                fetched.client_binding,
                policy=self._model_options.policy,
                verifiers=verifiers,
            )
            for report in fetched.attestations
        ]
        if self._model_key_mode != 'ephemeral':
            return tuple(await gather_cancel_on_error(*pending))
        results = await asyncio.gather(*pending, return_exceptions=True)
        verified = []
        first_error = None
        for result in results:
            if isinstance(result, BaseException):
                if not isinstance(result, VerificationError):
                    raise result
                first_error = first_error or result
            else:
                verified.append(result)
        if not verified:
            raise first_error or verification_failure(
                'policy.model_attestation_required'
            )
        return tuple(verified)

    def _create_gateway_client(
        self, peer_spki_fingerprint: str | None
    ) -> httpx.AsyncClient:
        if peer_spki_fingerprint is not None:
            return create_pinned_tls_client(peer_spki_fingerprint)
        return httpx.AsyncClient(timeout=None)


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
        wire: _WireStream | None = None,
        responses: bool = False,
        messages: bool = False,
    ) -> None:
        self._response = response
        self._response_body = response_body
        self._register = register
        self._wire = wire
        self._chunks = [] if wire is None else wire.chunks
        self._responses = responses
        self._messages = messages
        self._id: str | None = None

    async def __aiter__(self) -> AsyncIterator[bytes]:
        streaming = is_server_sent_event_response(self._response)
        terminal = None
        pending = b''
        first = True
        try:
            async for chunk in self._response.aiter_bytes():
                if self._wire is None:
                    self._chunks.append(chunk)
                if not streaming:
                    yield chunk
                    continue
                if terminal is not None:
                    continue
                data = pending + chunk
                framed = take_complete_sse_records(data.decode('latin1'))
                start = 0
                for record in framed.records:
                    end = start + len(record.value) + len(record.separator)
                    raw = data[start:end]
                    start = end
                    if self._observe(raw, first=first, complete=True):
                        terminal = raw
                        break
                    first = False
                    yield raw
                    if self._response_body.done():
                        self._response_body.result()
                pending = b'' if terminal is not None else data[start:]
            if streaming and pending:
                # Resolve a final CR as a line ending at EOF.
                framed = take_complete_sse_records(pending.decode('latin1'), eof=True)
                complete = bool(framed.records)
                if self._observe(pending, first=first, complete=complete):
                    terminal = pending
                else:
                    yield pending
            body = b''.join(self._chunks)
            if self._response_body.done():
                self._response_body.result()
            if not streaming:
                self._register(_json_completion_id(body))
            elif self._id is None or (self._messages and terminal is None):
                raise _invalid_completion_id()
            self._response_body.set_result(body)
            self._chunks.clear()
            if terminal is not None:
                yield terminal
        except BaseException as error:
            self._fail(error)
            raise
        finally:
            await self._response.aclose()

    def _observe(self, raw: bytes, *, first: bool, complete: bool) -> bool:
        try:
            text = raw.decode('utf-8-sig' if first else 'utf-8')
            event_name = get_sse_event(text)
            if self._messages and not complete:
                raise ValueError
            data = get_sse_record_data(text)
            if not data and event_name != 'error':
                return False
            if data == '[DONE]' and event_name != 'error' and not self._messages:
                if self._id is None:
                    raise _invalid_completion_id()
                return True
            event = parse_sse_json(data)
            if not isinstance(event, dict):
                raise _invalid_completion_id()
            kind = event.get('type')
            if (
                event_name == 'error'
                or kind == 'error'
                or (not self._messages and 'error' in event)
            ):
                # Preserve the native SDK error while rejecting the receipt.
                self._fail(_invalid_completion_id())
                return False
            terminal = self._responses and kind in (
                'response.completed',
                'response.incomplete',
                'response.failed',
            )
            if self._messages:
                if (
                    not isinstance(kind, str)
                    or not kind
                    or (event_name is not None and event_name != kind)
                ):
                    raise ValueError
                if kind == 'message_stop':
                    if self._id is None:
                        raise _invalid_completion_id()
                    return True
                if kind != 'message_start':
                    return False
                if self._id is not None:
                    raise ValueError
                value = event.get('message')
            else:
                if (
                    not terminal
                    and ('response' if self._responses else 'id') not in event
                ):
                    return False
                value = event.get('response') if self._responses else event
            current_id = CompletionResponseIdSchema.model_validate(value).id
            if self._id is not None and current_id != self._id:
                raise ValueError
        except ValueError as error:
            raise _invalid_completion_id(error) from error
        if self._id is None:
            self._register(current_id)
            self._id = current_id
        return terminal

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
        return CompletionResponseIdSchema.model_validate_json(body).id
    except ValidationError as error:
        raise _invalid_completion_id(error) from error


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


def _observe_exception(future: asyncio.Future) -> None:
    if not future.cancelled():
        future.exception()
