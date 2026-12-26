"""Shared creation methods for the client and standalone calls."""

from __future__ import annotations

from collections.abc import (
    AsyncIterator,
    Awaitable,
    Callable,
    Iterable,
    Mapping,
    Sequence,
)
from typing import Literal, Required, Unpack, overload

import anthropic as ant
import httpx
import httpx2
import openai
import typesafe_sdk as typesafe
from pydantic import BaseModel
from typing_extensions import TypedDict

from ..inference.execute import Inference
from ..inference.plan import gateway_signed_json
from ..types.inference_client import (
    Base64EmbeddingResponse,
    CreateEmbeddingResponse,
    ImageGenerateParams,
    ImagesResponse,
)
from ..types.systemone import SystemOneDecision
from .anthropic import create_anthropic_client
from .openai import create_openai_client
from .typesafe import create_decision


# The provider request-body types omit their per-call HTTP options.
class _RequestOptions(TypedDict, total=False):
    extra_headers: Mapping[str, str] | None
    extra_query: Mapping[str, object] | None
    extra_body: Mapping[str, object] | None
    timeout: float | httpx2.Timeout | None


class _EmbeddingParams(_RequestOptions, total=False):
    model: Required[str]
    input: Required[str | Sequence[str] | Iterable[int] | Iterable[Iterable[int]]]
    dimensions: int
    user: str


class _ImageParams(ImageGenerateParams, _RequestOptions):
    pass


class _SystemOneOptions(TypedDict, total=False):
    retry: typesafe.RetryPolicy | None
    assets: Mapping[str, typesafe.Asset] | None
    timeout: float | httpx2.Timeout | None
    extra_headers: Mapping[str, str] | None
    extra_body: Mapping[str, typesafe.JSONValue | None] | None


class ProviderResources:
    def __init__(self, inference: Inference):
        self.inference = inference
        self._openai: openai.AsyncOpenAI | None = None
        self._anthropic: ant.AsyncAnthropic | None = None

    @property
    def openai_client(self) -> openai.AsyncOpenAI:
        if self._openai is None:
            self._openai = create_openai_client(self.inference)
        return self._openai

    @property
    def anthropic_client(self) -> ant.AsyncAnthropic:
        if self._anthropic is None:
            self._anthropic = create_anthropic_client(self.inference)
        return self._anthropic

    async def aclose(self) -> None:
        if self._anthropic is not None:
            await self._anthropic.close()
        if self._openai is not None:
            await self._openai.close()

    @overload
    async def create_embedding(
        self, *, encoding_format: Literal['base64'], **request: Unpack[_EmbeddingParams]
    ) -> Base64EmbeddingResponse: ...
    @overload
    async def create_embedding(
        self,
        *,
        encoding_format: Literal['float'] = 'float',
        **request: Unpack[_EmbeddingParams],
    ) -> CreateEmbeddingResponse: ...
    @overload
    async def create_embedding(
        self,
        *,
        encoding_format: Literal['float', 'base64'],
        **request: Unpack[_EmbeddingParams],
    ) -> CreateEmbeddingResponse | Base64EmbeddingResponse: ...
    async def create_embedding(
        self, **request
    ) -> CreateEmbeddingResponse | Base64EmbeddingResponse:
        response = await self.openai_client.embeddings.with_raw_response.create(
            **request
        )
        if request.get('encoding_format') == 'base64':
            result = response.parse(to=Base64EmbeddingResponse)
        else:
            result = response.parse(to=CreateEmbeddingResponse)
        if gateway_signed_json(self.inference.options):
            result.id = response.headers['inference-id'].strip()
        return result

    async def generate_image(self, **request: Unpack[_ImageParams]) -> ImagesResponse:
        response = await self.openai_client.images.with_raw_response.generate(**request)
        result = response.parse(to=ImagesResponse)
        if gateway_signed_json(self.inference.options):
            result.id = response.headers['inference-id'].strip()
        return result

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
            self.inference,
            state,
            questions,
            model=model,
            response_model=response_model,
            **options,
        )


class _OwnedStream(httpx2.AsyncByteStream):
    """Keep the connection open until the provider stream closes."""

    def __init__(
        self, stream: httpx2.AsyncByteStream, close: Callable[[], Awaitable[None]]
    ):
        self.stream = stream
        self.close = close

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self.stream:
            yield chunk

    async def aclose(self) -> None:
        try:
            await self.stream.aclose()
        finally:
            await self.close()


async def call_provider[T](
    inference: Inference,
    call: Callable[[ProviderResources], Awaitable[T]],
    *,
    owned_transport: httpx.AsyncClient | None = None,
) -> T:
    providers = ProviderResources(inference)

    async def close():
        await providers.aclose()
        if owned_transport is not None:
            await owned_transport.aclose()

    streaming = False
    try:
        result = await call(providers)
        if isinstance(result, (openai.AsyncStream, ant.AsyncStream)):
            response = result.response
            assert isinstance(response.stream, httpx2.AsyncByteStream)
            response.stream = _OwnedStream(response.stream, close)
            streaming = True
        return result
    finally:
        if not streaming:
            await close()
