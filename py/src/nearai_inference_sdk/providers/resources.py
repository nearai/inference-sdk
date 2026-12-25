"""Shared creation methods for the client and standalone calls."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from typing import TypedDict, Unpack, overload

import anthropic as ant
import httpx
import httpx2
import openai
import typesafe_sdk as typesafe
from pydantic import BaseModel

from ..inference.execute import Inference
from ..types.systemone import SystemOneDecision
from .anthropic import create_anthropic_client
from .openai import create_openai_client
from .typesafe import create_decision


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
