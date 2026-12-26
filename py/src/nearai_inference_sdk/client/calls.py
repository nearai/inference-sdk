"""Expose creation methods from the provider SDKs on the Gateway client."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from functools import cached_property

import httpx

from ..inference.execute import Inference
from ..providers.resources import ProviderResources, call_provider
from ..types.inference_client import VerifiedCompletionResult
from .receipts import Receipts


@dataclass(frozen=True, slots=True)
class _CreateResource[Create]:
    create: Create


@dataclass(frozen=True, slots=True)
class _Chat[Create]:
    completions: _CreateResource[Create]


@dataclass(frozen=True, slots=True)
class _Images[Generate]:
    generate: Generate


class _Calls:
    def __init__(self, inference: Inference, receipts: Receipts):
        self._receipts = receipts
        self._inference = inference
        self.system_one = ProviderResources(inference).system_one

    def _method[**Params, Result](
        self,
        resolve: Callable[[ProviderResources], Callable[Params, Awaitable[Result]]],
    ) -> Callable[Params, Awaitable[Result]]:
        async def create(*args: Params.args, **kwargs: Params.kwargs) -> Result:
            return await call_provider(
                self._inference, lambda api: resolve(api)(*args, **kwargs)
            )

        return create

    @cached_property
    def chat(self):
        return _Chat(
            _CreateResource(
                self._method(lambda api: api.openai_client.chat.completions.create)
            )
        )

    @cached_property
    def embeddings(self):
        return _CreateResource(self._method(lambda api: api.create_embedding))

    @cached_property
    def images(self):
        return _Images(self._method(lambda api: api.generate_image))

    @cached_property
    def responses(self):
        return _CreateResource(
            self._method(lambda api: api.openai_client.responses.create)
        )

    @cached_property
    def messages(self):
        return _CreateResource(
            self._method(lambda api: api.anthropic_client.messages.create)
        )

    async def send(self, request: httpx.Request) -> httpx.Response:
        return await self._inference.send(request)

    async def verify_response(self, id: str) -> VerifiedCompletionResult:
        return await self._receipts.verify(id)
