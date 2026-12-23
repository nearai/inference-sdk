"""Expose creation methods from the provider SDKs on the Gateway client."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cached_property

import httpx

from ...inference.execute import Inference
from ...types.inference_client import VerifiedCompletionResult


@dataclass(frozen=True, slots=True)
class _CreateResource[Create]:
    create: Create


@dataclass(frozen=True, slots=True)
class _Chat[Create]:
    completions: _CreateResource[Create]


class _Calls:
    def __init__(self, inference: Inference):
        self._inference = inference
        self.system_one = inference.system_one

    @cached_property
    def chat(self):
        return _Chat(
            _CreateResource(self._inference.openai_client.chat.completions.create)
        )

    @cached_property
    def embeddings(self):
        return _CreateResource(self._inference.openai_client.embeddings.create)

    @cached_property
    def responses(self):
        return _CreateResource(self._inference.openai_client.responses.create)

    @cached_property
    def messages(self):
        return _CreateResource(self._inference.anthropic_client.messages.create)

    async def send(self, request: httpx.Request) -> httpx.Response:
        return await self._inference.send(request)

    async def verify_response(self, id: str) -> VerifiedCompletionResult:
        return await self._inference.receipts.verify(id)
