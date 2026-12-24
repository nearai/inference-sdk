"""Standalone inference without deployment verification or session state."""

from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from typing import Literal, Unpack, overload

import anthropic as ant
import httpx2
import openai
import typesafe_sdk as typesafe
from anthropic.types import message_create_params as messages
from openai.types import EmbeddingCreateParams
from openai.types.chat import completion_create_params as chat
from openai.types.responses import response_create_params as responses
from pydantic import BaseModel
from typing_extensions import TypedDict

from ..receipts.records import Receipts
from ..types.inference_client import (
    ChatCompletion,
    ChatCompletionsStream,
    CreateEmbeddingResponse,
    Message,
    MessagesStream,
    Response,
    ResponsesStream,
)
from ..types.systemone import SystemOneDecision
from .execute import Inference, _SystemOneOptions
from .options import (
    ChatCompletionOptions,
    EmbeddingOptions,
    InferenceOptions,
    MessageOptions,
    ResponseOptions,
    SystemOneOptions,
    standalone_options,
)
from .protocol import StandaloneRoute


# The provider request-body types omit their per-call HTTP options.
class _RequestOptions(TypedDict, total=False):
    extra_headers: Mapping[str, str] | None
    extra_query: Mapping[str, object] | None
    extra_body: Mapping[str, object] | None
    timeout: float | httpx2.Timeout | None


class _ChatParams(chat.CompletionCreateParamsBase, _RequestOptions):
    pass


class _EmbeddingParams(EmbeddingCreateParams, _RequestOptions):
    pass


class _ResponseParams(responses.ResponseCreateParamsBase, _RequestOptions):
    pass


class _MessageParams(messages.MessageCreateParamsBase, _RequestOptions):
    pass


class _OwnedStream(httpx2.AsyncByteStream):
    """Keep the connection open until the provider stream closes."""

    def __init__(self, stream: httpx2.AsyncByteStream, owner: Inference):
        self.stream = stream
        self.owner = owner

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self.stream:
            yield chunk

    async def aclose(self) -> None:
        try:
            await self.stream.aclose()
        finally:
            await self.owner.aclose()


async def _one_shot[T](
    options: InferenceOptions | None, call: Callable[[Inference], Awaitable[T]]
) -> T:
    settings = standalone_options(options)
    receipts = Receipts(0, settings.receipt)
    inference = Inference(StandaloneRoute(settings), receipts)
    streaming = False
    try:
        result = await call(inference)
        if isinstance(result, (openai.AsyncStream, ant.AsyncStream)):
            response = result.response
            assert isinstance(response.stream, httpx2.AsyncByteStream)
            response.stream = _OwnedStream(response.stream, inference)
            streaming = True
        return result
    finally:
        if not streaming:
            await inference.aclose()


@overload
async def create_chat_completion(
    *,
    stream: Literal[False] = False,
    options: ChatCompletionOptions | None = None,
    **request: Unpack[_ChatParams],
) -> ChatCompletion: ...
@overload
async def create_chat_completion(
    *,
    stream: Literal[True],
    options: ChatCompletionOptions | None = None,
    **request: Unpack[_ChatParams],
) -> ChatCompletionsStream: ...
@overload
async def create_chat_completion(
    *,
    stream: bool,
    options: ChatCompletionOptions | None = None,
    **request: Unpack[_ChatParams],
) -> ChatCompletion | ChatCompletionsStream: ...
async def create_chat_completion(
    *, options: ChatCompletionOptions | None = None, **request
) -> ChatCompletion | ChatCompletionsStream:
    """Send one OpenAI Chat Completions request."""
    return await _one_shot(
        options, lambda api: api.openai_client.chat.completions.create(**request)
    )


async def create_embedding(
    *, options: EmbeddingOptions | None = None, **request: Unpack[_EmbeddingParams]
) -> CreateEmbeddingResponse:
    """Create embeddings with the native OpenAI response format."""
    return await _one_shot(
        options, lambda api: api.openai_client.embeddings.create(**request)
    )


@overload
async def create_response(
    *,
    stream: Literal[False] = False,
    options: ResponseOptions | None = None,
    **request: Unpack[_ResponseParams],
) -> Response: ...
@overload
async def create_response(
    *,
    stream: Literal[True],
    options: ResponseOptions | None = None,
    **request: Unpack[_ResponseParams],
) -> ResponsesStream: ...
@overload
async def create_response(
    *,
    stream: bool,
    options: ResponseOptions | None = None,
    **request: Unpack[_ResponseParams],
) -> Response | ResponsesStream: ...
async def create_response(
    *, options: ResponseOptions | None = None, **request
) -> Response | ResponsesStream:
    """Send one OpenAI Responses request."""
    return await _one_shot(
        options, lambda api: api.openai_client.responses.create(**request)
    )


@overload
async def create_message(
    *,
    stream: Literal[False] = False,
    options: MessageOptions | None = None,
    **request: Unpack[_MessageParams],
) -> Message: ...
@overload
async def create_message(
    *,
    stream: Literal[True],
    options: MessageOptions | None = None,
    **request: Unpack[_MessageParams],
) -> MessagesStream: ...
@overload
async def create_message(
    *,
    stream: bool,
    options: MessageOptions | None = None,
    **request: Unpack[_MessageParams],
) -> Message | MessagesStream: ...
async def create_message(
    *, options: MessageOptions | None = None, **request
) -> Message | MessagesStream:
    """Send one Anthropic Messages request."""
    return await _one_shot(
        options, lambda api: api.anthropic_client.messages.create(**request)
    )


@overload
async def system_one(
    state: typesafe.Content,
    questions: Mapping[str, typesafe.Question],
    *,
    model: str,
    response_model: None = None,
    options: SystemOneOptions | None = None,
    **kwargs: Unpack[_SystemOneOptions],
) -> SystemOneDecision: ...
@overload
async def system_one[Result: BaseModel](
    state: typesafe.Content,
    questions: Mapping[str, typesafe.Question],
    *,
    model: str,
    response_model: type[Result],
    options: SystemOneOptions | None = None,
    **kwargs: Unpack[_SystemOneOptions],
) -> Result: ...
async def system_one(
    state: typesafe.Content,
    questions: Mapping[str, typesafe.Question],
    *,
    model: str,
    options: SystemOneOptions | None = None,
    **kwargs,
) -> BaseModel:
    """Return a TypeSafe decision and its receipt ID."""
    return await _one_shot(
        options, lambda api: api.system_one(state, questions, model=model, **kwargs)
    )
