"""Standalone inference without deployment verification or session state."""

from collections.abc import Mapping
from typing import Literal, Unpack, overload

import typesafe_sdk as typesafe
from anthropic.types import message_create_params as messages
from openai.types.chat import completion_create_params as chat
from openai.types.responses import response_create_params as responses
from pydantic import BaseModel

from ..providers.resources import (
    _EmbeddingParams,
    _ImageParams,
    _RequestOptions,
    _SystemOneOptions,
)
from ..types.inference_client import (
    Base64EmbeddingResponse,
    ChatCompletion,
    ChatCompletionsStream,
    CreateEmbeddingResponse,
    ImagesResponse,
    Message,
    MessagesStream,
    Response,
    ResponsesStream,
)
from ..types.systemone import SystemOneDecision
from .options import (
    ChatCompletionOptions,
    EmbeddingOptions,
    ImageGenerationOptions,
    MessageOptions,
    ResponseOptions,
    SystemOneOptions,
)
from .standalone import standalone


class _ChatParams(chat.CompletionCreateParamsBase, _RequestOptions):
    pass


class _ResponseParams(responses.ResponseCreateParamsBase, _RequestOptions):
    pass


class _MessageParams(messages.MessageCreateParamsBase, _RequestOptions):
    pass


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
    return await standalone(
        options, lambda api: api.openai_client.chat.completions.create(**request)
    )


@overload
async def create_embedding(
    *,
    options: EmbeddingOptions | None = None,
    encoding_format: Literal['base64'],
    **request: Unpack[_EmbeddingParams],
) -> Base64EmbeddingResponse: ...
@overload
async def create_embedding(
    *,
    options: EmbeddingOptions | None = None,
    encoding_format: Literal['float'] = 'float',
    **request: Unpack[_EmbeddingParams],
) -> CreateEmbeddingResponse: ...
@overload
async def create_embedding(
    *,
    options: EmbeddingOptions | None = None,
    encoding_format: Literal['float', 'base64'],
    **request: Unpack[_EmbeddingParams],
) -> CreateEmbeddingResponse | Base64EmbeddingResponse: ...
async def create_embedding(
    *, options: EmbeddingOptions | None = None, **request
) -> CreateEmbeddingResponse | Base64EmbeddingResponse:
    """Create embeddings and return their receipt ID."""
    return await standalone(options, lambda api: api.create_embedding(**request))


async def generate_image(
    *, options: ImageGenerationOptions | None = None, **request: Unpack[_ImageParams]
) -> ImagesResponse:
    """Generate images and return their receipt ID."""
    return await standalone(options, lambda api: api.generate_image(**request))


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
    return await standalone(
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
    return await standalone(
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
    return await standalone(
        options, lambda api: api.system_one(state, questions, model=model, **kwargs)
    )
