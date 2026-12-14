import anthropic
import openai as upstream_openai
import typesafe_sdk

import nearai_inference_sdk as sdk
from nearai_inference_sdk import ant, openai, typesafe


def test_provider_names_resolve_to_the_official_modules():
    assert openai is upstream_openai
    assert ant is anthropic
    assert typesafe is typesafe_sdk


def test_root_aliases_use_official_request_and_response_types():
    assert sdk.ChatCompletionsCreateParams is openai.types.chat.CompletionCreateParams
    assert sdk.ChatCompletion is openai.types.chat.ChatCompletion
    assert sdk.ResponsesCreateParams is openai.types.responses.ResponseCreateParams
    assert sdk.Response is openai.types.responses.Response
    assert sdk.MessagesCreateParams is ant.types.MessageCreateParams
    assert sdk.Message is ant.types.Message
