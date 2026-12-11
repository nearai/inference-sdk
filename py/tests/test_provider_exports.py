import anthropic
import openai as upstream_openai
import typesafe_sdk

from nearai_inference_sdk import ant, openai, typesafe


def test_provider_names_resolve_to_the_official_modules():
    assert openai is upstream_openai
    assert ant is anthropic
    assert typesafe is typesafe_sdk
