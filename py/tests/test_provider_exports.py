import anthropic
import openai as upstream_openai
import typesafe_sdk

from nearai_inference_sdk import ant, openai, typesafe


def test_namespaces_reexport_the_public_provider_apis():
    for namespace, upstream in (
        (openai, upstream_openai),
        (ant, anthropic),
        (typesafe, typesafe_sdk),
    ):
        for name in upstream.__all__:
            assert name in namespace.__all__
            assert getattr(namespace, name) is getattr(upstream, name)
