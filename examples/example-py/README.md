# Python examples

Follow the [setup instructions](../README.md#python-setup), then run these
commands from `examples/example-py`. See [configuration](../README.md#configuration)
for model and transport options.

## Inspect a deployment

These commands work without an API key.

| Example | Command |
| --- | --- |
| [Model attestation](gateway/verify_model_attestation.py) | `uv run python -m gateway.verify_model_attestation` |
| [Golden Measurements](gateway/verify_golden_measurements.py) | `uv run python -m gateway.verify_golden_measurements` |
| [Offline verification](gateway/verify_offline.py) | `uv run python -m gateway.verify_offline` |
| [Cache reuse](gateway/cache_reuse.py) | `uv run python -m gateway.cache_reuse` |
| [Models](gateway/models.py) | `uv run python -m gateway.models` |

## Send inference requests

Set `NEARAI_API_KEY`. For [System One](../README.md#system-one-images), also set
`NEARAI_MODEL`. See [what gets verified](../README.md#what-gets-verified)
for receipt and streaming behavior.

| Example | Command |
| --- | --- |
| [Chat](gateway/chat_completions.py) | `uv run python -m gateway.chat_completions` |
| [Standalone Chat (JSON)](gateway/chat_completions_standalone.py) | `uv run python -m gateway.chat_completions_standalone` |
| [Standalone Chat (streaming)](gateway/chat_completions_standalone_stream.py) | `uv run python -m gateway.chat_completions_standalone_stream` |
| [Chat with OpenAI](gateway/chat_completions_with_openai_sdk.py) | `uv run python -m gateway.chat_completions_with_openai_sdk` |
| [Embeddings](gateway/embeddings.py) | `uv run python -m gateway.embeddings` |
| [Embeddings with OpenAI](gateway/embeddings_with_openai_sdk.py) | `uv run python -m gateway.embeddings_with_openai_sdk` |
| [Responses](gateway/responses.py) | `uv run python -m gateway.responses` |
| [Responses with OpenAI](gateway/responses_with_openai_sdk.py) | `uv run python -m gateway.responses_with_openai_sdk` |
| [Messages](gateway/messages.py) | `uv run python -m gateway.messages` |
| [Messages with Anthropic](gateway/messages_with_anthropic_sdk.py) | `uv run python -m gateway.messages_with_anthropic_sdk` |
| [System One](gateway/systemone.py) | `uv run python -m gateway.systemone` |
| [System One with TypeSafe](gateway/systemone_with_typesafe_sdk.py) | `uv run python -m gateway.systemone_with_typesafe_sdk` |

## Local checks

```sh
uv run python -m compileall -q gateway utils
```
