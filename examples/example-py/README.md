# Python examples

Follow the [setup instructions](../README.md#python-setup), then run these
commands from `examples/example-py`. See [configuration](../README.md#configuration)
for the API key, model and Gateway URL.

## Inspect a deployment

These commands work without an API key.

| Example | Command |
| --- | --- |
| [Model attestation](src/verify_model_attestation.py) | `uv run python -m src.verify_model_attestation` |
| [Golden Measurements](src/verify_golden_measurements.py) | `uv run python -m src.verify_golden_measurements` |
| [Offline verification](src/verify_offline.py) | `uv run python -m src.verify_offline` |
| [Cache reuse](src/cache_reuse.py) | `uv run python -m src.cache_reuse` |
| [Models](src/models.py) | `uv run python -m src.models` |

## Send inference requests

Set `NEARAI_API_KEY`. For [System One](../README.md#system-one-images), also set
`NEARAI_MODEL`. See [what gets verified](../README.md#what-gets-verified)
for receipt and streaming behavior.

| Example | Command |
| --- | --- |
| [Chat](src/chat_completions.py) | `uv run python -m src.chat_completions` |
| [Standalone Chat](src/chat_completions_standalone.py) | `uv run python -m src.chat_completions_standalone` |
| [Chat with OpenAI](src/chat_completions_with_openai_sdk.py) | `uv run python -m src.chat_completions_with_openai_sdk` |
| [Embeddings](src/embeddings.py) | `uv run python -m src.embeddings` |
| [Embeddings with OpenAI](src/embeddings_with_openai_sdk.py) | `uv run python -m src.embeddings_with_openai_sdk` |
| [Responses](src/responses.py) | `uv run python -m src.responses` |
| [Responses with OpenAI](src/responses_with_openai_sdk.py) | `uv run python -m src.responses_with_openai_sdk` |
| [Messages](src/messages.py) | `uv run python -m src.messages` |
| [Messages with Anthropic](src/messages_with_anthropic_sdk.py) | `uv run python -m src.messages_with_anthropic_sdk` |
| [System One](src/systemone.py) | `uv run python -m src.systemone` |
| [System One with TypeSafe](src/systemone_with_typesafe_sdk.py) | `uv run python -m src.systemone_with_typesafe_sdk` |

## Local checks

```sh
uv run python -m compileall -q src utils
```
