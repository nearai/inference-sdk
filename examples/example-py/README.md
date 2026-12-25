# Python examples

Follow the [setup instructions](../README.md#python-setup), then run these
commands from `examples/example-py`. See [configuration](../README.md#configuration)
for the API key, model and Gateway URL.

## Inspect a deployment

These commands work without an API key.

| Example | Command |
| --- | --- |
| [Model attestation](verify_model_attestation.py) | `uv run verify_model_attestation.py` |
| [Golden Measurements](verify_golden_measurements.py) | `uv run verify_golden_measurements.py` |
| [Offline verification](verify_offline.py) | `uv run verify_offline.py` |
| [Cache reuse](cache_reuse.py) | `uv run cache_reuse.py` |

## Send inference requests

Set `NEARAI_API_KEY`. For [System One](../README.md#system-one-images), also set
`NEARAI_MODEL`. See [what gets verified](../README.md#what-gets-verified)
for receipt and streaming behavior.

| Example | Command |
| --- | --- |
| [Chat](chat_completions.py) | `uv run chat_completions.py` |
| [Standalone Chat](chat_completions_standalone.py) | `uv run chat_completions_standalone.py` |
| [Verify a Chat receipt offline](verify_offline.py) | `uv run verify_offline.py --chat` |
| [Chat with OpenAI](chat_completions_with_openai_sdk.py) | `uv run chat_completions_with_openai_sdk.py` |
| [Embeddings](embeddings.py) | `uv run embeddings.py` |
| [Embeddings with OpenAI](embeddings_with_openai_sdk.py) | `uv run embeddings_with_openai_sdk.py` |
| [Responses](responses.py) | `uv run responses.py` |
| [Responses with OpenAI](responses_with_openai_sdk.py) | `uv run responses_with_openai_sdk.py` |
| [Messages](messages.py) | `uv run messages.py` |
| [Messages with Anthropic](messages_with_anthropic_sdk.py) | `uv run messages_with_anthropic_sdk.py` |
| [System One](systemone.py) | `uv run systemone.py` |
| [System One with TypeSafe](systemone_with_typesafe_sdk.py) | `uv run systemone_with_typesafe_sdk.py` |

For [post-quantum Chat](../../py/docs/verification-guide.md#use-a-post-quantum-profile),
use a model that supports the chosen profile. Add `signing_algo='ml-dsa-65'`
or `signing_algo='ml-dsa-87'` to the client. In the standalone example,
pass the algorithm and `model_key_mode='ephemeral'` to `VerifyDeploymentOptions`.
The existing Chat options use the verified key for both requests.

## Local checks

```sh
uv run python -m compileall -q *.py utils
```
