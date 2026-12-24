# TypeScript examples

Follow the [setup instructions](../README.md#javascript-setup), then run these
commands from `examples/example-js`. See [configuration](../README.md#configuration)
for the API key, model and Gateway URL.

## Inspect a deployment

These commands work without an API key.

| Example | Command |
| --- | --- |
| [Model attestation](src/verify-model-attestation.ts) | `node src/verify-model-attestation.ts` |
| [Golden Measurements](src/verify-golden-measurements.ts) | `node src/verify-golden-measurements.ts` |
| [Offline verification](src/verify-offline.ts) | `node src/verify-offline.ts` |
| [Cache reuse](src/cache-reuse.ts) | `node src/cache-reuse.ts` |
| [Models](src/models.ts) | `node src/models.ts` |

## Send inference requests

Set `NEARAI_API_KEY`. For [System One](../README.md#system-one-images), also set
`NEARAI_MODEL`. See [what gets verified](../README.md#what-gets-verified)
for receipt and streaming behavior.

| Example | Command |
| --- | --- |
| [Chat](src/chat-completions.ts) | `node src/chat-completions.ts` |
| [Standalone Chat](src/chat-completions-standalone.ts) | `node src/chat-completions-standalone.ts` |
| [Chat with OpenAI](src/chat-completions-with-openai-sdk.ts) | `node src/chat-completions-with-openai-sdk.ts` |
| [Embeddings](src/embeddings.ts) | `node src/embeddings.ts` |
| [Embeddings with OpenAI](src/embeddings-with-openai-sdk.ts) | `node src/embeddings-with-openai-sdk.ts` |
| [Responses](src/responses.ts) | `node src/responses.ts` |
| [Responses with OpenAI](src/responses-with-openai-sdk.ts) | `node src/responses-with-openai-sdk.ts` |
| [Messages](src/messages.ts) | `node src/messages.ts` |
| [Messages with Anthropic](src/messages-with-anthropic-sdk.ts) | `node src/messages-with-anthropic-sdk.ts` |
| [System One](src/systemone.ts) | `node src/systemone.ts` |
| [System One with TypeSafe](src/systemone-with-typesafe-sdk.ts) | `node src/systemone-with-typesafe-sdk.ts` |

`pnpm start:chat-completions` runs the native Chat example.

## Local checks

```sh
pnpm check
```
