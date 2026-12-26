# TypeScript examples

Follow the [setup instructions](../README.md#javascript-setup), then run these
commands from `examples/example-js`. See [configuration](../README.md#configuration)
for the API key, model and Gateway URL.

## Inspect a deployment

These commands work without an API key.

| Example | Command |
| --- | --- |
| [Model attestation](verify-model-attestation.ts) | `node verify-model-attestation.ts` |
| [Golden Measurements](verify-golden-measurements.ts) | `node verify-golden-measurements.ts` |
| [Offline verification](verify-offline.ts) | `node verify-offline.ts` |
| [Cache reuse](cache-reuse.ts) | `node cache-reuse.ts` |

## Send inference requests

Set `NEARAI_API_KEY`. For [System One](../README.md#system-one-images), also set
`NEARAI_MODEL`. See [what gets verified](../README.md#what-gets-verified)
for receipt and streaming behavior. The [post-quantum Chat settings](../README.md#post-quantum-chat)
apply to **Chat** and **Standalone Chat**. The step-by-step example uses Ed25519.

| Example | Command |
| --- | --- |
| [Chat](chat-completions.ts) | `node chat-completions.ts` |
| [Standalone Chat](chat-completions-standalone.ts) | `node chat-completions-standalone.ts` |
| [Standalone Chat, step by step](chat-completions-standalone-detailed.ts) | `node chat-completions-standalone-detailed.ts` |
| [Verify a Chat receipt offline](verify-offline.ts) | `node verify-offline.ts --chat` |
| [Chat with OpenAI](chat-completions-with-openai-sdk.ts) | `node chat-completions-with-openai-sdk.ts` |
| [Embeddings](embeddings.ts) | `node embeddings.ts` |
| [Image generation](image-generation.ts) | `node image-generation.ts` |
| [Embeddings with OpenAI](embeddings-with-openai-sdk.ts) | `node embeddings-with-openai-sdk.ts` |
| [Responses](responses.ts) | `node responses.ts` |
| [Responses with OpenAI](responses-with-openai-sdk.ts) | `node responses-with-openai-sdk.ts` |
| [Messages](messages.ts) | `node messages.ts` |
| [Messages with Anthropic](messages-with-anthropic-sdk.ts) | `node messages-with-anthropic-sdk.ts` |
| [System One](systemone.ts) | `node systemone.ts` |
| [System One with TypeSafe](systemone-with-typesafe-sdk.ts) | `node systemone-with-typesafe-sdk.ts` |

## Local checks

```sh
pnpm check
```
