# TypeScript examples

Follow the [setup instructions](../README.md#javascript-setup), then run these
commands from `examples/example-js`. See [configuration](../README.md#configuration)
for model and transport options.

## Inspect a deployment

These commands work without an API key.

| Example | Command |
| --- | --- |
| [Model attestation](gateway/verify-model-attestation.ts) | `node gateway/verify-model-attestation.ts` |
| [Golden Measurements](gateway/verify-golden-measurements.ts) | `node gateway/verify-golden-measurements.ts` |
| [Cache reuse](gateway/cache-reuse.ts) | `node gateway/cache-reuse.ts` |
| [Models](gateway/models.ts) | `node gateway/models.ts` |

## Send inference requests

Set `NEARAI_API_KEY`. For [System One](../README.md#system-one-images), also set
`NEARAI_MODEL`. See [what gets verified](../README.md#what-gets-verified)
for receipt and streaming behavior.

| Example | Command |
| --- | --- |
| [Chat](gateway/chat-completions.ts) | `node gateway/chat-completions.ts` |
| [Standalone Chat](gateway/chat-completions-bare.ts) | `node gateway/chat-completions-bare.ts` |
| [Manual Chat](gateway/chat-completions-manual.ts) | `node gateway/chat-completions-manual.ts` |
| [Chat with OpenAI](gateway/chat-completions-with-openai-sdk.ts) | `node gateway/chat-completions-with-openai-sdk.ts` |
| [Embeddings](gateway/embeddings.ts) | `node gateway/embeddings.ts` |
| [Embeddings with OpenAI](gateway/embeddings-with-openai-sdk.ts) | `node gateway/embeddings-with-openai-sdk.ts` |
| [Responses](gateway/responses.ts) | `node gateway/responses.ts` |
| [Responses with OpenAI](gateway/responses-with-openai-sdk.ts) | `node gateway/responses-with-openai-sdk.ts` |
| [Messages](gateway/messages.ts) | `node gateway/messages.ts` |
| [Messages with Anthropic](gateway/messages-with-anthropic-sdk.ts) | `node gateway/messages-with-anthropic-sdk.ts` |
| [System One](gateway/systemone.ts) | `node gateway/systemone.ts` |
| [System One with TypeSafe](gateway/systemone-with-typesafe-sdk.ts) | `node gateway/systemone-with-typesafe-sdk.ts` |

`pnpm start:chat-completions` runs the native Chat example.

## Offline verification

Run [`prepare`](gateway/verify-offline.ts) online, then `verify` offline.
Use [trusted archives](../README.md#offline-verification) only.

```sh
node gateway/verify-offline.ts prepare evidence.bin
node gateway/verify-offline.ts verify evidence.bin
```

## Local checks

```sh
pnpm check
```
