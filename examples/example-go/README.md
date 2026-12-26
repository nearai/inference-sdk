# Go examples

Follow the [setup instructions](../README.md#go-setup), then run these
commands from `examples/example-go`. See [configuration](../README.md#configuration)
for the API key, model and Gateway URL.

## Inspect a deployment

These commands work without an API key.

| Example | Command |
| --- | --- |
| [Model attestation](cmd/verify-model-attestation/main.go) | `go run ./cmd/verify-model-attestation` |
| [Golden Measurements](cmd/verify-golden-measurements/main.go) | `go run ./cmd/verify-golden-measurements` |
| [Offline verification](cmd/verify-offline/main.go) | `go run ./cmd/verify-offline` |
| [Cache reuse](cmd/cache-reuse/main.go) | `go run ./cmd/cache-reuse` |

## Send inference requests

Set `NEARAI_API_KEY`. For [System One](../README.md#system-one-images), also set
`NEARAI_MODEL`. See [what gets verified](../README.md#what-gets-verified)
for receipt and streaming behavior. The [post-quantum Chat settings](../README.md#post-quantum-chat)
apply to **Chat** and **Standalone Chat**. The step-by-step example uses Ed25519.

| Example | Command |
| --- | --- |
| [Chat](cmd/chat-completions/main.go) | `go run ./cmd/chat-completions` |
| [Standalone Chat](cmd/chat-completions-standalone/main.go) | `go run ./cmd/chat-completions-standalone` |
| [Standalone Chat, step by step](cmd/chat-completions-standalone-detailed/main.go) | `go run ./cmd/chat-completions-standalone-detailed` |
| [Verify a Chat receipt offline](cmd/verify-offline/main.go) | `go run ./cmd/verify-offline --chat` |
| [Chat with OpenAI](cmd/chat-completions-with-openai-sdk/main.go) | `go run ./cmd/chat-completions-with-openai-sdk` |
| [Embeddings](cmd/embeddings/main.go) | `go run ./cmd/embeddings` |
| [Image generation](cmd/image-generation/main.go) | `go run ./cmd/image-generation` |
| [Embeddings with OpenAI](cmd/embeddings-with-openai-sdk/main.go) | `go run ./cmd/embeddings-with-openai-sdk` |
| [Responses](cmd/responses/main.go) | `go run ./cmd/responses` |
| [Responses with OpenAI](cmd/responses-with-openai-sdk/main.go) | `go run ./cmd/responses-with-openai-sdk` |
| [Messages](cmd/messages/main.go) | `go run ./cmd/messages` |
| [Messages with Anthropic](cmd/messages-with-anthropic-sdk/main.go) | `go run ./cmd/messages-with-anthropic-sdk` |
| [System One](cmd/systemone/main.go) | `go run ./cmd/systemone` |

## Local checks

```sh
go vet ./...
go test -race ./...
go build ./...
```
