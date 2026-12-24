# Go examples

Follow the [setup instructions](../README.md#go-setup), then run these
commands from `examples/example-go`. See [configuration](../README.md#configuration)
for model and transport options.

## Inspect a deployment

These commands work without an API key.

| Example | Command |
| --- | --- |
| [Model attestation](gateway/verify-model-attestation/main.go) | `go run ./gateway/verify-model-attestation` |
| [Golden Measurements](gateway/verify-golden-measurements/main.go) | `go run ./gateway/verify-golden-measurements` |
| [Offline verification](gateway/verify-offline/main.go) | `go run ./gateway/verify-offline` |
| [Cache reuse](gateway/cache-reuse/main.go) | `go run ./gateway/cache-reuse` |
| [Models](gateway/models/main.go) | `go run ./gateway/models` |

## Send inference requests

Set `NEARAI_API_KEY`. For [System One](../README.md#system-one-images), also set
`NEARAI_MODEL`. See [what gets verified](../README.md#what-gets-verified)
for receipt and streaming behavior.

| Example | Command |
| --- | --- |
| [Chat](gateway/chat-completions/main.go) | `go run ./gateway/chat-completions` |
| [Standalone Chat (JSON)](gateway/chat-completions-standalone/main.go) | `go run ./gateway/chat-completions-standalone` |
| [Standalone Chat (streaming)](gateway/chat-completions-standalone-stream/main.go) | `go run ./gateway/chat-completions-standalone-stream` |
| [Chat with OpenAI](gateway/chat-completions-with-openai-sdk/main.go) | `go run ./gateway/chat-completions-with-openai-sdk` |
| [Embeddings](gateway/embeddings/main.go) | `go run ./gateway/embeddings` |
| [Embeddings with OpenAI](gateway/embeddings-with-openai-sdk/main.go) | `go run ./gateway/embeddings-with-openai-sdk` |
| [Responses](gateway/responses/main.go) | `go run ./gateway/responses` |
| [Responses with OpenAI](gateway/responses-with-openai-sdk/main.go) | `go run ./gateway/responses-with-openai-sdk` |
| [Messages](gateway/messages/main.go) | `go run ./gateway/messages` |
| [Messages with Anthropic](gateway/messages-with-anthropic-sdk/main.go) | `go run ./gateway/messages-with-anthropic-sdk` |
| [System One](gateway/systemone/main.go) | `go run ./gateway/systemone` |

`go run .` runs the OpenAI Chat example.

## Local checks

```sh
go vet ./...
go test -race ./...
go build ./...
```
