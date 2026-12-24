# Go examples

Follow the [setup instructions](../README.md#go-setup), then run these
commands from `examples/example-go`. See [configuration](../README.md#configuration)
for the API key, model and Gateway URL.

## Inspect a deployment

These commands work without an API key.

| Example | Command |
| --- | --- |
| [Model attestation](src/verify-model-attestation/main.go) | `go run ./src/verify-model-attestation` |
| [Golden Measurements](src/verify-golden-measurements/main.go) | `go run ./src/verify-golden-measurements` |
| [Offline verification](src/verify-offline/main.go) | `go run ./src/verify-offline` |
| [Cache reuse](src/cache-reuse/main.go) | `go run ./src/cache-reuse` |
| [Models](src/models/main.go) | `go run ./src/models` |

## Send inference requests

Set `NEARAI_API_KEY`. For [System One](../README.md#system-one-images), also set
`NEARAI_MODEL`. See [what gets verified](../README.md#what-gets-verified)
for receipt and streaming behavior.

| Example | Command |
| --- | --- |
| [Chat](src/chat-completions/main.go) | `go run ./src/chat-completions` |
| [Standalone Chat](src/chat-completions-standalone/main.go) | `go run ./src/chat-completions-standalone` |
| [Chat with OpenAI](src/chat-completions-with-openai-sdk/main.go) | `go run ./src/chat-completions-with-openai-sdk` |
| [Embeddings](src/embeddings/main.go) | `go run ./src/embeddings` |
| [Embeddings with OpenAI](src/embeddings-with-openai-sdk/main.go) | `go run ./src/embeddings-with-openai-sdk` |
| [Responses](src/responses/main.go) | `go run ./src/responses` |
| [Responses with OpenAI](src/responses-with-openai-sdk/main.go) | `go run ./src/responses-with-openai-sdk` |
| [Messages](src/messages/main.go) | `go run ./src/messages` |
| [Messages with Anthropic](src/messages-with-anthropic-sdk/main.go) | `go run ./src/messages-with-anthropic-sdk` |
| [System One](src/systemone/main.go) | `go run ./src/systemone` |

`go run .` runs the OpenAI Chat example.

## Local checks

```sh
go vet ./...
go test -race ./...
go build ./...
```
