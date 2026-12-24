# Go examples

Use Go 1.27.0 or later. Only inference examples need `NEARAI_API_KEY`.
See the [shared guide](../README.md) for setup.

| Command | Demonstrates |
| --- | --- |
| `go run ./gateway/verify-model-attestation` | Fetch a model attestation and pass it to `VerifyModelAttestation` with its collateral |
| `go run ./gateway/verify-golden-measurements` | Use `InferenceClient` to check the Gateway and model against the signed Golden Measurements catalog |
| `go run ./gateway/chat-completions` | Native Chat JSON/SSE, E2EE, and receipts |
| `go run ./gateway/chat-completions-bare` | Standalone Gateway and model verification, online Golden Measurements, pinned TLS, E2EE, and exact ciphertext receipts |
| `go run ./gateway/chat-completions-with-openai-sdk` | Official OpenAI Chat JSON/SSE through the verified transport, with E2EE |
| `go run ./gateway/image-generation` | Generate images with E2EE and verify the receipt when present |
| `go run ./gateway/responses` | Native Responses JSON/SSE and Gateway receipts |
| `go run ./gateway/responses-with-openai-sdk` | Official OpenAI Responses JSON/SSE and Gateway receipts |
| `go run ./gateway/messages` | Native Messages JSON/SSE and Gateway receipts |
| `go run ./gateway/messages-with-anthropic-sdk` | Official Anthropic Messages JSON/SSE and Gateway receipts |
| `go run ./gateway/systemone` | Text decisions or PNG image/Box decisions with verified receipts |
| `go run ./direct/chat-completions` | Experimental native direct Chat with E2EE and receipts |
| `go run ./direct/chat-completions-bare` | Experimental standalone Direct verification of plaintext Chat bodies over HTTPS |
| `go run ./direct/chat-completions-with-openai-sdk` | Experimental official OpenAI direct Chat with E2EE and receipts |

For System One, set `NEARAI_MODEL` to your System One model ID. The example
also accepts a [PNG image](../README.md#system-one-images).

`go run .` runs the OpenAI Chat example.

JSON answers are printed after verification. SSE text is printed as it arrives,
with response verification after EOF.

```sh
go vet ./...
go test -race ./...
```
