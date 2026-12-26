# NEAR AI Inference SDK for Go

Send Chat Completions, Embeddings, image generation, Responses, Messages and System One requests
through the NEAR AI Cloud Gateway. The inference client checks deployments
automatically and lets you verify each response by ID. Standalone functions
let you control when to verify deployments and responses.

## Install

Go 1.27.3+. The SDK includes the DCAP verifier and supports `CGO_ENABLED=0`.

```sh
go get github.com/nearai/inference-sdk/go
```

## Send and verify a Chat completion

Set `NEARAI_API_KEY` in your environment. This request uses end-to-end
encryption (E2EE) and verifies the response before printing the answer.

```go
package main

import (
    "context"
    "fmt"
    "log"
    "os"

    nearai "github.com/nearai/inference-sdk/go"
    openai "github.com/openai/openai-go/v3"
)

func main() {
    if err := run(); err != nil {
        log.Fatal(err)
    }
}

func run() error {
    ctx := context.Background()
    client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
        ClientOptions: nearai.ClientOptions{APIKey: os.Getenv("NEARAI_API_KEY")},
        E2EE: true,
    })
    if err != nil {
        return err
    }
    defer client.Close()

    completion, err := client.Chat.Completions.New(ctx, nearai.ChatCompletionsNewParams{
        Model: "z-ai/glm-5.3-flash",
        Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("Hello!")},
    })
    if err != nil {
        return err
    }

    verified, err := client.VerifyResponse(ctx, completion.ID)
    if err != nil {
        return err
    }
    fmt.Println(verified.SignatureKind)
    for _, choice := range completion.Choices {
        fmt.Println(choice.Message.Content)
    }
    return nil
}
```

Reuse the client to cache verified deployments. For streaming, use
`client.Chat.Completions.NewStreaming`. Read the full stream and check
`stream.Err()` before calling `VerifyResponse`.

[Standalone inference](./docs/api-reference.md#standalone-inference) sends the
request directly. An API key is enough for plaintext Chat. For E2EE, call
`nearai.VerifyDeployment` first, then set `E2EE: true` and pass the returned
`ModelKey` in `ChatCompletionOptions`.
The [standalone example](../examples/example-go/cmd/chat-completions-standalone/main.go)
reuses the verified deployment for JSON and streaming, with a separate
`ResponseReceipt` for each call. `nearai.VerifyResponse` fetches the signature
and checks the receipt.

## Client configuration

| Feature | Default and options |
| --- | --- |
| Gateway and supported model attestation | Enabled, including Gateway TLS binding. |
| [Golden Measurements](../GOLDEN_MEASUREMENTS.md) | Off. Set `InferenceOptions.GoldenMeasurements` to a verifier from `nearai.CreateDefaultGoldenMeasurementsVerifier()`. |
| Signing algorithm | Ed25519. Set `SigningAlgo` to `nearai.ECDSA`, `nearai.MLDSA65` or `nearai.MLDSA87` to opt in. |
| E2EE | Off. Set `E2EE: true` for supported Chat, Embeddings and image generation models. |
| Oblivious HTTP (OHTTP) | Off. Set `OHTTP: true` for Chat, Embeddings, image generation, Responses or Messages with Ed25519. |

To inspect a deployment without sending a prompt, call
`client.VerifyDeployment(ctx, model)`. For models without NEAR model attestation,
the SDK verifies only the Gateway by default. E2EE, Golden Measurements
and model policies require verified model evidence.

[ML-DSA](./docs/verification-guide.md#post-quantum-signatures-and-encryption)
uses Gateway signatures for plaintext requests. With `E2EE: true`, the SDK
uses X-Wing encryption and requires a signature from the selected model.

## Documentation

- [Verification guide](./docs/verification-guide.md)
- [API reference](./docs/api-reference.md)
- [Runnable examples](../examples/README.md#go-setup)
- [Offline verification](../examples/README.md#offline-verification)
- [Live E2E tests](../e2e/README.md)
- [Go source guide](./docs/source-guide.md)
