# NEAR AI Inference SDK for Go

`github.com/nearai/inference-sdk/go` provides Chat Completions,
[Embeddings](./docs/api-reference.md#embeddings), [image generation](./docs/api-reference.md#image-generation), Responses, Messages,
and System One with deployment attestation, response signature verification, and
optional encryption.

## Install

Go 1.27.0+. The SDK includes the DCAP verifier and supports `CGO_ENABLED=0`.

```sh
go get github.com/nearai/inference-sdk/go
```

## Send and verify a Chat completion

Set `NEARAI_API_KEY`, then send a request with E2EE enabled:

```sh
export NEARAI_API_KEY='your-api-key'
```

```go
package main

import (
    "context"
    "fmt"
    "log"
    "os"
    "time"

    nearai "github.com/nearai/inference-sdk/go"
    openai "github.com/openai/openai-go/v3"
)

func main() {
    if err := run(); err != nil {
        log.Fatal(err)
    }
}

func run() error {
    apiKey := os.Getenv("NEARAI_API_KEY")
    if apiKey == "" {
        return fmt.Errorf("set NEARAI_API_KEY")
    }
    ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
    defer cancel()

    client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
        ClientOptions: nearai.ClientOptions{APIKey: apiKey},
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
    if completion.ID == "" {
        return fmt.Errorf("completion has no ID")
    }

    verified, err := client.VerifyResponse(ctx, completion.ID)
    if err != nil {
        return err
    }
    fmt.Println(verified.SignatureKind)
    fmt.Println(completion.RawJSON())
    return nil
}
```

The client uses the NEAR AI Cloud Gateway by default. Before inference, it
verifies the Gateway and supported model deployments.
Call `VerifyResponse(ctx, id)` to verify the response signature.
For streams, you can verify as soon as the terminal event arrives.

Use `Chat.Completions.NewStreaming` for streaming. Close the client and response bodies when finished.

## Configuration

| Feature | Default |
| --- | --- |
| Gateway and supported model attestation | Enabled |
| Signing algorithm | Ed25519 by default. ECDSA, ML-DSA-65 and ML-DSA-87 are also available. |
| E2EE for supported Chat, Embeddings, and image generation models | Off by default. Enable with `E2EE: true`. |
| OHTTP for Chat, Embeddings, image generation, Responses, and Messages | Off by default. Enable with `OHTTP: true` and Ed25519. |

Call `client.Verify(ctx, model)` to verify a deployment before sending a prompt.
Use deployment and image provenance policies to restrict accepted deployments.
For models without NEAR model attestation, the SDK can verify just the Gateway.
To allow this, leave E2EE disabled and omit model
attestation policies and deployment checks.

## Documentation

- [Post-quantum inference](../docs/post-quantum.md) covers encrypted requests, streaming, and receipt recovery.

- [Verification guide](./docs/verification-guide.md): streaming, official SDK integration,
  encryption, deployment policies, and standalone verification.
- [API reference](./docs/api-reference.md): options, methods, and result fields.
- [Runnable examples](../examples/README.md#go-setup) for Gateway inference and standalone verification.
- [Live E2E tests](../e2e/README.md).
