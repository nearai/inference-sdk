# Go SDK API reference

Use `InferenceClient` to reuse verified deployments and retain receipts by ID.
Use [package functions](#standalone-inference) to control when verification runs.

| Client method | Package function | Result |
| --- | --- | --- |
| `client.VerifyDeployment` | `VerifyDeployment` | `AttestationVerificationResult` |
| `client.Chat.Completions.New` | `NewChatCompletion` | `*ChatCompletion` |
| `client.Chat.Completions.NewStreaming` | `NewChatCompletionStreaming` | `ChatCompletionsStream` |
| `client.Embeddings.New` | `NewEmbedding` | `*CreateEmbeddingResponse` |
| `client.Responses.New` | `NewResponse` | `*Response` |
| `client.Responses.NewStreaming` | `NewResponseStreaming` | `ResponsesStream` |
| `client.Messages.New` | `NewMessage` | `*Message` |
| `client.Messages.NewStreaming` | `NewMessageStreaming` | `MessagesStream` |
| `client.SystemOne` | `SystemOne` | `SystemOneDecision` |
| `client.VerifyResponse` | `VerifyResponse` | `VerifiedCompletionResult` |
| `client.HTTPClient()` | — | `*http.Client` |

[Setup](#client-setup) · [Standalone calls](#standalone-inference) · [Inference](#inference-endpoints) · [Options](#client-options) · [Verification](#deployments-and-receipts)

## Client setup

Import `github.com/nearai/inference-sdk/go` as `nearai`. The OpenAI and Anthropic
types are aliases. Import nested types and request options from their SDKs.

```go
import (
    ant "github.com/anthropics/anthropic-sdk-go/v2"
    nearai "github.com/nearai/inference-sdk/go"
    "github.com/openai/openai-go/v3"
)
```

```go
client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
    ClientOptions: nearai.ClientOptions{APIKey: apiKey},
})
if err != nil {
    return err
}
defer client.Close()
```

For external SDKs, use `client.HTTPClient()` with the appropriate API root and
disable provider retries. The adapter accepts POST requests to the five inference
endpoints below. [Provider setup](./verification-guide.md#use-the-official-openai-go-client)

## Standalone inference

Package functions send requests without fetching model metadata or checking
attestations and Golden Measurements. Both examples use the same connection
settings and Chat parameters.

```go
connection := nearai.ClientOptions{APIKey: apiKey}
params := nearai.ChatCompletionsNewParams{
    Model:    model,
    Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("Hello")},
}
```

For plaintext inference without a receipt, pass just the connection settings.

```go
completion, err := nearai.NewChatCompletion(ctx, params, nearai.ChatCompletionOptions{
    ClientOptions: connection,
})
```

For verified E2EE, start with `VerifyDeployment` before sending a prompt.
Use the returned Gateway TLS fingerprint and model key, then check the
receipt. This example also imports `fmt` and `net/http`.

```go
deployment, err := nearai.VerifyDeployment(ctx, model, nearai.VerifyDeploymentOptions{})
if err != nil {
    return err
}
if deployment.ModelKey == nil {
    return fmt.Errorf("E2EE requires a verified model key")
}
pinned, err := nearai.NewPinnedTransport(nil, deployment.Gateway.SPKIFingerprint)
if err != nil {
    return err
}
defer pinned.CloseIdleConnections()
connection.HTTPClient = &http.Client{Transport: pinned}
receipt := nearai.NewResponseReceipt()
completion, err := nearai.NewChatCompletion(ctx, params, nearai.ChatCompletionOptions{
    ClientOptions: connection,
    E2EE:          true,
    ModelKey:      deployment.ModelKey,
    Receipt:       receipt,
})
if err != nil {
    return err
}
verified, err := nearai.VerifyResponse(ctx, receipt, nearai.VerifyResponseOptions{
    ClientOptions: connection,
    Gateway:       deployment.Gateway,
    Models:        deployment.Models,
})
if err != nil {
    return err
}
fmt.Println(completion.ID, verified.SignatureKind)
```

All five option types include `ClientOptions`, `MaxRetries`, `SigningAlgo`
and an optional `Receipt`. A supplied `ModelKey` determines the signing
algorithm. If you also pass `SigningAlgo`, the two must match. Configure TLS pinning or OHTTP on `HTTPClient.Transport`.
`MaxRetries` defaults to zero. Retries keep the same model key.
Use a fresh `ResponseReceipt` for each captured call. Never copy it after use.

| Endpoint | Options | Additional fields |
| --- | --- | --- |
| Chat Completions | `ChatCompletionOptions` | `ModelKey`, `E2EE`, `E2EEVersion`, `ModelKeyMode` |
| Embeddings | `EmbeddingOptions` | `ModelKey`, `E2EE` (v4 only) |
| Responses | `ResponseOptions` | `ModelKey` |
| Messages | `MessageOptions` | — |
| System One | `SystemOneOptions` | `ModelKey` |

A standard `deployment.ModelKey` can pin routing even with E2EE off. Omit it
for Gateway-only deployments. The selected `ModelKey.KeyMode` is `"standard"`
or `"ephemeral"`. Passing a key never turns on E2EE. Ephemeral keys require
explicit E2EE v4. For a manually authenticated Chat key with an empty
`KeyMode`, you can still pass `ModelKeyMode: "ephemeral"`. A conflicting
mode fails before the request is sent. Use named fields in Go struct literals.
[Routing and signatures by endpoint](../../ARCHITECTURE.md#routing-and-signatures)

For streams, use `NewStreaming` on the client resource or call
`NewChatCompletionStreaming`, `NewResponseStreaming` or `NewMessageStreaming`.
Check `stream.Err()` after iteration, even for an empty stream, then close it.
[Standalone JSON and streaming example](../../examples/example-go/cmd/chat-completions-standalone/main.go)

## Inference endpoints

For [ML-DSA](./verification-guide.md#post-quantum-signatures-and-encryption),
`client.HTTPClient()` also accepts POST requests to `completions` and
`images/generations` under `client.BaseURL()`. Use the table in the
verification guide to choose the encryption mode and receipt ID.

### Chat Completions

`POST /v1/chat/completions`

```go
params := nearai.ChatCompletionsNewParams{
    Model:    model,
    Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("Hello")},
}
result, err := client.Chat.Completions.New(ctx, params)
```

Verify `result.ID` or the chunk ID from a `ChatCompletionsStream`. Chat supports
E2EE and OHTTP. [Chat example](../../examples/example-go/cmd/chat-completions/main.go) · [OpenAI example](../../examples/example-go/cmd/chat-completions-with-openai-sdk/main.go)

### Embeddings

`POST /v1/embeddings`

```go
result, err := client.Embeddings.New(ctx, nearai.EmbeddingsNewParams{
    Model: model,
    Input: openai.EmbeddingNewParamsInputUnion{OfString: openai.String("Hello")},
})
```

Read vectors from `result.Data[i].Embedding`. For Ed25519 and ECDSA the
receipt ID is optional in `result.JSON.ExtraFields["id"]`. Plaintext ML-DSA
uses the `Inference-Id` header. Encrypted ML-DSA uses the decrypted ID.
[Receipt lookup by algorithm](./verification-guide.md#verify-embeddings)
[Embeddings example](../../examples/example-go/cmd/embeddings/main.go) · [OpenAI example](../../examples/example-go/cmd/embeddings-with-openai-sdk/main.go)

### Responses

`POST /v1/responses`

```go
result, err := client.Responses.New(ctx, nearai.ResponsesNewParams{
    Model: model, Store: openai.Bool(false), Input: nearai.TextInput("Hello"),
})
```

Use `result.ID` or `event.Response.ID` from a lifecycle event in a
`ResponsesStream`. Responses use Gateway receipts and support
OHTTP. Leave E2EE off.
[Responses example](../../examples/example-go/cmd/responses/main.go) · [OpenAI example](../../examples/example-go/cmd/responses-with-openai-sdk/main.go)

### Messages

`POST /v1/messages`

```go
result, err := client.Messages.New(ctx, nearai.MessagesNewParams{
    Model: ant.Model(model), MaxTokens: 128,
    Messages: []ant.MessageParam{ant.NewUserMessage(ant.NewTextBlock("Hello"))},
})
```

Use `result.ID` or `event.Message.ID` from `message_start` in a
`MessagesStream`. Messages use Gateway receipts and support
OHTTP. Leave E2EE off.
[Messages example](../../examples/example-go/cmd/messages/main.go) · [Anthropic example](../../examples/example-go/cmd/messages-with-anthropic-sdk/main.go)

### System One

`POST /v1/systemone`

```go
result, err := client.SystemOne(ctx, nearai.SystemOneParams{
    Model: model, State: state, Questions: questions,
})
```

Verify `result.DecisionID` from `X-Generation-Id` before reading
`result.Answers`. Each named Noul, Choice, Score or Box question needs
instructions. Use text, objects or arrays for content and `Assets` for PNG
or JPEG images. Streaming, E2EE and OHTTP are unsupported.

For per-call headers, use `client.SystemOneWithHeaders(ctx, request, headers)`
or `nearai.SystemOneWithHeaders(ctx, request, opts, headers)`.
[Request and answer types](../inference_systemone_types.go) · [Decision example](../../examples/example-go/cmd/systemone/main.go)

## Client options

| `InferenceOptions` field | Behavior |
| --- | --- |
| `ClientOptions` | Supplies `APIKey`, `Headers`, `BaseURL` and an optional borrowed `HTTPClient`. The default root is `https://cloud-api.near.ai/v1`. |
| `MaxRetries` | Extra attempts per inference or Cloud API request. Defaults to zero. See [retry limits](./verification-guide.md#signature-lookup-access-and-retries). |
| `SigningAlgo` | `nearai.Ed25519` by default. Also accepts `nearai.ECDSA`, `nearai.MLDSA65` and `nearai.MLDSA87`. |
| `E2EE`, `E2EEVersion` | Off by default. When enabled, v4 encrypts the payload. Chat also accepts `nearai.E2EEVersion3` for field encryption. |
| `ModelKeyMode` | `"ephemeral"` selects an attested process key for E2EE v4 Chat and requires a model receipt. Encrypted ML-DSA selects this mode automatically. |
| `OHTTP` | Off by default. Encapsulates supported inference exchanges to the Gateway. Requires Ed25519. |
| `DisableTLSBinding` | Disables binding the Gateway TLS key to attestation. Leave false for verified TLS pinning. |
| `AttestationTTL`, `ResponseTTL` | Client caches default to one hour each. A pointer to zero disables reuse of deployments or retention of responses, respectively. |
| `GatewayVerification` | `GatewayVerificationOptions` sets CPU checks and `GatewayVerificationPolicy`. |
| `ModelVerification` | `ModelVerificationOptions` sets `CPU.Intel`, `CPU.AMD`, `GPU.NVIDIA` and `ModelVerificationPolicy`. |
| `GatewayVerification.Policy.Deployment` | Receives an empty model ID and the verified Gateway deployment before model lookup. |
| `ModelVerification.Policy.Deployment` | Receives the requested model ID and each verified model deployment. Requires model evidence. |
| `GoldenMeasurements` | Optional verifier for the Gateway and the returned model reports. Encrypted ML-DSA returns the selected model only. |

## Deployments and receipts

`client.VerifyDeployment(ctx, model)` and `nearai.VerifyDeployment(ctx, model, opts)`
check a deployment without sending a prompt. The package function accepts
`VerifyDeploymentOptions` with connection, retry, signing, key mode, transport and
verification settings from [client options](#client-options). Supply an API
key only when the model requires authenticated access. Set `ModelKeyMode` to
`"ephemeral"` to require an attested process key. Configure E2EE on the
inference request. The package function retains no session or receipt cache.
Both calls accept a final `nearai.VerifyOptions{ForceRefresh: true}` to request
fresh evidence and refresh the built-in online Golden catalog.

The result includes `Gateway`, `Models`, `VerifiedAt`, the selected `ModelKey`
(nil for Gateway-only deployments) and an optional `GoldenMeasurements`
summary. Each verified attestation includes its decoded `Report`. With
`OHTTP: true`, pass the authenticated `OHTTPKeyConfig` to `NewOHTTPTransport`
for standalone inference. Keep the pinned connection for signature lookups.

After consuming the response or stream, call `client.VerifyResponse(ctx, id)`
to check the signed bytes against the deployment selected for that request.

For standalone calls, use `nearai.VerifyResponse(ctx, receipt, opts)` with
the verified `Gateway` and any verified `Models` in `VerifyResponseOptions`.
Both JSON and streaming receipts support two modes.

- **Online** verification fetches a signature on each call using `ClientOptions`,
  optional `MaxRetries` and the Gateway signing algorithm. This is the default.
- **Offline** verification takes a `*CompletionSignature` in `Signature`. It ignores
  connection and retry settings and never falls back to a lookup on failure.

For [offline verification](../../examples/example-go/cmd/verify-offline/main.go),
call `receipt.ID()` after consuming the response and fetch the signature separately.
`receipt.ID()` returns `api.completion_not_found` until the SDK records an ID.
For streams, the ID may be available before the last event. Finish reading
and check `stream.Err()` before fetching the signature.

```go
id, err := receipt.ID()
if err != nil {
    return err
}
signature, err := nearai.FetchCompletionSignature(ctx, id, connection, deployment.Gateway.Signer.SigningAlgo)
if err != nil {
    return err
}
verified, err := nearai.VerifyResponse(ctx, receipt, nearai.VerifyResponseOptions{
    Signature: &signature,
    Gateway:   deployment.Gateway,
    Models:    deployment.Models,
})
if err != nil {
    return err
}
fmt.Println(verified.ID, verified.SignatureKind)
```

In both modes, a model signature must match a verified signer and, when pinned,
the key, algorithm and key mode used for the request. Ephemeral keys require
a model signature. Responses and Messages accept Gateway signatures only.

`VerifiedCompletionResult` exposes `ID`, `Signature` and `SignatureKind`.

- For `gateway`, `Attestation` holds the verified Gateway report.
- For `provider_tee`, `Attestations` lists all verified model reports matching
  the selected signer. Standalone requests with a pinned key also filter
  these reports by key and mode. The singular field is deprecated for model receipts.

Use `client.ClearResponseCache()` to drop retained responses while keeping the
client open. [Verification guide](./verification-guide.md)

## Manual verification

| Operation | Package call |
| --- | --- |
| Fetch Gateway evidence | `FetchGatewayAttestation(ctx, opts, query)` |
| Fetch model evidence | `FetchModelAttestations(ctx, model, opts, query)` |
| Authenticate a report | `VerifyGatewayAttestation(ctx, report, binding, checks)` or `VerifyModelAttestation(ctx, report, binding, checks)` |
| Gather verification materials | `FetchGatewayCollateral(ctx, report, binding)`, `FetchModelCollateral(ctx, report, binding)` |
| Fetch a fixed Golden catalog | `FetchGoldenMeasurementsCatalog(ctx, gateway, models)` |
| Check a signed catalog | `VerifyGoldenMeasurements(ctx, gateway, models, catalog)` |
| Fetch a signature | `FetchCompletionSignature(ctx, id, opts, algo)` |
| Match model signers | `FindModelAttestationsForSignature(models, signature)` |
| Verify signed bytes | `VerifyGatewayResponse(request, response, signature, gateway)` or `VerifyModelResponse(request, response, signature, selected)` |

Use `ClientOptions` for `opts`. For Gateway reports, `query` takes
`GatewayAttestationFetchOptions` with `SigningAlgo` and `DisableTLSBinding`.
Gateway fetches omit API keys and bind the TLS peer fingerprint by default.
For model reports, `ModelAttestationFetchOptions` accepts `SigningAlgo`,
`SigningAddress` and `KeyMode`. Set `KeyMode: "ephemeral"` for process keys.

Verify each report with its original `ClientBinding` and either
`GatewayVerificationOptions` or `ModelVerificationOptions`. For offline
checks, set `Collateral` to the matching materials. Inspect `Deployment`
on the result. Single-report checks reject `Policy.Deployment`.
[Manual workflow](./verification-guide.md#manual-verification) · [Offline verification](./verification-guide.md#verify-evidence-offline)

### Golden Measurements

Pass `nil` to `VerifyGoldenMeasurements` for the production catalog.
To share a cache, use `nearai.CreateDefaultGoldenMeasurementsVerifier()`
and assign the verifier to `InferenceOptions.GoldenMeasurements`.
Each check requires a verified Gateway and at least one verified model.

`FetchGoldenMeasurementsCatalog` authenticates the catalog and downloads the
active Compose files selected by the reports. Pass the resulting catalog
directly to `VerifyGoldenMeasurements` for an offline deployment check.

```go
catalog, err := nearai.FetchGoldenMeasurementsCatalog(ctx, gateway, models)
if err != nil {
    return err
}
summary, err := nearai.VerifyGoldenMeasurements(ctx, gateway, models, catalog)
if err != nil {
    return err
}
fmt.Println(summary.Digest)
```

To transfer the catalog, export the original JSON, Sigstore bundle and
Compose files. Rebuild the catalog on the receiving side before verification.

```go
files := catalog.ExportMaterials()
restored, err := nearai.NewGoldenMeasurementsCatalogFromSigned(
    files.CatalogJSON, files.SignatureBundle, files.ComposeFiles,
)
if err != nil {
    return err
}
replayed, err := nearai.VerifyGoldenMeasurements(ctx, gateway, models, restored)
if err != nil {
    return err
}
fmt.Println(replayed.Digest)
```

To use a custom source, pass `GoldenMeasurementsFetchOptions` with `URL`
and `CertificateIdentity` to `FetchGoldenMeasurementsCatalog`. For a custom
signer, restore with `NewGoldenMeasurementsCatalogFromSignedWithIdentity`
and the same trusted identity.

[Catalog sources and signer identity](../../GOLDEN_MEASUREMENTS.md#choose-a-catalog-source) · [Offline example](../../examples/example-go/cmd/verify-offline/main.go)

## Encryption and transport

The encryption helpers take a `ModelKey` and return a `*PreparedE2EERequest`.
Send its `Request` and call `DecryptJSON` or `DecryptSSE` on the response.
With ML-DSA, `ModelKey.PublicKey` is the signing key, `EncryptionPublicKey`
is the X-Wing key and `ModelKeyID` binds both to the model name. For manual
verification, save the encrypted request and response bytes. Pass
`prepared.ResponseContext()` as the final argument to `VerifyModelResponse`.
For plaintext ML-DSA, pass the lookup ID to `VerifyGatewayResponse`.

- `PrepareE2EEChatRequest` encrypts Chat requests. Select a version with `PrepareE2EEChatRequestWithVersion`.
- `PrepareE2EEV4Request` encrypts supported v4 requests, including Chat and Embeddings.
- `VerifyOHTTPKeyConfig` authenticates the Gateway key configuration for `NewOHTTPTransport`.
- `NewPinnedTransport` pins HTTPS to a verified SPKI fingerprint.

## Errors

Use `errors.As` to inspect `*nearai.Error`. Its `Code`, `Details` and `Retryable`
describe the failure. `PartialResult` can hold verified evidence for diagnostics.
[Error handling](./verification-guide.md#handle-errors)

## Migration

For `InferenceOptions.GatewayVerification` and `VerifyGatewayAttestation`,
replace `VerificationOptions` with `GatewayVerificationOptions` and
`AttestationPolicy` with `GatewayVerificationPolicy`. The old names are
aliases for `ModelVerificationOptions` and `ModelVerificationPolicy`.
Use `*GatewayCollateral` for offline Gateway checks.

- Rename `EmbeddingNewParams` to `EmbeddingsNewParams`. The result is now
  the OpenAI response type. Read the optional body ID from
  `result.JSON.ExtraFields["id"]` in place of `result.ID`. For plaintext ML-DSA,
  [read the receipt ID from the header](verification-guide.md#verify-embeddings).
- For ML-DSA images, replace `client.Images.Generate` with
  [`client.HTTPClient().Do(req)`](../../MIGRATION.md#embeddings-and-image-generation).
- Use `client.VerifyDeployment(ctx, model)` in place of `Verify`. For
  `VerifyWithOptions`, pass the options as the third argument to `VerifyDeployment`.
  The [standalone functions](#manual-verification) replace
  `NewAttestationClient` for reports and signatures.
- Move `DeploymentPolicy` to `ModelVerification.Policy.Deployment`. Replace
  each `DeploymentVerifier` with the corresponding `Policy.Deployment`
  callback. It receives the context, model ID and measured deployment.
  The Gateway check receives an empty model ID.
- Use named fields in `ModelKey` literals. For ML-DSA, pass the selected
  `ModelKey` to the encryption helpers in place of `E2EEModelKeys`.
  `E2EEModelKey` and `PreparedE2EEChatRequest` remain deprecated aliases
  for `ModelKey` and `PreparedE2EERequest`.
