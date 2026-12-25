# Go SDK API reference

`InferenceClient` verifies Gateway and model deployments before sending inference requests.

[Chat Completions](#chat-completions) · [Embeddings](#embeddings) · [Image generation](#image-generation) · [Responses](#responses) · [Messages](#messages) · [System One](#system-one)

## Client setup

Use `nearai` for request, response, stream and System One types.
Import nested OpenAI and Anthropic types directly from their SDKs.

```go
import (
    ant "github.com/anthropics/anthropic-sdk-go/v2"
    nearai "github.com/nearai/inference-sdk/go"
    openai "github.com/openai/openai-go/v3"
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

Use `client.HTTPClient()` as the transport for an external SDK.
`client.BaseURL()` returns the configured API root. Close streamed response bodies when finished.

`NewStreaming` returns `nearai.ChatCompletionsStream`, `nearai.ResponsesStream`,
or `nearai.MessagesStream` according to the endpoint.

## Chat Completions

`POST /v1/chat/completions`

```go
params := nearai.ChatCompletionsNewParams{
    Model: model, Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("Hello")},
}
result, err := client.Chat.Completions.New(ctx, params)
```

Send an OpenAI Chat request and read `result.ID` from the returned completion. Verify it with `client.VerifyResponse(ctx, id)`. Chat supports optional
E2EE to a verified model key. For streaming, call `Chat.Completions.NewStreaming` and take the ID from a
completion chunk. [Chat example](../../examples/example-go/gateway/chat-completions/main.go) · [OpenAI SDK example](../../examples/example-go/gateway/chat-completions-with-openai-sdk/main.go)

## Embeddings

`POST /v1/embeddings`

Use E2EE v4 with ML-DSA-65 to verify a model receipt. Plaintext ML-DSA verifies
a Gateway receipt. Ed25519 and ECDSA receipt lookups can return HTTP 404
even when the response includes an ID.

```go
client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
    ClientOptions: nearai.ClientOptions{APIKey: apiKey},
    E2EE:          true,
    SigningAlgo:   nearai.MLDSA65,
})
if err != nil { return err }
defer client.Close()

result, err := client.Embeddings.New(ctx, nearai.EmbeddingNewParams{
    Model: model,
    Input: openai.EmbeddingNewParamsInputUnion{OfArrayOfStrings: []string{"hello", "world"}},
})
if err != nil { return err }
if result.ID != "" {
    if _, err := client.VerifyResponse(ctx, result.ID); err != nil { return err }
}
vector := result.Data[0].Embedding
```

For plaintext ML-DSA, the SDK takes `result.ID` from the `Inference-Id`
header. Encrypted requests use the ID from the decrypted response.
`result.RawJSON()` preserves the original JSON body.

[Embeddings example](../../examples/example-go/gateway/embeddings/main.go) · [OpenAI SDK example](../../examples/example-go/gateway/embeddings-with-openai-sdk/main.go)

## Image generation

`POST /v1/images/generations`

Use E2EE v4 to verify a model receipt. For plaintext requests, the Gateway
can fill in omitted fields before the model signs the request. When the
signed bytes differ, verification fails with `signature.payload_mismatch`.

```go
client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
    ClientOptions: nearai.ClientOptions{APIKey: apiKey},
    E2EE:          true,
})
if err != nil { return err }
defer client.Close()

result, err := client.Images.Generate(ctx, nearai.ImageGenerateParams{
    Model:  "black-forest-labs/FLUX.2-klein-4B",
    Prompt: "A small sailboat on a calm lake",
})
if err != nil { return err }
if result.ID != "" {
    if _, err := client.VerifyResponse(ctx, result.ID); err != nil { return err }
}
fmt.Println(len(result.Data))
```

Each image contains a URL or base64 data. Generation does not stream.
For plaintext ML-DSA, the SDK takes `result.ID` from the `Inference-Id`
header. Encrypted requests use the ID from the decrypted response.
`result.RawJSON()` preserves the original JSON body.

[Image generation and verification example](../../examples/example-go/gateway/image-generation/main.go)

## Responses

`POST /v1/responses`

```go
params := nearai.ResponsesNewParams{Model: model, Input: nearai.TextInput("Hello")}
result, err := client.Responses.New(ctx, params)
```

Creates a stateless OpenAI Response with a Gateway receipt. Send `model` and
`input`, then verify the returned response `id`. For streaming, call `Responses.NewStreaming` and take
`response.id` from a response lifecycle event. Keep `E2EE` off. OHTTP is available.
[Responses example](../../examples/example-go/gateway/responses/main.go)

## Messages

`POST /v1/messages`

```go
params := nearai.MessagesNewParams{
    Model: model, MaxTokens: 128,
    Messages: []ant.MessageParam{ant.NewUserMessage(ant.NewTextBlock("Hello"))},
}
result, err := client.Messages.New(ctx, params)
```

Creates an Anthropic Message with a Gateway receipt. Send `model`, `messages`,
and `max_tokens`, then verify the returned message `id`. For streaming, call `Messages.NewStreaming` and take
`message.id` from the `message_start` event. Keep `E2EE` off. OHTTP is available.
[Messages example](../../examples/example-go/gateway/messages/main.go) · [Anthropic SDK example](../../examples/example-go/gateway/messages-with-anthropic-sdk/main.go)

## System One

`POST /v1/systemone`

```go
request := nearai.SystemOneParams{
    Model: model, State: "I was charged twice.",
    Questions: nearai.SystemOneQuestions{"team": nearai.SystemOneChoiceQuestion{
        Instructions: "Which team should handle this?",
        Criteria: map[string]nearai.SystemOneContent{"billing": nil, "support": nil},
    }},
}
result, err := client.SystemOne(ctx, request)
if err != nil { return err }
if _, err := client.VerifyResponse(ctx, result.DecisionID); err != nil { return err }
if team, ok := result.Answers["team"].(nearai.SystemOneChoiceAnswer); ok {
    fmt.Println(team.Choice)
}
```

Disable E2EE and OHTTP. Streaming is unsupported. Each named
`noul`, `choice`, `score`, or `box` question requires instructions (a string,
object or array). Use `Assets` for images and `SystemOneWithHeaders` for per-call headers.
[Request and answer types](../systemone_types.go) · [System One example](../../examples/example-go/gateway/systemone/main.go)

## Client options

For per-request retry limits, import `github.com/openai/openai-go/v3/option` as
`openaioption` or `github.com/anthropics/anthropic-sdk-go/v2/option` as `antoption`.

| `InferenceOptions` field | Use |
| --- | --- |
| `MaxRetries` | Extra inference attempts (default `0`). Use `openaioption.WithMaxRetries(n)` for Chat, Embeddings, image generation, and Responses or `antoption.WithMaxRetries(n)` for Messages. Use `nearai.WithMaxRetries(ctx, n)` for System One or raw HTTP requests. |
| `ClientOptions.APIKey`, `ClientOptions.Headers` | Bearer credential and additional request headers. |
| `ClientOptions.BaseURL`, `ClientOptions.HTTPClient` | API root and optional HTTP client. The root defaults to `https://cloud-api.near.ai/v1`. |
| `SigningAlgo` | Defaults to `nearai.Ed25519`. Also accepts `nearai.ECDSA`, `nearai.MLDSA65` and `nearai.MLDSA87`. With ML-DSA and E2EE v4, the client verifies the Gateway and model separately using the selected algorithm. The model signs the response. With plaintext ML-DSA requests, the Gateway signs the response. |
| `E2EE`, `E2EEVersion` | Off by default. When enabled, v4 encrypts the full Chat, Embeddings, or image generation payload. Only Chat supports `E2EEVersion: nearai.E2EEVersion3` for field encryption. |
| `OHTTP` | Encrypt supported HTTP exchanges to the Gateway. Defaults to `false` and requires Ed25519. |
| `AttestationTTL` | How long verified deployments can be reused. Defaults to one hour. A pointer to zero verifies each request. |
| `ResponseTTL` | How long a completed response can be verified. Defaults to one hour. A pointer to zero disables retention. |
| `GatewayVerification`, `ModelVerification` | Set attestation policies and quote, deployment, or GPU verifiers. |
| `DeploymentPolicy` | Check the requested model and its measured deployment. Return an error to reject it. |

Gateway TLS binding is enabled by default. For a proxy that terminates TLS or an
HTTP endpoint, set `DisableTLSBinding` to `true`.
[Client option types](../types.go) · [Verification guide](./verification-guide.md)

## Deployments and receipts

**Before inference.** `client.Verify(ctx, model)` returns `Gateway`, `Models`,
and `VerifiedAt`. Models without NEAR model attestation use Gateway-only
verification by default. Model E2EE and model deployment
policies require verified model evidence.
The verified Gateway and model attestations expose their original decoded
reports in `Report`.
Call `VerifyWithOptions(ctx, model, nearai.VerifyOptions{ForceRefresh: true})`
to refresh the model's cached reports.

**After inference.** `client.VerifyResponse(ctx, id)` verifies the signature
over the original request and response bytes. Read JSON responses before verification.
For streams, you can verify as soon as the terminal event arrives. Chat ends with
`[DONE]`, Messages with `message_stop`, and Responses with `response.completed`,
`response.incomplete`, `response.failed`, or `[DONE]`. Chat and Responses also
accept EOF after a valid response ID. The signature covers any trailing bytes.

`VerifiedCompletionResult` contains `ID`, `Signature`, and `SignatureKind`.

- `provider_tee` — `Attestations` contains every verified report sharing the selected model signer. The singular `Attestation` holds the report used to select the request key and is deprecated for model receipts.
- `gateway` — `Attestation` contains the verified Gateway report.

`CompletionID` is a deprecated alias for `ID`. Use `client.ClearResponseCache()`
to discard retained responses.

## Standalone verification

Use `nearai.NewAttestationClient` with `ClientOptions` when managing evidence
and signed bytes yourself. Use the same signing algorithm for evidence and signature lookups.

1. `FetchModelMetadata` reports attestation support. `FetchGatewayAttestation` returns `Attestation` and `ClientBinding`. `FetchModelAttestations` returns `Attestations` and `ClientBinding`. Set `SigningAlgo` and `SigningAddress` in `FetchOptions` to filter model reports.
2. Pass each report and its matching `ClientBinding` to `VerifyGatewayAttestation` or `VerifyModelAttestation`. Verified evidence includes the signer, TCB status, and measured deployment.
3. After inference, call `FetchCompletionSignature(ctx, id, algo)`. For `provider_tee`, `FindModelAttestationsForSignature` selects verified reports with the same signing algorithm and address. The deprecated `FindModelAttestationForSignature` returns the first match.
4. Use `VerifyModelResponse` or `VerifyGatewayResponse` with the request bytes, response bytes, signature, and corresponding verified attestation. Each returns an error if verification fails. For E2EE, supply the encrypted wire bytes.

Signature lookup requires a bearer credential with access to the completion.
The default transport rejects redirects for metadata, attestation, and signature requests.
[Manual workflow](./verification-guide.md#manual-verification) · [Evidence and result types](../types.go)

Set hardware callbacks on `VerificationOptions`. Each factory uses the SDK's
default endpoints when called without arguments. Pass a URL or options to
change endpoints while keeping the built-in checks and caches.

| Callback | Evidence | Factory |
| --- | --- | --- |
| `CPU.Intel` | Intel TDX quote | `CreateDefaultIntelCPUVerifier(pccsURL)` |
| `CPU.AMD` | AMD SEV-SNP report and embedded certificates | `CreateDefaultAMDCPUVerifier(kdsURL)` |
| `GPU.NVIDIA` | NVIDIA GPU evidence | `CreateDefaultNVIDIAGPUVerifier(options)` |

An `AMDCPUVerifier` receives a context and `SNPReportEvidence`. Its `CertChain`
is empty for detached certificates. Return a `SNPReportVerificationResult`
with authenticated `ReportData` (64 bytes), `HostData` (32 bytes) and
`Measurement` (48 bytes), or an error to reject the report.

[Service configuration](./verification-guide.md#configure-attestation-service-urls)

The deprecated `QuoteVerifier` and `GPUVerifier` fields still work.
`CPU.Intel` and `GPU.NVIDIA` take precedence over those fields, respectively.

### Verify an attestation with caller-supplied collateral

Pass the report and its matching client binding to `VerifyModelAttestation`
or `VerifyGatewayAttestation`. Use the nonce from your request and, for TLS-bound
reports, the peer SPKI fingerprint you observed.

By default, the SDK fetches the collateral it needs. To supply it yourself,
set `VerificationOptions.Collateral` to a `*ModelCollateral` or `*GatewayCollateral`.
When you supply collateral, verification fails if a required input is missing
or incompatible. The SDK will not fetch a replacement.
Omit `Collateral` when using custom CPU or GPU verifiers. You can still set
`Policy` and `DeploymentVerifier` with caller-supplied collateral.

See the [model attestation example](../../examples/example-go/gateway/verify-model-attestation/main.go).

Use `ParseModelCollateralParams(ctx, report)` to get separate lookup parameters for the model and any Compose Manager. Use `ParseModelCPUCollateralParams(ctx, report)` to skip the manager quote. Both helpers read unverified evidence without making network requests.

- **Intel TDX** — For quotes with an embedded PCK chain, the helper returns the FMSPC and CA type. Keep the original PCS response bodies and issuer-chain headers. If the quote omits the chain, supply the PCK certificate separately.
- **AMD SEV-SNP** — For model reports, supply `*AMDSNPCollateral`. Always include the CRL. Add the VCEK and signing chain only when the report lacks certificates. Use the raw response bytes from the returned AMD KDS paths.
- **NVIDIA** — Keep each NRAS request body with its signed verdict because reports can share a nonce. Supply independently trusted public keys. The SDK checks the signature, issuer, validity period, nonce and verdict. Successful verification returns `verified` and satisfies `RequireGPUEvidence: true`.
- **Compose Manager** — The report already contains the manager’s quote and action log. Use `ComposeManagerAttestation.IntelQuote` to select its TDX collateral. Omitting `ComposeManager` skips this check even when the report includes the evidence. If you require it, check `verified.Deployment.ComposeManager`.

## Encryption and transport

- `PrepareE2EEChatRequest` returns a `PreparedE2EEChatRequest` with an encrypted `Request` and matching `DecryptJSON` and `DecryptSSE` methods.
- `PrepareE2EEV4Request` encrypts the full JSON payload for Chat, text completions, embeddings, rerank, score, and image generation.
- `VerifyOHTTPKeyConfig` authenticates the Gateway key configuration. Pass the resulting bytes to `NewOHTTPTransport` to create an OHTTP transport.
- `NewPinnedTransport` pins an HTTPS transport to a single verified SPKI fingerprint.

### Standalone ML-DSA receipts

Select `ml-dsa-65` or `ml-dsa-87` when fetching model evidence. The SDK
requests ephemeral keys automatically. Take both the signing public key
and the X-Wing encryption public key from the same verified model report.
Use v4 for ML-DSA. V3 supports only Ed25519 and ECDSA.

Pass both keys to `PrepareE2EEChatRequest` or `PrepareE2EEV4Request`.
Existing Ed25519 and ECDSA callers can keep passing `E2EEModelKey`.

```go
keys := nearai.E2EEModelKeys{
    E2EEModelKey: nearai.E2EEModelKey{
        SigningAlgo: verified.Signer.SigningAlgo,
        PublicKey:   verified.SigningPublicKey,
    },
    EncryptionPublicKey: verified.Report.EncryptionPublicKey,
}
prepared, err := nearai.PrepareE2EEV4Request(request, keys, "")
if err != nil {
    return err
}
```

After reading the entire response and fetching the signature, call
`VerifyModelResponse` with the original encrypted bytes and the saved context.

```go
return nearai.VerifyModelResponse(
    requestBody, responseBody, signature, verified, prepared.ResponseContext(),
)
```

## Image build provenance

`VerifyDeploymentImageProvenance` checks the digest-pinned images in a verified
`AppCompose` against the required image policies. `ImageProvenancePolicy` identifies
a build repository and workflow and can restrict its source ref, commit, or signing identity.

`VerifyComposeManagerDeploymentImageProvenance` checks images from the recorded
Compose file and the Compose Manager startup image. Pass the measured deployment,
image policies, and options with `ComposeManagerImagePolicy`. Use `ComposeFile` to
select a specific file and `ComposeRepository` to select its repository.

For a single digest, `FetchImageProvenance` retrieves the Sigstore bundles and
`VerifyImageProvenance` returns the verified build identity. In `ProvenanceOptions`,
use `GitHubToken` for GitHub or `GitHubAPIURL` for a compatible backend.
[Provenance API](../provenance.go) · [Compose Manager example](./verification-guide.md#images-deployed-by-compose-manager)

## Errors

Use `errors.As` to extract a `*nearai.Error` from a returned error. `Code` identifies
the failure, `Details` provides its context, and `Retryable` indicates whether
retrying the operation may succeed.
