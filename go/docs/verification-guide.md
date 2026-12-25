# Go verification guide

The inference client checks deployments before sending requests. Standalone
inference sends requests directly. In both cases, call `VerifyResponse` after
reading the response to check who signed the request and response bytes.
See the [API reference](./api-reference.md) for endpoint types and options.

## Send and verify a completion

See the [quickstart](../README.md) for installation and a complete program.
These snippets use the [SDK imports](./api-reference.md#client-setup),
a context `ctx`, your Cloud key `apiKey` and a Chat model ID `model`.

```go
options := nearai.InferenceOptions{
    ClientOptions: nearai.ClientOptions{APIKey: apiKey},
    E2EE: true,
}
client, err := nearai.NewInferenceClient(options)
if err != nil {
    return err
}
defer client.Close()

completion, err := client.Chat.Completions.New(ctx, nearai.ChatCompletionsNewParams{
    Model: model,
    Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("Hello!")},
})
if err != nil {
    return err
}
if _, err := client.VerifyResponse(ctx, completion.ID); err != nil {
    return err
}
for _, choice := range completion.Choices {
    fmt.Println(choice.Message.Content)
}
```

For [standalone inference](./api-reference.md#standalone-inference), call
`nearai.VerifyDeployment` when you want to verify a deployment. Use its
`Gateway.SPKIFingerprint` for TLS pinning and its `ModelKey` for routing or
E2EE. Set `ChatCompletionOptions.Receipt` to a fresh receipt for each
call. After reading the reply, pass the verified Gateway and model reports
to `nearai.VerifyResponse(ctx, receipt, verifyOptions)`.
The [standalone example](../../examples/example-go/cmd/chat-completions-standalone/main.go)
reuses one verified deployment and checks each response with its own receipt.

## Verify a deployment before Chat

To inspect evidence without sending a prompt, call
`client.VerifyDeployment(ctx, model)` or
`nearai.VerifyDeployment(ctx, model, options)` with `nearai.VerifyDeploymentOptions`.
The package function creates no reusable session. For public models, start
with `nearai.VerifyDeploymentOptions{}`. Set an API key in `ClientOptions` when the
model requires authenticated access. Only the client runs these checks
automatically for inference.

```go
evidence, err := client.VerifyDeployment(ctx, model)
if err != nil {
    return err
}
fmt.Println(evidence.VerifiedAt, evidence.Gateway.TCBStatus)
for _, report := range evidence.Models {
    fmt.Println(report.Signer, report.TCBStatus)
}
```

For Ed25519 and ECDSA the SDK verifies the Gateway first, then checks model capabilities over
the verified connection. When the model advertises NEAR attestation, the SDK
requires verified reports. Explicit deployment checks and endpoints that pin
a model also require a usable signing key. Messages can use a verified
report without a public key when the signing algorithm matches. The client
rechecks such reports on the next call. By default every report must pass.
With ephemeral keys, failed replicas can be excluded if at least
one eligible verified replica remains.

Gateway-only verification is possible when a model lacks NEAR attestation.
Ephemeral keys, Golden Measurements, a model deployment callback or an
explicit model TCB or GPU requirement all require model evidence. Enabling
E2EE on the client also requires model evidence. A failed metadata lookup
fails the deployment check and blocks client inference.

### Golden Measurements

Enable [Golden Measurements](../../GOLDEN_MEASUREMENTS.md) to compare the
Gateway and the returned model deployments with the signed catalog before
each client inference attempt, including when the client reuses evidence.
For standalone deployment checks, set
`VerifyDeploymentOptions.GoldenMeasurements` to enable Golden.

```go
golden, err := nearai.CreateDefaultGoldenMeasurementsVerifier()
if err != nil {
    return err
}
options.GoldenMeasurements = golden
```

Set the verifier before constructing the client. Reuse it to share the
catalog and Compose files across clients or standalone deployment checks.
`client.VerifyDeployment(ctx, model, nearai.VerifyOptions{ForceRefresh: true})`
refreshes the model's reports and the online catalog.

For reports you already verified, use
`nearai.VerifyGoldenMeasurements(ctx, gateway, models, verifier)`.
[Golden example](../../examples/example-go/cmd/verify-golden-measurements/main.go)

## Post-quantum signatures and encryption

Choose `nearai.MLDSA65` or `nearai.MLDSA87` explicitly. The client defaults
to Ed25519 and never falls back when the requested algorithm is unavailable.

```go
client, err := nearai.NewInferenceClient(nearai.InferenceOptions{
    ClientOptions: nearai.ClientOptions{APIKey: apiKey},
    SigningAlgo:   nearai.MLDSA65,
    E2EE:          true,
})
if err != nil {
    return err
}
defer client.Close()
```

| ML-DSA mode | Endpoints | Receipt lookup ID | Signer |
| --- | --- | --- | --- |
| Plaintext | Chat, Text Completions, Responses, Messages | Response or stream ID | Gateway |
| Plaintext | Embeddings, Image Generations | `Inference-Id` header | Gateway |
| E2EE v4 | Chat, Embeddings, Image Generations | Decrypted ID | Selected model |

Use the HTTP adapter for Text Completions and Image Generations.
Only Chat supports encrypted streaming. ML-DSA excludes OHTTP, E2EE v3
and System One. Plaintext verifies only the Gateway, so a model policy
or Golden Measurements prevents the call. Encrypted inference selects an
ephemeral X-Wing key and requires the corresponding ML-DSA model signature.
`VerifyDeployment` returns one model report. The client checks Golden for
the selected report on every attempt, including after key rotation.
Disabling TLS binding forces fresh Gateway verification for each encrypted
ML-DSA call, even when the model reports are cached.

For standalone plaintext calls, specify `SigningAlgo` in the request options.
For encrypted calls, select the ephemeral key during deployment verification
and pass it to the request with `E2EE: true`. Use the
[standalone transport setup](./api-reference.md#standalone-inference) to
pin `connection` to the verified Gateway before sending the prompt.

```go
deployment, err := nearai.VerifyDeployment(ctx, model, nearai.VerifyDeploymentOptions{
    ClientOptions: connection,
    SigningAlgo:   nearai.MLDSA65,
    ModelKeyMode:  "ephemeral",
})
if err != nil {
    return err
}
pinned, err := nearai.NewPinnedTransport(nil, deployment.Gateway.SPKIFingerprint)
if err != nil {
    return err
}
defer pinned.CloseIdleConnections()
connection.HTTPClient = &http.Client{Transport: pinned}
receipt := nearai.NewResponseReceipt()
_, err = nearai.NewChatCompletion(ctx, params, nearai.ChatCompletionOptions{
    ClientOptions: connection,
    ModelKey:      deployment.ModelKey,
    E2EE:          true,
    Receipt:       receipt,
})
if err != nil {
    return err
}
_, err = nearai.VerifyResponse(ctx, receipt, nearai.VerifyResponseOptions{
    ClientOptions: connection,
    Gateway:       deployment.Gateway,
    Models:        deployment.Models,
})
return err
```

## Streaming

Read the complete stream and check `Err()` before verifying the receipt.
Close the stream even when iteration stops early. To verify before displaying
the text, buffer it until verification succeeds. This example uses
`strings.Builder` from the standard library.

```go
func streamChat(ctx context.Context, client *nearai.InferenceClient, model string) error {
	stream := client.Chat.Completions.NewStreaming(ctx, nearai.ChatCompletionsNewParams{
		Model:    model,
		Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("Hello!")},
	})
	defer stream.Close()

	var id string
	var output strings.Builder
	for stream.Next() {
		chunk := stream.Current()
		if chunk.ID != "" {
			id = chunk.ID
		}
		for _, choice := range chunk.Choices {
			output.WriteString(choice.Delta.Content)
		}
	}
	if err := stream.Err(); err != nil {
		return err
	}
	if _, err := client.VerifyResponse(ctx, id); err != nil {
		return err
	}
	fmt.Println(output.String())
	return nil
}
```

## Responses and Messages

Both endpoints require Gateway signatures. Use a client with E2EE off.
OHTTP is available with Ed25519. For JSON, verify the response or message ID.
For streams, save the ID below, finish reading and check `Err()` before
calling `client.VerifyResponse(ctx, id)`.

| Endpoint | Event | ID | Official SDK example |
| --- | --- | --- | --- |
| [Responses](../../examples/example-go/cmd/responses/main.go) | `response.created` | `event.Response.ID` | [OpenAI](../../examples/example-go/cmd/responses-with-openai-sdk/main.go) |
| [Messages](../../examples/example-go/cmd/messages/main.go) | `message_start` | `event.Message.ID` | [Anthropic](../../examples/example-go/cmd/messages-with-anthropic-sdk/main.go) |

## Verify embeddings

For plaintext ML-DSA, use `receipt.ID()` on a standalone request. With the
client, pass `option.WithResponseInto(&response)` where `response` is a
`*http.Response` and verify `response.Header.Get("Inference-Id")`. For
encrypted ML-DSA, read the decrypted ID from the result.

With Ed25519, Embeddings support E2EE v4 with the default model key, OHTTP or both.
Go decodes base64 vectors into floating-point values and preserves the
original response in `RawJSON()`. Use `encoding/json` to extract the optional
receipt ID from the native OpenAI result.

```go
result, err := client.Embeddings.New(ctx, nearai.EmbeddingsNewParams{
    Model: "Qwen/Qwen3-Embedding-0.6B",
    Input: openai.EmbeddingNewParamsInputUnion{OfArrayOfStrings: []string{"hello", "world"}},
})
if err != nil {
    return err
}
if field, ok := result.JSON.ExtraFields["id"]; ok {
    var id string
    if err := json.Unmarshal([]byte(field.Raw()), &id); err != nil {
        return err
    }
    if _, err := client.VerifyResponse(ctx, id); err != nil {
        return err
    }
}
```

For Ed25519 and ECDSA, a response ID does not guarantee that a signature
is available. If the response has no ID, the SDK returns the vectors without a receipt.
Applications that require a signed result should reject that case.
[Client example](../../examples/example-go/cmd/embeddings/main.go) · [OpenAI example](../../examples/example-go/cmd/embeddings-with-openai-sdk/main.go)

## Verify System One decisions

Leave E2EE and OHTTP off. Call `client.SystemOne(ctx, request)` and verify
`result.DecisionID` before using `result.Answers`. The ID comes from
`X-Generation-Id`. External clients using `client.HTTPClient()` must validate
their own questions and answers.
[Decision example](../../examples/example-go/cmd/systemone/main.go)

## Use the official OpenAI Go client

Use the verified HTTP client and matching base URL together. Disable outer SDK
retries so only NEAR AI controls replay. Import
`github.com/openai/openai-go/v3/option` as `openaioption`.

```go
api := openai.NewClient(
    openaioption.WithAPIKey(apiKey),
    openaioption.WithBaseURL(client.BaseURL()),
    openaioption.WithHTTPClient(client.HTTPClient()),
    openaioption.WithMaxRetries(0),
)
```

Call `api.Chat.Completions.New`, `api.Embeddings.New` or `api.Responses.New`,
then use `client.VerifyResponse` as above. The official Anthropic SDK appends
`v1/messages`, so supply the API root without the trailing `v1/` and set its
retry count to zero too.
[OpenAI example](../../examples/example-go/cmd/chat-completions-with-openai-sdk/main.go) · [Anthropic example](../../examples/example-go/cmd/messages-with-anthropic-sdk/main.go)

## Configure verification and deployment policies

The default Intel policy accepts `UpToDate`, `OutOfDate` and `TDRelaunchAdvised`
TCB statuses and rejects debug quotes. The SDK checks NVIDIA GPU evidence
when present. The following policies require GPU evidence and restrict Intel
TCB results to `UpToDate`.

For AMD SEV-SNP, the SDK maps successful verification to `UpToDate` with
an empty advisory list for compatibility. The built-in verifier checks a
minimum firmware baseline. A custom AMD verifier must enforce its own
baseline. This status does not indicate whether newer AMD firmware exists.

```go
options.GatewayVerification.Policy = nearai.GatewayVerificationPolicy{
    AcceptedTCBStatuses: []string{"UpToDate"},
}
options.ModelVerification.Policy = nearai.ModelVerificationPolicy{
    AcceptedTCBStatuses: []string{"UpToDate"},
    RequireGPUEvidence:  true,
}
```

Use `Policy.Deployment` to accept or reject verified deployments. The Gateway
callback receives an empty model ID and runs before model lookup. The model
callback receives the requested ID for each report that passes attestation.
For example, require verified Compose Manager actions for a particular model.

```go
options.ModelVerification.Policy.Deployment = func(_ context.Context, model string, d nearai.MeasuredDeployment) error {
    if model == managedModel && d.ComposeManager == nil {
        return fmt.Errorf("missing Compose Manager evidence for %s", model)
    }
    return nil
}
```

The client runs these checks when it establishes a session and reuses the
result until refresh. The standalone `VerifyDeployment` function runs them on
each call. Returning an error rejects that deployment.

### Configure attestation service URLs

The Gateway and Compose Manager use Intel TDX. Model reports can contain
Intel TDX or AMD SEV-SNP evidence and optional NVIDIA GPU evidence.
For SEV-SNP, inspect `SNPLaunchMeasurement` in the runtime measurements.
The OS image hash is unset. Golden Measurements rejects SEV-SNP deployments
that use Compose Manager.

Use base URLs without queries or fragments for Intel PCCS and AMD KDS.
If the PCCS lacks the root revocation list, the SDK can fetch it from
`certificates.trustedservices.intel.com`. For NVIDIA, use the full NRAS
and JWKS URLs. Changing NRAS leaves the signing key source unchanged.
Choose a trusted source for those keys.

```go
cpu := nearai.CPUVerifiers{
    Intel: nearai.CreateDefaultIntelCPUVerifier("https://attestation.example.com/pccs"),
    AMD:   nearai.CreateDefaultAMDCPUVerifier("https://attestation.example.com/kds"),
}
gpu := nearai.GPUVerifiers{
    NVIDIA: nearai.CreateDefaultNVIDIAGPUVerifier(nearai.DefaultNVIDIAGPUVerifierOptions{
        NRASURL: "https://attestation.example.com/nras/v3/attest/gpu",
        JWKSURL: "https://attestation.example.com/nras/.well-known/jwks.json",
    }),
}
options.GatewayVerification.CPU.Intel = cpu.Intel
options.ModelVerification.CPU = cpu
options.ModelVerification.GPU = gpu
```

Reusing the same verifier shares its hardware cache. Each GPU challenge
still requires a fresh verdict.

## Encryption and TLS binding

E2EE defaults to off. When enabled, Chat and Embeddings use v4 by default.
The model name and Chat streaming flag remain visible for routing. Chat also
supports v3 field encryption. Set `ModelKeyMode: "ephemeral"` in `InferenceOptions`
or `VerifyDeploymentOptions` to select a verified replica at random.
For standalone Chat, pass the returned `ModelKey` and set `E2EE: true`.
The key carries its verified mode. Ephemeral requests require E2EE v4 and a model signature.

If the service rejects an ephemeral key, the client tries another verified
key or refreshes the reports on the next attempt. When the service sets
`x-should-retry: false`, the change applies to the next caller request.
An explicit PQ key rejection retires the key for the next call without
replaying the prompt. An ordinary rate limit keeps the same key.
Standalone requests keep their supplied key across permitted retries.
To select a new key, run another deployment check.

OHTTP encapsulates supported inference requests to the Gateway and requires
Ed25519. Authorization and configured forwarded headers can remain visible to
the relay. Chat and Embeddings can combine OHTTP and E2EE.

The client binds the Gateway's TLS public key to the verified attestation by
default. A custom transport must be an `*http.Transport` for pinning.
For standalone inference, install `NewPinnedTransport` on the connection
yourself. With OHTTP enabled in `VerifyDeploymentOptions`, wrap that transport with
`NewOHTTPTransport` using the returned `OHTTPKeyConfig`.

### Connect through an application proxy

Set `options.BaseURL` to the proxy API root, including the `/v1/` prefix.
If a trusted proxy terminates TLS, `options.DisableTLSBinding = true`
transfers trust for that connection to the proxy.
Forward the inference routes you use plus `GET /v1/model/{model}`,
`GET /v1/attestation/report` and `GET /v1/signature/{id}`. OHTTP uses
`POST /ohttp` at the origin root. Preserve encoded IDs, query parameters,
signed bodies and SSE framing. Forward `X-Generation-Id` for System One.
The Gateway report request omits `Authorization`, `Api-Key` and `X-API-Key`.

## Manual verification

If your application manages HTTP itself, keep the original challenge, peer
TLS fingerprint, reports and signed bytes together.

1. Fetch Gateway evidence with `nearai.FetchGatewayAttestation(ctx, opts, query)`.
   Use `ClientOptions` for the connection and `GatewayAttestationFetchOptions`
   for the signing algorithm and TLS binding. Authenticate the report with
   `VerifyGatewayAttestation` and its matching `ClientBinding`.
2. Call `NewPinnedTransport(nil, gateway.SPKIFingerprint)`. Use the pinned
   transport in `opts.HTTPClient` for model reports, inference and
   signature lookup. Reject redirects when sending inference.
3. For a model with NEAR attestation, call
   `FetchModelAttestations(ctx, model, opts, query)` with
   `ModelAttestationFetchOptions`. Require at least one report and verify
   each with `VerifyModelAttestation` before sending inputs. Use
   `VerifyDeployment` to check model support and verify reports automatically.
4. Retain the exact request and response payloads, including all stream bytes.
   With E2EE, retain the encrypted bytes before decryption.
5. Fetch the signature with `FetchCompletionSignature(ctx, id, opts, algo)`.
   Enforce the endpoint's signer policy. Use `VerifyGatewayResponse` for a
   Gateway receipt or `VerifyModelResponse` with the selected model's evidence
   for a model receipt. `FindModelAttestationsForSignature` lists all verified
   reports sharing the signer's algorithm and address.

[Model evidence example](../../examples/example-go/cmd/verify-model-attestation/main.go)

### Verify evidence offline

Save each report, its original client binding and the materials from
`FetchGatewayCollateral` or `FetchModelCollateral`. Protect the original
challenges and trusted NVIDIA signing keys.

Pass the saved materials via `GatewayVerificationOptions.Collateral` or
`ModelVerificationOptions.Collateral` and omit custom hardware callbacks.
Missing required inputs fail locally. Omitting the optional Compose Manager
collateral skips that check.

Pass the verified reports to `FetchGoldenMeasurementsCatalog` to authenticate
the catalog and download the required Compose files. Check the deployment
offline with `VerifyGoldenMeasurements(ctx, gateway, models, catalog)`.
To save or transfer the catalog, [export and restore the signed materials](./api-reference.md#golden-measurements).
[Offline example](../../examples/example-go/cmd/verify-offline/main.go)

## Retention and lifecycle

Reuse a client and close it when finished. The default `AttestationTTL` and
`ResponseTTL` are each one hour. A pointer to zero disables the corresponding
cache. A client receipt retains request and response bytes until verification
reaches a final result or the receipt expires. Verify responses before expiry or
`ClearResponseCache()`. The SDK borrows the caller's HTTP client.

A standalone receipt keeps the wire bytes and signer constraints for its
lifetime. It retains no connection credentials or deployment evidence.
Each check uses the supplied reports and either the supplied signature or
a fresh lookup. Release the receipt when you finish verifying it.

Hardware verifier instances can reuse verified Intel and AMD collateral and
NVIDIA signing keys for up to 30 seconds. Share verifier instances across
clients or standalone deployment checks to reuse these materials. Each client
keeps its own deployment sessions and receipts.

[Cache example](../../examples/example-go/cmd/cache-reuse/main.go)

## Signature lookup access and retries

Use a bearer credential with access to the completion's workspace.
`ClientOptions.APIKey` takes precedence over an `Authorization` header. A
signature lookup can return HTTP 404 when the signature is pending, unknown
or inaccessible. If a lookup fails transiently, retry verification of the
existing receipt. Never resend the prompt just to obtain a signature.

`MaxRetries` defaults to zero extra attempts. Standalone deployment checks,
inference and signature lookups each take their own retry budget. Use
`nearai.WithMaxRetries(ctx, n)` for a standalone Cloud API fetch or
inference request. OpenAI and Anthropic apply their own retry and timeout
policies to their inference methods. Override the count for one call with
the provider’s `option.WithMaxRetries(n)`.

Encrypted ML-DSA verification makes up to three signature lookup attempts
in total. This budget is independent of `MaxRetries`. An explicit
`x-should-retry: false` stops the lookup early.

`client.HTTPClient()`, System One, deployment checks and signature lookups
retry transient network errors and HTTP 408, 409, 429 and 5xx. Model metadata,
reports and signature lookups also retry 425.
Signature lookups can retry 404. `x-should-retry` overrides the status
decision. Delays from `retry-after-ms` or `Retry-After` above 120 seconds
stop retries. Retrying inference can duplicate a request the server already
accepted. The SDK never restarts a partially read stream.

Hardware and Golden downloads have a separate 30-second budget including
waits and reads. Intel requests for one quote share that budget. Each
download allows two retries for transient network errors or HTTP 408,
429 and 5xx. AMD KDS uses a 10-second fallback for 429 without a delay.

## Handle errors

Use `errors.As` to read structured failures. A failed deployment check can
include evidence that passed before the failure. Use this partial result for
diagnostics only. The request remains blocked.

```go
var sdkError *nearai.Error
if errors.As(err, &sdkError) {
    fmt.Println(sdkError.Code, sdkError.Details)
    if partial := sdkError.PartialResult; partial != nil {
        fmt.Println("Verified model reports", len(partial.Models))
    }
}
```
