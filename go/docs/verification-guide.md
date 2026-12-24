# Go verification guide

Use the Go SDK to verify deployments before sending a prompt and explicitly
verify response signatures after receiving a completion. This guide covers
Gateway clients, the official OpenAI Go client, streaming, policies, encryption,
and response verification. See the [API reference](./api-reference.md)
for signatures, options, and result fields.

## Install

Requires Go 1.27.0 or later. In your Go module:

```sh
go get github.com/nearai/inference-sdk/go
```

Set `NEARAI_API_KEY` for the examples below. The SDK itself takes credentials
explicitly. Choose a model available to your account; E2EE requires a model with
supported attestation and encryption keys.

## Send and verify a completion

The client verifies the Gateway and supported model deployments before
inference. This example enables E2EE and verifies the response before printing it.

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
		E2EE:          true,
	})
	if err != nil {
		return err
	}
	defer client.Close()

	completion, err := client.Chat.Completions.New(ctx, nearai.ChatCompletionsNewParams{
		Model:    "z-ai/glm-5.3-flash",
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

E2EE defaults to `false`; set `E2EE: true` to enable it.

## Verify a deployment before Chat

With the `client` and `ctx` from the example above:

```go
evidence, err := client.Verify(ctx, "z-ai/glm-5.3-flash")
if err != nil {
	return err
}
fmt.Println("Verified at:", evidence.VerifiedAt)
for i, modelAttestation := range evidence.Models {
	fmt.Printf("Report %d TCB: %s\n", i+1, modelAttestation.TCBStatus)
}
```

`Verify` returns the verified attestations and the verification time.
`Models` is empty for Gateway-only verification. E2EE, Golden Measurements,
and model deployment policies require NEAR model attestation.

Use `client.VerifyWithOptions(ctx, model, nearai.VerifyOptions{ForceRefresh: true})` to refresh this model's attestations
and the shared [Golden catalog](../../GOLDEN_MEASUREMENTS.md#refresh-cached-data), if enabled.
Other requests can use the current session until it expires or a successful refresh replaces it.

## Use the official OpenAI Go client

The following function accepts an existing NEAR AI client and uses its verified
transport. Add these imports to your application:

```go
import (
	"context"
	"fmt"

	nearai "github.com/nearai/inference-sdk/go"
	openai "github.com/openai/openai-go/v3"
	openaioption "github.com/openai/openai-go/v3/option"
)
```

```go
func complete(ctx context.Context, client *nearai.InferenceClient, apiKey, model string) error {
	ai := openai.NewClient(
		openaioption.WithAPIKey(apiKey),
		openaioption.WithBaseURL(client.BaseURL()),
		openaioption.WithHTTPClient(client.HTTPClient()),
		openaioption.WithMaxRetries(0),
	)

	response, err := ai.Chat.Completions.New(ctx, openai.ChatCompletionNewParams{
		Model: model,
		Messages: []openai.ChatCompletionMessageParamUnion{
			openai.UserMessage("Hello!"),
		},
	})
	if err != nil {
		return err
	}

	if _, err := client.VerifyResponse(ctx, response.ID); err != nil {
		return err
	}
	for _, choice := range response.Choices {
		fmt.Println(choice.Message.Content)
	}
	return nil
}
```

Use the configured `BaseURL` and HTTP client together. Disable OpenAI automatic
retries to avoid replaying inference requests. This adapter supports Chat
Completions, Gateway [image generation](./api-reference.md#image-generation)
and Gateway [Responses creation](#responses-api).
Use `AttestationClient` for evidence and metadata.

## Streaming

Add `"strings"` to the imports above. Iterate the Chat stream, check
`stream.Err()`, close it, and verify the completion ID before displaying the text.

```go
func streamCompletion(ctx context.Context, client *nearai.InferenceClient, apiKey, model string) error {
	ai := openai.NewClient(
		openaioption.WithAPIKey(apiKey),
		openaioption.WithBaseURL(client.BaseURL()),
		openaioption.WithHTTPClient(client.HTTPClient()),
		openaioption.WithMaxRetries(0),
	)

	stream := ai.Chat.Completions.NewStreaming(ctx, openai.ChatCompletionNewParams{
		Model: model,
		Messages: []openai.ChatCompletionMessageParamUnion{
			openai.UserMessage("Hello!"),
		},
	})
	defer stream.Close()

	var completionID string
	var output strings.Builder
	for stream.Next() {
		chunk := stream.Current()
		if chunk.ID != "" {
			completionID = chunk.ID
		}
		for _, choice := range chunk.Choices {
			output.WriteString(choice.Delta.Content)
		}
	}
	if err := stream.Err(); err != nil {
		return err
	}
	if err := stream.Close(); err != nil {
		return err
	}
	if completionID == "" {
		return fmt.Errorf("stream has no completion ID")
	}

	if _, err := client.VerifyResponse(ctx, completionID); err != nil {
		return err
	}
	fmt.Println(output.String())
	return nil
}
```

With raw `net/http`, you can close the body after `[DONE]` or EOF and verify the completion ID.

## Verify System One decisions

Create a Gateway client with E2EE and OHTTP disabled. Send structured questions
with `client.SystemOne(ctx, request)`, then call
`client.VerifyResponse(ctx, result.DecisionID)` before using `result.Answers`.

The [API reference](./api-reference.md#system-one) describes request
and result types. To try a complete application, run the
[decision example](../../examples/example-go/gateway/systemone/main.go).

## Messages API

Import `github.com/anthropics/anthropic-sdk-go/v2` as `ant` to build message content.
Gateway clients support Messages creation as JSON or SSE. Leave model E2EE
disabled. OHTTP is available with Ed25519.

Verify the message `id` for JSON responses. For streams, verify
`message_start.message.id` after `message_stop`. Messages use Gateway receipts.

```go
message, err := client.Messages.New(ctx, nearai.MessagesNewParams{
    Model: "anthropic/claude-haiku-4-5", MaxTokens: 128,
    Messages: []ant.MessageParam{ant.NewUserMessage(ant.NewTextBlock("Hello"))},
})
if err != nil { return err }
_, err = client.VerifyResponse(ctx, message.ID)
```

For streaming, use `client.Messages.NewStreaming(ctx, params)`. You can verify when `message_stop` arrives. Check `stream.Err()` after iteration and close the stream when finished. Configure
custom Anthropic headers on the request or in `ClientOptions.Headers`.
See the [native example](../../examples/example-go/gateway/messages/main.go).

For the official Anthropic Go client, import `github.com/anthropics/anthropic-sdk-go/v2/option`
as `antoption` and pass `antoption.WithHTTPClient(client.HTTPClient())` and
`antoption.WithMaxRetries(0)`.
Set its base URL to the API root, such as `https://cloud-api.near.ai`, because it
appends `/v1/messages`. The inference client's base URL includes `/v1/`.
The [official SDK example](../../examples/example-go/gateway/messages-with-anthropic-sdk/main.go)
covers JSON and streaming, then verifies each response before printing it.

## Responses API

Gateway clients support Responses creation as JSON or SSE. Leave model E2EE
disabled. OHTTP is available with Ed25519.

Verify the response `id` for JSON responses. For streams, verify
`event.response.id` after a terminal event or EOF. Responses use Gateway receipts.

```go
response, err := client.Responses.New(ctx, nearai.ResponsesNewParams{
    Model: "z-ai/glm-5.3-flash", Store: openai.Bool(false),
    Input: nearai.TextInput("Reply with the word ok."),
})
if err != nil { return err }
receipt, err := client.VerifyResponse(ctx, response.ID)
```

Use `client.Responses.NewStreaming(ctx, params)` for SSE. Verify `event.Response.ID` when the stream emits `response.completed`, `response.incomplete`, or `response.failed`. Check `stream.Err()` after iteration.

## Configure verification and deployment policies

The default policy accepts `UpToDate`, `OutOfDate`, and `TDRelaunchAdvised` TCB
statuses, rejects debug quotes, and verifies GPU evidence when present. Require
stricter status and GPU policies through `ModelVerification` (or
`GatewayVerification` where appropriate):

```go
options := nearai.InferenceOptions{
	ClientOptions: nearai.ClientOptions{APIKey: apiKey},
	ModelVerification: nearai.VerificationOptions{
		Policy: nearai.AttestationPolicy{
			AcceptedTCBStatuses: []string{"UpToDate"},
			RequireGPUEvidence:  true,
		},
	},
}
```

Pass these options to `NewInferenceClient`.

Use `DeploymentPolicy` for model-aware admission. For example, this function
checks every configured image repository against your application-owned build
policies before prompts are sent:

```go
func imagePolicy(
	policies map[string]nearai.ImageProvenancePolicy,
	provenance nearai.ProvenanceOptions,
) func(context.Context, string, nearai.MeasuredDeployment) error {
	return func(ctx context.Context, model string, deployment nearai.MeasuredDeployment) error {
		if err := nearai.VerifyDeploymentImageProvenance(
			ctx, deployment.AppCompose, policies, provenance,
		); err != nil {
			return fmt.Errorf("reject deployment for %s: %w", model, err)
		}
		return nil
	}
}
```

Assign the returned callback to `options.DeploymentPolicy`. Supply nonempty
policies keyed by image repository, specifying the trusted GitHub repository,
workflow, and source constraints. Use `Commit` to pin reviewed source. See the
[image provenance API](./api-reference.md#image-build-provenance) for policy configuration.
The `imagePolicy` helper applies only to `options.DeploymentPolicy`, which runs
for model deployments. Gateway verification uses a callback without a model
argument. Use a separate helper for `options.GatewayVerification.DeploymentVerifier`:

```go
func gatewayImagePolicy(
	policies map[string]nearai.ImageProvenancePolicy,
	provenance nearai.ProvenanceOptions,
) nearai.DeploymentVerifier {
	return func(ctx context.Context, deployment nearai.MeasuredDeployment) error {
		return nearai.VerifyDeploymentImageProvenance(
			ctx, deployment.AppCompose, policies, provenance,
		)
	}
}
```

Use separate callbacks for model and Gateway image policies.

## Images deployed by Compose Manager

Use a model deployment callback to require authenticated deployment actions and
published-image provenance. The compose file and manager have independent policies:

```go
modelImages := map[string]nearai.ImageProvenancePolicy{
    "nearaidev/vllm-proxy-rs": {
        Repository: "nearai/inference-proxy", Workflow: ".github/workflows/build.yml",
    },
}
check := func(ctx context.Context, deployment nearai.MeasuredDeployment) error {
    return nearai.VerifyComposeManagerDeploymentImageProvenance(ctx, deployment, modelImages,
        nearai.ComposeManagerDeploymentImageProvenanceOptions{
            ComposeManagerImagePolicy: nearai.ComposeManagerImagePolicy{
                ImageRepository: "nearaidev/compose-manager",
                Build: nearai.ImageProvenancePolicy{
                    Repository: "nearai/compose-manager", Workflow: ".github/workflows/build.yml",
                },
            },
        })
}
// Gateway: ModelVerification: nearai.VerificationOptions{DeploymentVerifier: check}
```

This checks container image builds recorded by Compose Manager. Set source
commit or ref pins to restrict accepted builds. See the
[API reference](./api-reference.md#image-build-provenance) for file
selection and GitHub access options.

## Configure attestation service URLs

The built-in verifiers use these defaults:

| Service | URL |
| --- | --- |
| PCCS base | `https://api.trustedservices.intel.com` |
| AMD KDS base | `https://kdsintf.amd.com` |
| NRAS evidence | `https://nras.attestation.nvidia.com/v3/attest/gpu` |
| NVIDIA signing keys | `https://nras.attestation.nvidia.com/.well-known/jwks.json` |

The built-in verifiers reuse verified Intel DCAP collateral, AMD KDS collateral
and NVIDIA signing keys for up to 30 seconds per service URL, including custom
URLs. They verify every report and submit each GPU payload to NRAS once. If
the signing keys expire while waiting for the verdict or lack its key ID, the
SDK refreshes them once without resubmitting the payload. Caller-supplied
collateral bypasses these downloads and caches.

For Intel PCCS and AMD KDS, include any proxy path prefix in the base URL
and omit query strings and fragments. The SDK appends the collateral paths
and derives the VCEK query parameters from the AMD report.

Set `NRASURL` to the full NRAS POST URL. The SDK still fetches signing keys
from NVIDIA unless you set `JWKSURL` to a trusted key endpoint.
NRAS and JWKS URLs can include query strings. The SDK rejects fragments.

```go
verifiers := nearai.VerificationOptions{
    CPU: nearai.CPUVerifiers{
        Intel: nearai.CreateDefaultIntelCPUVerifier("https://attestation.example.com/pccs"),
        AMD:   nearai.CreateDefaultAMDCPUVerifier("https://attestation.example.com/kds"),
    },
    GPU: nearai.GPUVerifiers{
        NVIDIA: nearai.CreateDefaultNVIDIAGPUVerifier(nearai.DefaultNVIDIAGPUVerifierOptions{
            NRASURL: "https://attestation.example.com/nras/v3/attest/gpu",
            JWKSURL: "https://attestation.example.com/nras/.well-known/jwks.json",
        }),
    },
}
```

Set `ModelVerification` on either client or pass `verifiers` directly to
`VerifyModelAttestation` or `VerifyDirectModelAttestation`. The model's
`CPU.Intel` also verifies Compose Manager quotes. To configure the Gateway's
own quote verification, set `GatewayVerification.CPU.Intel` separately.

### AMD model reports

`DstackAttestation` can contain either Intel TDX or AMD SEV-SNP evidence.
For AMD, check `SNPLaunchMeasurement` in your deployment policy.
The SDK leaves the OS image hash unset.

To supply your own SEV-SNP verifier, set `CPU.AMD` to an `AMDCPUVerifier`.
It receives the raw report and any embedded certificates. It must verify
the certificate chain, signature, guest policy and firmware baseline before
returning the report data, host data and launch measurement. This bypasses
the built-in KDS client and cache. The SDK treats success as `UpToDate`
and checks the request and deployment bindings.

The built-in verifier fetches the revocation list and any missing certificates
from AMD KDS. Concurrent checks share downloads for the same URL.
On HTTP 429, it waits for the delay in
`Retry-After`, or 10 seconds if the header is unavailable. It retries once if
the wait fits within the original 15-second timeout.

## Encryption and TLS binding

Chat and image generation use E2EE v4 to encrypt the full request and response
payloads. The model name and Chat stream flag remain visible for routing.
Use the default model key for image generation. Only Chat supports v3 field
encryption with `E2EEVersion: nearai.E2EEVersion3`.
[Wire protocol](https://github.com/nearai/inference-proxy/blob/main/docs/e2ee.md)

Enable `OHTTP: true` to encrypt encapsulated requests and responses to the Gateway. `Authorization` and configured forwarded headers remain on
the outer HTTP request. OHTTP requires Ed25519 and can be combined with E2EE. See the
[encryption reference](./api-reference.md#encryption-and-transport) for standalone transport helpers.

Gateway requests use attested TLS pinning by default. For an application proxy,
set `DisableTLSBinding: true`.

## Manual verification

Set `opts.APIKey`, or leave it empty and supply an `Authorization` header in
`opts.Headers`, before using the example below for Gateway signature lookup.
For workspace-scoped lookup, use a key from the completion's organization and
workspace, even when inference uses a separate client.

For applications that own HTTP requests, use the standalone APIs in this order:

1. Create an `AttestationClient` and fetch Gateway evidence with a fresh binding.
2. Authenticate the report with `VerifyGatewayAttestation`.
3. Build a pinned transport with `NewPinnedTransport` using the verified Gateway
   fingerprint. Use the pinned HTTP client for Chat and as `ClientOptions.HTTPClient`
   when fetching model evidence or signatures.
4. Check the model metadata. If it supports NEAR model attestation, require at
   least one report and verify every report with `VerifyModelAttestation`.
5. If encrypting manually, pass a verified model key to `PrepareE2EEChatRequest`.
   Retain the exact encrypted request and response bytes before decrypting.
6. Fetch the completion signature and verify its kind with `VerifyModelResponse`
   or `VerifyGatewayResponse` against the corresponding authenticated evidence.

For example, this Gateway preflight rebuilds the evidence client after pinning.
Add `"errors"` and `"net/http"` to your imports:

```go
func manualPreflight(ctx context.Context, opts nearai.ClientOptions, model string) error {
	api, err := nearai.NewAttestationClient(opts)
	if err != nil {
		return err
	}
	fetch := nearai.FetchOptions{SigningAlgo: nearai.Ed25519}
	fetched, err := api.FetchGatewayAttestation(ctx, fetch)
	if err != nil {
		return err
	}
	gateway, err := nearai.VerifyGatewayAttestation(
		ctx, fetched.Attestation, fetched.ClientBinding, nearai.VerificationOptions{},
	)
	if err != nil {
		return err
	}

	pinned, err := nearai.NewPinnedTransport(nil, gateway.SPKIFingerprint)
	if err != nil {
		return err
	}
	defer pinned.CloseIdleConnections()

	opts.HTTPClient = &http.Client{
		Transport: pinned,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	api, err = nearai.NewAttestationClient(opts)
	if err != nil {
		return err
	}
	metadata, err := api.FetchModelMetadata(ctx, model)
	if err != nil {
		return err
	}
	// This example permits Gateway-only verification. If your application requires
	// model attestation, return an error when this check is false.
	if nearai.SupportsNearModelAttestation(metadata) {
		models, err := api.FetchModelAttestations(ctx, model, fetch)
		if err != nil {
			return err
		}
		if len(models.Attestations) == 0 {
			return errors.New("gateway returned no model attestations")
		}
		for _, report := range models.Attestations {
			if _, err := nearai.VerifyModelAttestation(
				ctx, report, models.ClientBinding, nearai.VerificationOptions{},
			); err != nil {
				return err
			}
		}
	}

	// Continue here using opts.HTTPClient for Chat and the rebuilt api for
	// FetchCompletionSignature. Keep the verified evidence and exact wire bytes.
	return nil
}
```

This preflight demonstrates transport setup; the bare examples include Chat,
encryption, response signatures, and application deployment policies.

Keep the exact encrypted request and response bytes for signature verification.
See the [bare examples](../../examples/example-go/README.md) for the complete flow.

`provider_tee` receipts verify a model signature; `gateway` receipts verify a
Gateway signature over the request and response bytes.

## Retention and lifecycle

Reuse the client across requests and close it when finished. Close each response body.

Set `AttestationTTL` to control deployment verification reuse; a pointer to zero
verifies every request. Verify responses before `ResponseTTL` expires.
Both default to one hour.

## Experimental direct endpoints

The experimental Direct client sends Chat requests to the configured model
endpoint. It verifies every supplied model report before inference. E2EE is off
by default. Enable it to encrypt the prompt with a verified model key. A receipt
must match the selected model signer and includes all matching reports.

[Native Chat example](../../examples/example-go/direct/chat-completions/main.go) · [Standalone verification example](../../examples/example-go/direct/chat-completions-bare/main.go)

## Signature lookup access and retries

**A bearer credential is required for the Gateway signature API.** Configure
`ClientOptions.APIKey`, or supply an `Authorization` header through
`ClientOptions.Headers` while leaving the API key option unset. Both paths authenticate signature
requests; a configured API key takes precedence over the supplied header. The
constructor permits omitted credentials for unauthenticated attestation report
retrieval, but Gateway signature lookup requires authentication.

For workspace-scoped lookup, use a key from the organization and workspace that
created the completion. A different key in that same workspace is sufficient.
When inference and attestation use separate clients, configure credentials on
both; the attestation client does not inherit the inference client's key. The
SDK cannot infer a workspace from a completion ID or check key ownership locally.

A signature HTTP 404 can mean that the signature is not ready, the ID is unknown,
the caller is outside its owning workspace, or the stored signature has no owner
metadata. These cases are indistinguishable to the SDK. The existing retryable
classification permits another attempt; it does not promise eventual success.
Signature fetch methods make one request per call and do not switch credentials
or automatically retry a 404. Bound application retries by both attempt count
and a deadline, and retry only when a signature is reasonably expected to become
available. Do not repeat inference to recover a missing receipt.

Use the original workspace's credentials for later retrieval, including after
switching workspaces. Historical signatures without recorded ownership may remain
unavailable regardless of retries. Already retrieved signatures can still be
verified locally with the corresponding bytes and attestation evidence.

## Handle errors

Use Go's `errors.As` and `errors.Is`; add `"errors"` to your imports:

```go
func inspectError(err error) {
	var sdkError *nearai.Error
	if errors.As(err, &sdkError) {
		fmt.Println(sdkError.Code, sdkError.Retryable, sdkError.Details)
	}
	if errors.Is(err, context.Canceled) {
		fmt.Println("request canceled")
	}
}
```

If signature retrieval fails transiently, retry `VerifyResponse` for the existing completion.
