# TypeScript SDK API reference

`InferenceClient` verifies Gateway and model deployments before sending inference requests.

[Chat Completions](#chat-completions) · [Responses](#responses) · [Messages](#messages) · [System One](#system-one)

The `openai`, `ant`, and `typesafe` namespaces re-export the public APIs of
the official packages alongside the SDK’s inference types. For example,
`openai.OpenAI` is the official OpenAI client constructor.

```ts
import { openai, ant, typesafe } from '@nearai/inference-sdk';

type ChatRequest = openai.ChatCompletionsCreateParams;
type MessageStream = ant.MessagesStream;
type Decision = typesafe.SystemOneDecision;
```

## Client setup

```ts
import { InferenceClient } from '@nearai/inference-sdk/node';

const client = new InferenceClient({ apiKey });
```

The Node entry point binds the Gateway's TLS key to its attestation by default.
Use `@nearai/inference-sdk` in browsers. The browser entry point verifies the Gateway
report without TLS peer binding. For external SDKs, pass `client.fetch` as their
transport. `client.getBaseUrl()` returns the configured API base URL.


## Chat Completions

`POST /v1/chat/completions`

```ts
const completion = await client.chat.completions.create({ model, messages });
await client.verifyResponse(completion.id);
```

Chat supports OpenAI messages, streaming, and optional E2EE to a
verified model key. With `stream: true`, take the ID from a completion chunk.
[Chat example](../../examples/example-js/gateway/chat-completions.ts)

## Responses

`POST /v1/responses`

```ts
const response = await client.responses.create({ model, input, store: false });
await client.verifyResponse(response.id);
```

Creates a stateless OpenAI Response with a Gateway receipt. For streaming,
use `event.response.id` from a response lifecycle event. Keep `e2ee` off.
OHTTP is available. [Responses example](../../examples/example-js/gateway/responses.ts)

## Messages

`POST /v1/messages`

```ts
const message = await client.messages.create({ model, messages, max_tokens: 128 });
await client.verifyResponse(message.id);
```

Creates an Anthropic Message with a Gateway receipt. For streaming, use
`message_start.message.id`. Keep `e2ee` off. OHTTP is available.
[Messages example](../../examples/example-js/gateway/messages.ts)

## System One

`POST /v1/systemone`

```ts
const decision = await client.systemOne(
  { model, state, questions },
  { retry: { maxRetries: 1 } },
);
await client.verifyResponse(decision.decisionId);
```

Returns structured answers in `decision.answers`. Use `decisionId` from the
`X-Generation-Id` response header for verification. Requests use nonstreaming
JSON with `e2ee` and `ohttp` off. The request accepts named `noul`, `choice`,
`score`, or `box` questions and optional image `assets`. Per-call options accept
`headers`, `timeout`, `signal`, and `retry.maxRetries`. The transport reads only `maxRetries` from the TypeSafe retry policy and uses the client limit (default `0`) when the count is omitted. [Request and answer types](../src/typesafe.ts) · [System One example](../../examples/example-js/gateway/systemone.ts) · [TypeSafe SDK integration](./verification-guide.md#use-the-official-typesafe-sdk)

Each question requires `instructions` containing a string, JSON object, or array.
The official TypeSafe types allow omission. The native client checks this field
before sending the request.
For score questions, the TypeSafe JavaScript client requires at least two criteria.

Each requested question must have an answer of the corresponding type before
the native client retains a receipt. Receipt verification uses the original
response bytes.

The deprecated `client.systemone.create(request)` method returns a `SystemOneResult`.
Read answers from `result.data.answers` and pass `result.decisionId` to
`verifyResponse`. Its `data.usage.input_tokens` and `data.usage.output_tokens` are
nonnegative integers. The SDK root also exports `SystemOneRequest` and `SystemOneResult`.

## Client options

| Option | Use |
| --- | --- |
| `maxRetries` | Extra attempts for transient inference failures. Defaults to `0` (one send). Pass `{ maxRetries: n }` as the second argument to `create` for Chat, Responses, or Messages. |
| `apiKey`, `headers` | Bearer credential and additional request headers. |
| `baseUrl` | API root. Defaults to `https://cloud-api.near.ai/v1`. |
| `signingAlgo` | `ed25519` by default, or `ecdsa`. |
| `e2ee`, `e2eeVersion` | Chat E2EE is off by default. When enabled, v4 encrypts the full payload. Set `e2eeVersion: 3` to use v3 field encryption. |
| `ohttp` | Encrypt supported HTTP exchanges to the Gateway. Defaults to `false` and requires Ed25519. |
| `attestationCacheTimeToLiveMs` | How long verified deployments can be reused. Defaults to one hour. Set to `0` to verify each request. |
| `responseCacheTimeToLiveMs` | How long a completed response can be verified. Defaults to one hour. Set to `0` to disable retention. |
| `gatewayVerification`, `modelVerification` | Set attestation policies and quote, deployment, or GPU verifiers. |
| `deploymentPolicy` | Check the requested model and its measured deployment. Throw to reject it. |

Each attempt gets its own `timeout`. A timeout while waiting for response headers can trigger a retry.
For Chat, Responses, and Messages, a timeout while reading the response body ends the call.
An `AbortSignal` cancels the active attempt or pending retry.

For a proxy that terminates TLS, or an HTTP endpoint, set
`gatewayVerification.includeSpkiFingerprint` to `false` in Node.
[Client option types](../src/types/inference-client.ts) · [Verification guide](./verification-guide.md)

## Deployments and receipts

**Before inference.** `await client.verify(model)` returns `gateway`, `models`,
and `verifiedAt`. Every returned model report must verify. Models without NEAR
model attestation use Gateway-only verification. Model E2EE and model deployment
policies require verified model evidence. The verified Gateway and model
attestations expose their original decoded reports in `report`.
Pass `{ forceRefresh: true }` as the second argument to refresh the model's cached reports.

**After inference.** `await client.verifyResponse(id)` verifies the signature
over the original request and response bytes. Read JSON responses before verification.
For streams, you can verify as soon as the terminal event arrives. Chat ends with
`[DONE]`, Messages with `message_stop`, and Responses with `response.completed`,
`response.incomplete`, `response.failed`, or `[DONE]`. Chat and Responses also
accept EOF after a valid response ID. The signature covers any trailing bytes.

The result contains `id`, `signature`, and `signatureKind`.

- `provider_tee` — `attestations` contains every verified report sharing the selected model signer. The deprecated `attestation` holds the report used to select the request key.
- `gateway` — `attestation` contains the verified Gateway report.

`completionId` is a deprecated alias for `id`. Use `client.clearResponseCache()`
to discard retained responses.

## Standalone verification

Use `new AttestationClient({ apiKey })` when managing evidence and signed bytes
yourself. Use the same signing algorithm for evidence and signature lookups.

1. `fetchModelMetadata(model)` reports attestation support. `fetchGatewayAttestation({ signingAlgo })` returns `attestation` and `clientBinding`. `fetchModelAttestations({ model, signingAlgo })` returns `attestations` and `clientBinding`. Use `signingAddress` to filter model reports.
2. Pass each report and its matching `clientBinding` to `verifyGatewayAttestation` or `verifyModelAttestation`. Verified evidence includes the signer, TCB status, and measured deployment.
3. After inference, call `fetchCompletionSignature({ completionId, signingAlgo })`. For `provider_tee`, `findModelAttestationsForSignature` selects verified reports with the same signing algorithm and address. The deprecated `findModelAttestationForSignature` returns the first match.
4. Use `verifyModelResponse` or `verifyGatewayResponse` with `requestBody`, `responseBody`, `signature`, and the corresponding `attestation`. These functions throw on verification failure. For E2EE, supply the encrypted wire bytes.

Signature lookup requires a bearer credential with access to the completion.
The default transport rejects redirects for metadata, attestation, and signature requests.
[Manual workflow](./verification-guide.md#verify-gateway-requests-manually) · [Verification types](../src/types/verification.ts)

## Experimental Direct client

Use `DirectInferenceClient` with the model endpoint in `baseUrl` to send Chat Completions directly.
Call `verifyResponse(id)` with the completion ID to verify a response.
The preflight result includes `servingAttestation` and `attestations`. The receipt’s `attestations` contains the reports matching its signer.
For standalone verification, use `DirectAttestationClient`, `verifyDirectModelAttestations`, and `verifyDirectModelResponse`.
[Direct usage and examples](./verification-guide.md#use-a-direct-model-endpoint)

## Encryption and transport

- `prepareE2eeChatRequest({ request, modelKey })` returns an encrypted `request` and its `decryptResponse` function.
- `prepareE2eeV4Request` encrypts the full JSON payload for Chat, text completions, embeddings, rerank, score, and image generation.
- `verifyOhttpKeyConfig` authenticates the Gateway key configuration. Pass the resulting bytes to `createOhttpFetch` to create an OHTTP transport.
- `createPinnedTlsFetch` from the Node entry point creates an HTTPS transport pinned to one or more verified SPKI fingerprints.

To customize quote or GPU verification, use `createTdxQuoteVerifier` or
`createGpuEvidenceVerifier`. [Service configuration](./verification-guide.md#configure-attestation-service-urls)

## Image build provenance

`verifyDeploymentImageProvenance` checks the digest-pinned images in a verified
`appCompose` against the required `imagePolicies`. Each policy identifies a build
repository and workflow and can restrict its source ref, commit, or signing identity.

`verifyComposeManagerDeploymentImageProvenance` checks images from the recorded
Compose file and the Compose Manager startup image. Pass the measured `deployment`,
`imagePolicies`, and `composeManagerImagePolicy`. Use `composeFile` to select a
specific file and `composeRepository` to select its repository.

For a single digest, `fetchImageProvenance` retrieves the Sigstore bundles and
`verifyImageProvenance` returns the verified build identity. Use `githubToken`
for GitHub or `githubApiUrl` for a compatible backend.
[Provenance options](../src/types/provenance.ts) · [Compose Manager example](./verification-guide.md#model-images-deployed-by-compose-manager)

## Errors

`ApiError` reports request or retrieval failures. `VerificationError` reports
rejected evidence or signatures. Use `failure.code` to identify the failure
and `retryable` to decide whether to try the operation again.
`getSdkError(error)` extracts an SDK error wrapped by OpenAI or Anthropic.
