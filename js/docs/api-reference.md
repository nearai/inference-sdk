# TypeScript SDK API reference

`InferenceClient` verifies Gateway and model deployments before sending inference requests.

[Chat Completions](#chat-completions) · [Image generation](#image-generation) · [Responses](#responses) · [Messages](#messages) · [System One](#system-one)

## Client setup

```ts
import { InferenceClient } from '@nearai/inference-sdk/node';

const client = new InferenceClient({ apiKey });
```

The Node entry point binds the Gateway's TLS key to its attestation by default.
Use `@nearai/inference-sdk` in browsers. The browser entry point verifies the Gateway
report without TLS peer binding. For external SDKs, pass `client.fetch` as their
transport. `client.getBaseUrl()` returns the configured API base URL.

Import request, response and stream types from the SDK root. Use `openai`,
`ant` and `typesafe` for nested types.

## Chat Completions

`POST /v1/chat/completions`

```ts
const completion = await client.chat.completions.create({ model, messages });
await client.verifyResponse(completion.id);
```

Chat supports OpenAI messages, streaming, and optional E2EE to a
verified model key. With `stream: true`, take the ID from a completion chunk.
[Chat example](../../examples/example-js/gateway/chat-completions.ts)

## Image generation

`POST /v1/images/generations` · `ImageGenerateParams` → `ImagesResponse`

```ts
const result = await client.images.generate({
  model: 'black-forest-labs/FLUX.2-klein-4B',
  prompt: 'A small sailboat on a calm lake',
});
if (result.id) await client.verifyResponse(result.id);
```

Read the images from `result.data`. A response without an ID has no verifiable
receipt. Image generation is non-streaming and supports OHTTP and E2EE v4
with the default model key.
[Image generation example](../../examples/example-js/gateway/image-generation.ts)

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

Disable E2EE and OHTTP. Streaming is unsupported. Read answers from
`decision.answers`. Each named `noul`, `choice`, `score`, or `box` question requires
`instructions` (a string, object or array). Score questions require at least two criteria.
Use `assets` for PNG or JPEG images.

Use `headers`, `timeout` and `signal` for per-call settings. The transport
reads only `maxRetries` from the TypeSafe retry policy.
[Request and answer types](../src/types/systemone.ts) · [System One example](../../examples/example-js/gateway/systemone.ts) · [TypeSafe SDK integration](./verification-guide.md#use-the-official-typesafe-sdk)

## Client options

| Option | Use |
| --- | --- |
| `maxRetries` | Extra inference attempts (default `0`). Pass `{ maxRetries: n }` as the second argument to `create` or `generate`. |
| `apiKey`, `headers` | Bearer credential and additional request headers. |
| `baseUrl` | API root. Defaults to `https://cloud-api.near.ai/v1`. |
| `signingAlgo` | `ed25519` by default, or `ecdsa`. |
| `e2ee`, `e2eeVersion` | Off by default. When enabled, v4 encrypts the full Chat or image generation payload. Only Chat supports v3 field encryption. |
| `ohttp` | Encrypt supported HTTP exchanges to the Gateway. Defaults to `false` and requires Ed25519. |
| `attestationCacheTimeToLiveMs` | How long verified deployments can be reused. Defaults to one hour. Set to `0` to verify each request. |
| `responseCacheTimeToLiveMs` | How long a completed response can be verified. Defaults to one hour. Set to `0` to disable retention. |
| `gatewayVerification`, `modelVerification` | Set attestation policies and quote, deployment, or GPU verifiers. |
| `goldenMeasurements` | Pass `createDefaultGoldenMeasurementsVerifier()` to check the [signed production catalog](../../GOLDEN_MEASUREMENTS.md) before inference, or supply your own verifier. Omit to disable this check. |
| `deploymentPolicy` | Check the requested model and its measured deployment. Throw to reject it. |

`timeout` applies per attempt. Chat, image generation, Responses, and Messages retry
timeouts only before response headers arrive. An `AbortSignal` cancels an active attempt or pending retry.

For a proxy that terminates TLS, or an HTTP endpoint, set
`gatewayVerification.includeSpkiFingerprint` to `false` in Node.
[Client option types](../src/types/inference-client.ts) · [Verification guide](./verification-guide.md)

## Deployments and receipts

**Before inference.** `await client.verify(model)` returns `gateway`, `models`,
and `verifiedAt`. Models without NEAR model attestation use Gateway-only
verification by default. Model E2EE, Golden Measurements, and model deployment
policies require verified model evidence.
The verified Gateway and model attestations expose their original decoded
reports in `report`.
Pass `{ forceRefresh: true }` as the second argument to refresh the model's cached reports and the built-in verifier's online Golden catalog, if enabled.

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
3. To check Golden Measurements, call `await verifyGoldenMeasurements({ gateway, models })` with the verified Gateway and at least one verified model report. An empty model list fails with `policy.model_attestation_required`. [Gateway example](../../examples/example-js/gateway/chat-completions-bare.ts)
4. After inference, call `fetchCompletionSignature({ completionId, signingAlgo })`. For `provider_tee`, `findModelAttestationsForSignature` selects verified reports with the same signing algorithm and address. The deprecated `findModelAttestationForSignature` returns the first match.
5. Use `verifyModelResponse` or `verifyGatewayResponse` with `requestBody`, `responseBody`, `signature`, and the corresponding `attestation`. These functions throw on verification failure. For E2EE, supply the encrypted wire bytes.

Signature lookup requires a bearer credential with access to the completion.
The default transport rejects redirects for metadata, attestation, and signature requests.
[Manual workflow](./verification-guide.md#verify-gateway-requests-manually) · [Verification types](../src/types/verification.ts)

Use `createDefaultIntelCpuVerifier` for `verifiers.cpu.intel`,
`createDefaultAmdCpuVerifier` for `verifiers.cpu.amd` and
`createDefaultNvidiaGpuVerifier` for `verifiers.gpu.nvidia`.
[Service configuration](./verification-guide.md#configure-attestation-service-urls)

### Golden Measurements

By default, `verifyGoldenMeasurements` fetches the latest signed catalog.
For offline checks, pass a `catalog` created with
`await GoldenMeasurementsCatalog.fromSigned(catalogJson, signatureBundle, composeFiles)`.
Use the original catalog bytes (`Uint8Array`), the Sigstore bundle text (`string`)
and the original Compose file bytes (`Uint8Array[]`).

Pass `verifier` to reuse the client's verifier or supply your own.
`createDefaultGoldenMeasurementsVerifier()` accepts `url`, `certificateIdentity`
and `catalogCacheTimeToLiveMs` for online checks, or `catalog` for a fixed snapshot.
A custom verifier receives `{ gateway, models }` and returns a `GoldenMeasurementsResult`
or a promise for one. It replaces the built-in checks and manages its own cache.

### Verify an attestation with caller-supplied collateral

Pass the report and its matching client binding to `verifyModelAttestation`
or `verifyGatewayAttestation`. Use the nonce from your request and, for TLS-bound
reports, the peer SPKI fingerprint you observed.

By default, the SDK fetches the collateral it needs. To supply it yourself,
pass `collateral: { cpu, gpu, composeManager }` for a model or `collateral: { cpu }` for the Gateway.
When you supply collateral, verification fails if a required input is missing
or incompatible. The SDK will not fetch a replacement.
Omit `collateral` when using custom CPU or GPU verifiers. You can still supply
a `deployment` callback with offline collateral.

See the [model attestation example](../../examples/example-js/gateway/verify-model-attestation.ts).

Use `await parseModelCollateralParams(report)` to get separate lookup parameters for the model and any Compose Manager. Use `await parseModelCpuCollateralParams(report)` to skip the manager quote. Both helpers read unverified evidence without making network requests.

- **Intel TDX** — For quotes with an embedded PCK chain, the helper returns the FMSPC and CA type. Keep the original PCS response bodies and issuer-chain headers. If the quote omits the chain, supply the PCK certificate separately.
- **AMD SEV-SNP** — For model reports, supply `AmdSnpCollateral` with `kind: "amd"`. Always include the CRL. Add the VCEK and signing chain only when the report lacks certificates. Use the raw response bytes from the returned AMD KDS paths.
- **NVIDIA** — Keep each NRAS request body with its signed verdict because reports can share a nonce. Supply independently trusted public keys. The SDK checks the signature, issuer, validity period, nonce and verdict. Successful verification returns `verified` and satisfies `gpuEvidence: 'required'`.
- **Compose Manager** — The report already contains the manager’s quote and action log. Use `composeManagerAttestation.intelQuote` to select its TDX collateral. Omitting `composeManager` skips this check even when the report includes the evidence. If you require it, check `verified.deployment.composeManager`.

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
