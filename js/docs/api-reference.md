# TypeScript SDK API reference

Use `InferenceClient` to reuse verified deployments and keep response receipts.
Use [standalone functions](#standalone-inference) to control when verification runs.

| With an `InferenceClient` | Standalone | Result after `await` |
| --- | --- | --- |
| [`client.verifyDeployment(model)`](#deployments-and-receipts) | `verifyDeployment(model)` | `AttestationVerificationResult` |
| [`client.chat.completions.create(body)`](#chat-completions) | `createChatCompletion(body)` | `ChatCompletion` or `ChatCompletionsStream` |
| [`client.embeddings.create(body)`](#embeddings) | `createEmbedding(body)` | `CreateEmbeddingResponse` or `Base64EmbeddingResponse` |
| [`client.images.generate(body)`](#image-generation) | `generateImage(body)` | `ImagesResponse` |
| [`client.responses.create(body)`](#responses) | `createResponse(body)` | `Response` or `ResponsesStream` |
| [`client.messages.create(body)`](#messages) | `createMessage(body)` | `Message` or `MessagesStream` |
| [`client.systemOne(body)`](#system-one) | `systemOne(body)` | `SystemOneDecision` |
| [`client.verifyResponse(id)`](#deployments-and-receipts) | `verifyResponse(receipt, options)` | `VerifiedCompletionResult` |
| [`client.fetch(input, init?)`](#client-setup) | — | Fetch `Response` |

[Client options](#client-options) · [Manual verification](#manual-verification) · [Golden Measurements](#golden-measurements) · [Encryption and transport](#encryption-and-transport) · [Errors](#errors) · [Migration](#migration)

## Package entry points

`@nearai/inference-sdk` automatically selects the Node.js or browser implementation.
To choose manually, import from `@nearai/inference-sdk/node` or `@nearai/inference-sdk/browser`.

Client and standalone calls share the SDK request and result types.
Use a provider namespace or subpath for nested types.

| API | SDK request type | Provider namespace | Provider subpath |
| --- | --- | --- | --- |
| Chat Completions | `ChatCompletionsCreateParams` | `openai` | `@nearai/inference-sdk/openai` |
| Embeddings | `EmbeddingCreateParams` | `openai` | `@nearai/inference-sdk/openai` |
| Image generation | `ImageGenerateParams` | `openai` | `@nearai/inference-sdk/openai` |
| Responses | `ResponsesCreateParams` | `openai.responses` (types) | `@nearai/inference-sdk/openai` |
| Messages | `MessagesCreateParams` | `anthropic` | `@nearai/inference-sdk/anthropic` |
| System One | `SystemOneParams` | `typesafe` | `@nearai/inference-sdk/typesafe` |

## Client setup

```ts
import { InferenceClient } from '@nearai/inference-sdk';

const client = new InferenceClient({ apiKey });
```

The constructor takes [`InferenceClientOptions`](#client-options).
`client.getBaseUrl()` returns the configured API root. Use `client.fetch`
as a provider SDK transport or POST directly to a supported endpoint under
that root. Read the body before verifying the response.

## Standalone inference

Standalone functions send requests directly, without fetching model metadata
or attestation reports. All five accept `(body, options?, requestOptions?)`.

```ts
import { createChatCompletion } from '@nearai/inference-sdk';

const body = { model, messages: [{ role: 'user' as const, content: 'Hello' }] };
const completion = await createChatCompletion(body, { apiKey });
```

All five functions accept `baseUrl`, `apiKey`, `headers`, `maxRetries`,
`fetch` and a per-request `receipt`. Use `signingAlgo` to select the
Gateway signer for plaintext requests.

| Function | Options | Additional fields |
| --- | --- | --- |
| `createChatCompletion` | `ChatCompletionOptions` | `modelKey`, `e2ee`, `e2eeVersion`, `modelKeyMode` |
| `createEmbedding` | `EmbeddingOptions` | `modelKey`, `e2ee` (v4 only) |
| `generateImage` | `ImageGenerationOptions` | `modelKey`, `e2ee` (v4 only) |
| `createResponse` | `ResponseOptions` | `modelKey` |
| `createMessage` | `MessageOptions` | — |
| `systemOne` | `SystemOneOptions` | `modelKey` |

Pass the `ModelKey` from `verifyDeployment` as `modelKey` to pin routing
across retries. Classical keys can also pin plaintext requests.
Omit the key for Gateway-only deployments.
Encrypted Chat, Embeddings and image generation require a trusted model key.
[Routing and signatures by endpoint](../../ARCHITECTURE.md#routing-and-signatures)

```ts
import {
  createResponseReceipt,
  verifyDeployment,
  verifyResponse,
} from '@nearai/inference-sdk';

const { gateway, models, modelKey } = await verifyDeployment(model, {
  goldenMeasurements: true,
});
const receipt = createResponseReceipt();
const reply = await createChatCompletion(body, {
  apiKey, modelKey, e2ee: true, receipt,
});
await verifyResponse(receipt, { apiKey, gateway, models });
console.log(reply.choices[0]?.message.content);
```

Use a fresh receipt per request. Read the full JSON response or stream
before calling `verifyResponse`. By default, it looks up the signature by
`receipt.id` and checks the recorded bytes. Retrying the lookup never
resends the prompt.

Reading `receipt.id` before the SDK captures an ID raises
`api.completion_not_found`. The [Standalone Chat example](../../examples/example-js/chat-completions-standalone.ts)
shares a TLS-pinned `fetch` between inference and signature lookup.

## Chat Completions

`POST /v1/chat/completions`

```ts
const completion = await client.chat.completions.create({ model, messages });
await client.verifyResponse(completion.id);
```

With `stream: true`, take the ID from a completion chunk. Chat supports OHTTP
and E2EE with a verified model key.
[Chat example](../../examples/example-js/chat-completions.ts)

## Embeddings

`POST /v1/embeddings`

```ts
const result = await client.embeddings.create({ model, input: ['hello', 'world'] });
await client.verifyResponse(result.id);
const vector = result.data[0].embedding;
```

Each `embedding` is a numeric vector by default. Set `encoding_format: 'base64'`
for strings. Both result types expose the receipt ID as `result.id`.
[Embeddings example](../../examples/example-js/embeddings.ts) ·
[OpenAI SDK example](../../examples/example-js/embeddings-with-openai-sdk.ts)

## Image generation

`POST /v1/images/generations` · `ImageGenerateParams`

```ts
const result = await client.images.generate({ model, prompt: 'A small sailboat' });
await client.verifyResponse(result.id);
```

[Image generation example](../../examples/example-js/image-generation.ts)

## Responses

`POST /v1/responses`

```ts
const response = await client.responses.create({ model, input, store: false });
await client.verifyResponse(response.id);
```

`ResponsesCreateParams` requires `model`. The result is a stateless OpenAI
Response with a Gateway receipt. For streaming,
use `event.response.id` from a lifecycle event. Leave `e2ee` off.
OHTTP is available. [Responses example](../../examples/example-js/responses.ts)

## Messages

`POST /v1/messages`

```ts
const message = await client.messages.create({ model, messages, max_tokens: 128 });
await client.verifyResponse(message.id);
```

Creates an Anthropic Message with a Gateway receipt. For streaming, use
`message_start.message.id`. Keep `e2ee` off. OHTTP is available.
[Messages example](../../examples/example-js/messages.ts)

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

Pass TypeSafe request options such as `headers`, `timeout`, `signal` and `retry`
as the second argument to `client.systemOne`.
[Request and answer types](../src/types/inference.ts) · [System One example](../../examples/example-js/systemone.ts) · [TypeSafe SDK integration](./verification-guide.md#use-the-official-typesafe-sdk)

## Client options

| Option | Use |
| --- | --- |
| `maxRetries` | Extra attempts per Cloud API request. Defaults to `0`. |
| `apiKey`, `headers` | Bearer credential and additional request headers. |
| `baseUrl` | API root. Defaults to `https://cloud-api.near.ai/v1`. |
| `signingAlgo` | `ed25519` by default, `ecdsa`, [`ml-dsa-65` or `ml-dsa-87`](./verification-guide.md#post-quantum-signatures-and-encryption). |
| `e2ee`, `e2eeVersion` | Off by default. v4 encrypts the full payload for Chat, Embeddings and image generation. Only Chat supports v3 field encryption (`e2eeVersion: 3`). |
| `modelKeyMode` | Encrypted ML-DSA requests select a replica key automatically. For Ed25519 or ECDSA Chat with E2EE v4, set `'ephemeral'` to require a replica key and a model-signed receipt. |
| `ohttp` | Encrypt supported HTTP exchanges to the Gateway. Defaults to `false` and requires Ed25519. |
| `attestationCacheTimeToLiveMs` | How long verified deployments can be reused. Defaults to one hour. Set to `0` to verify each request. |
| `responseCacheTimeToLiveMs` | How long a completed response can be verified. Defaults to one hour. Set to `0` to disable retention. |
| `gatewayVerification` | Set CPU verifiers and attestation policy. `policy.deployment(deployment)` checks the Gateway before model lookup. |
| `modelVerification` | Set CPU and GPU verifiers and attestation policy. `policy.deployment({ model, deployment })` checks each verified report against the requested model ID. |
| `goldenMeasurements` | Off by default. Use `true` for the [signed production catalog](../../GOLDEN_MEASUREMENTS.md) or supply a [verifier](#golden-measurements). |

OpenAI and Anthropic include headers from `OPENAI_CUSTOM_HEADERS` and
`ANTHROPIC_CUSTOM_HEADERS` in requests to the Gateway. Set Gateway credentials
with `apiKey` or client `headers`.

Override `maxRetries` per call on `create` or `client.fetch`. For System One,
use `retry.maxRetries`. Deployment checks and signature lookups keep the
client setting.

The Node.js client pins the Gateway TLS key by default. Setting
`gatewayVerification.includeSpkiFingerprint` to `false` disables pinning
for a TLS-terminating proxy. Browsers only support the unpinned transport.
[Client option types](../src/types/client.ts) · [Verification guide](./verification-guide.md)

## Deployments and receipts

Check a deployment without sending a prompt. Both calls return an
`AttestationVerificationResult`.

| Call | Options | Session |
| --- | --- | --- |
| `client.verifyDeployment(model, options)` | `VerifyOptions` | The client reuses the verified session for inference. |
| `verifyDeployment(model, options)` | `VerifyDeploymentOptions` | Each call verifies the deployment independently. |

Set `forceRefresh: true` to refresh the reports and the built-in verifier's
online Golden catalog.

Public deployment checks need no API key. For ephemeral Chat, set
`modelKeyMode: 'ephemeral'` on `verifyDeployment`. The returned `modelKey` carries the mode into the request.
Enable E2EE v4 on the Chat request.

The result includes `gateway`, `models`, `verifiedAt` in Unix milliseconds
and, when available, `modelKey`, `ohttpKeyConfig` and `goldenMeasurements`.
Each attestation includes its decoded `report`. Gateway-only deployments
have an empty `models` array. Golden Measurements, ephemeral keys and model
policies require model evidence. Clients also require it when E2EE is enabled.

After reading the [response or stream](./verification-guide.md#verify-a-response),
call `client.verifyResponse(id)` or `verifyResponse(receipt, options)` to verify the
signed request and response bytes. Both return `id`, `signature` and
`signatureKind`.

- For `gateway`, `attestation` contains the verified Gateway report.
- For `provider_tee`, `attestations` lists verified reports for the model signer.
  If a standalone call pinned a key, the reports must also match that key and its mode.

Use `client.clearResponseCache()` to discard retained responses.

For [offline verification](../../examples/example-js/verify-offline.ts), pass
a saved signature or fetch it separately. With `signature` set, `verifyResponse`
never makes a network request.

```ts
import { fetchCompletionSignature } from '@nearai/inference-sdk';

const signature = await fetchCompletionSignature({
  apiKey,
  completionId: receipt.id,
  signingAlgo: gateway.signer.signingAlgo,
});
await verifyResponse(receipt, { signature, gateway, models });
```

## Manual verification

Import these functions from the [package root](#package-entry-points).
If you specify `signingAlgo`, use the same value for reports and signatures.

| Task | Call | Result |
| --- | --- | --- |
| Fetch the Gateway report | `fetchGatewayAttestation({ signingAlgo })` | `FetchedGatewayAttestation` |
| Fetch the model reports | `fetchModelAttestations({ model, signingAlgo })` | `FetchedModelAttestations` |
| [Collect offline collateral](#verify-an-attestation-with-caller-supplied-collateral) | `fetchGatewayCollateral` or `fetchModelCollateral` | `GatewayCollateral` or `ModelCollateral` |
| Verify one report | `verifyGatewayAttestation` or `verifyModelAttestation` | `VerifiedGatewayAttestation` or `VerifiedModelAttestation` |
| Fetch a fixed Golden catalog | `fetchGoldenMeasurementsCatalog({ gateway, models })` | `GoldenMeasurementsCatalog` |
| [Check a signed catalog](#golden-measurements) | `verifyGoldenMeasurements({ gateway, models, catalog })` | `GoldenMeasurementsResult` |
| Fetch the response signature | `fetchCompletionSignature({ completionId, apiKey, signingAlgo })` | `CompletionSignature` |
| Find reports for a model signer | `findModelAttestationsForSignature` | All matching verified model reports |
| Verify the signed bytes | `verifyGatewayResponse` or `verifyModelResponse` | Throws on failure |

`fetchGatewayAttestation()` accepts `baseUrl`, `headers`, `maxRetries`,
`signingAlgo` and `includeSpkiFingerprint`. It omits authentication headers.
In Node.js, verify the report with its `clientBinding` before passing the
fingerprint to [`createPinnedTlsFetch`](./verification-guide.md#verify-gateway-and-model-evidence).
Supply that transport as `fetch` for model and signature lookups.

`fetchModelAttestations` accepts `signingAddress` to filter by signer and
`keyMode: 'ephemeral'` to request process keys. Verify each report with the
returned `clientBinding`.

To filter TCB statuses, set `acceptedTcbStatuses` on `GatewayAttestationPolicy`
or `ModelAttestationPolicy`. The model policy also accepts `gpuEvidence: 'required'`.

Signature lookup requires a bearer credential with access to the completion.
Pass the matching verified `attestation`,
`signature`, `requestBody` and `responseBody` to the response verifier.
For E2EE, use the encrypted bytes. For ML-DSA, pass `responseId` to
`verifyGatewayResponse` or the prepared request’s `endpointPath` and
`requestNonce` to `verifyModelResponse`.
[Manual verification](./verification-guide.md#verify-gateway-requests-manually) · [Verification types](../src/types/verification.ts)

Use `createDefaultIntelCpuVerifier` for `verifiers.cpu.intel`,
`createDefaultAmdCpuVerifier` for `verifiers.cpu.amd` and
`createDefaultNvidiaGpuVerifier` for `verifiers.gpu.nvidia`.
[Service configuration](./verification-guide.md#configure-attestation-service-urls)

### Golden Measurements

Pass a verified Gateway and at least one verified model to
`verifyGoldenMeasurements`. By default, it downloads the latest signed
catalog from GitHub. If CORS blocks the download in a browser or worker,
pass `createDefaultGoldenMeasurementsVerifier({ url })` as `verifier`
with the full catalog URL on a CORS-enabled mirror.

For offline verification, fetch the catalog once. The SDK authenticates its
signature and downloads the Compose files referenced by the reports.
Pass the catalog directly to check the deployment without network access.

```ts
const catalog = await fetchGoldenMeasurementsCatalog({ gateway, models });
await verifyGoldenMeasurements({ gateway, models, catalog });
```

To verify on another device, export the original files and authenticate
them on that device with `fromSigned`.

```ts
const files = catalog.exportMaterials();
const restored = await GoldenMeasurementsCatalog.fromSigned(
  files.catalogJson, files.signatureBundle, files.composeFiles,
);
await verifyGoldenMeasurements({ gateway, models, catalog: restored });
```

For another publisher, pass `url` and `certificateIdentity` to the download
and the same trusted identity as the fourth argument to `fromSigned`.

Pass either `catalog` for a fixed snapshot or `verifier` to share a cache.
`createDefaultGoldenMeasurementsVerifier` accepts `catalog` or the online
options `url`, `certificateIdentity` and `catalogCacheTimeToLiveMs`.
Set `forceRefresh: true` to reload a shared online catalog. Custom verifiers
return a `GoldenMeasurementsResult` or a promise for one. Forward
`forceRefresh` and `isRetry` when wrapping another verifier.

### Verify an attestation with caller-supplied collateral

Use `fetchGatewayCollateral({ attestation, clientBinding })` or
`fetchModelCollateral({ attestation, clientBinding })`. Both accept service
URLs (`pccsUrl`, `kdsUrl`, `nrasUrl`, `jwksUrl`) as a second argument.
Pass the result as `collateral` with the same report and binding. This
disables network lookups and excludes custom CPU and GPU verifiers.

For custom downloads, `await parseModelCollateralParams(report)` reads
lookup parameters for the model CPU and optional Compose Manager.
`await parseModelCpuCollateralParams(report)` reads only the model CPU.
These helpers parse unverified evidence locally.

| Material | What to supply |
| --- | --- |
| Intel TDX | `cpu: { kind: 'intel', collateral }` with `IntelTdxCollateral`. Keep PCS bodies and issuer-chain headers. Include the PCK certificate if the quote omits the chain. |
| AMD SEV-SNP | `cpu: { kind: 'amd', collateral }` with `AmdSnpCollateral`. Include the CRL and, for reports without certificates, the VCEK and signing chain. |
| NVIDIA | `gpu` with the exact NRAS request, signed verdict and independently trusted public keys. |
| Compose Manager | `composeManager` with the manager's own CPU collateral. Omitting it skips this check. Inspect `deployment.composeManager` if required. |

[Model attestation example](../../examples/example-js/verify-model-attestation.ts) · [Offline example](../../examples/example-js/verify-offline.ts)

## Encryption and transport

### Model encryption

Both E2EE helpers return a `PreparedE2eeRequest` with the encrypted `request`
and its matching `decryptResponse` function for JSON or SSE.

- `prepareE2eeChatRequest({ request, modelKey })` encrypts the full Chat payload by default. Set `version: 3` for classical field encryption.
- `prepareE2eeV4Request` encrypts the full JSON payload for Chat, text completions, embeddings, and image generation.

### Gateway transport

- `verifyOhttpKeyConfig` authenticates the Gateway key configuration. Pass the resulting bytes to `createOhttpFetch` to create an OHTTP transport.
- `createPinnedTlsFetch` from the Node entry point creates an HTTPS transport pinned to one or more verified SPKI fingerprints.

## Errors

`ApiError` covers request and retrieval failures. `VerificationError` covers
rejected evidence, signatures and policies. Use `getSdkError(error)` to
unwrap provider exceptions, then inspect `failure.code` and `retryable`.
For `policy.deployment_rejected`, `cause` holds the original callback error.

If deployment verification fails after the Gateway check, `partialResult` contains the
reports that passed. `toJSON()` omits them. [Error handling](./verification-guide.md#handle-errors)

## Migration

In Node.js, the root import now enables Gateway TLS key pinning by
default. Use `@nearai/inference-sdk/browser` to keep the Fetch behavior
of the 0.6.0 root import.

- Use `anthropic` and `@nearai/inference-sdk/anthropic` in place of the
  `ant` namespace and `/ant` alias.
- Include `model` in `ResponsesCreateParams`.
- [Embeddings](#embeddings) and [image generation](#image-generation) require
  a receipt ID. Use `result.id` for every signing algorithm.
- Replace `client.verify(model)` with `client.verifyDeployment(model)`.
  For individual reports and signatures, replace `AttestationClient` with
  [standalone functions](#manual-verification) such as
  `fetchModelAttestations({ model, apiKey, baseUrl })`.
- For Gateway checks, replace `AttestationPolicy` with `GatewayAttestationPolicy`
  and `AttestationVerifiers` with `GatewayAttestationVerifiers`.
- Move `deploymentPolicy` to `modelVerification.policy.deployment` with the same
  callback. Move each `verifiers.deployment` to the corresponding
  `policy.deployment`. The model callback now receives `{ model, deployment }`.
  If both checks are configured, the legacy check runs first.
- Replace the deprecated aliases `E2eeModelKey` and `PreparedE2eeChatRequest`
  with `ModelKey` and `PreparedE2eeRequest`.
