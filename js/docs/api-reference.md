# TypeScript SDK API reference

`InferenceClient` verifies Gateway and model deployments before sending inference requests.

[Chat Completions](#chat-completions) · [Responses](#responses) · [Messages](#messages) · [System One](#system-one)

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
| `maxRetries` | Extra inference attempts (default `0`). Chat, Responses, and Messages accept `{ maxRetries: n }` as the second argument to `create`. |
| `apiKey`, `headers` | Bearer credential and additional request headers. |
| `baseUrl` | API root. Defaults to `https://cloud-api.near.ai/v1`. |
| `signingAlgo` | `ed25519` by default, or `ecdsa`. |
| `e2ee`, `e2eeVersion` | Chat E2EE is off by default. When enabled, v4 encrypts the full payload. Set `e2eeVersion: 3` to use v3 field encryption. |
| `ohttp` | Encrypt supported HTTP exchanges to the Gateway. Defaults to `false` and requires Ed25519. |
| `attestationCacheTimeToLiveMs` | How long verified deployments can be reused. Defaults to one hour. Set to `0` to verify each request. |
| `responseCacheTimeToLiveMs` | How long a completed response can be verified. Defaults to one hour. Set to `0` to disable retention. |
| `gatewayVerification`, `modelVerification` | Set attestation policies and quote, deployment, or GPU verifiers. |
| `deploymentPolicy` | Check the requested model and its measured deployment. Throw to reject it. |

`timeout` applies per attempt. Chat, Responses, and Messages retry timeouts only before
response headers arrive. An `AbortSignal` cancels an active attempt or pending retry.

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

### Verify with your own HTTP client

Pass `collateral` to verify without SDK network requests. Missing or incompatible inputs fail locally. Omit it to keep the default lookups. Custom CPU and GPU verifiers cannot be combined with `collateral`.

For a Gateway report, call `verifyGatewayAttestation({ attestation, clientBinding, collateral: { cpu }, policy })` with `GatewayCollateral`. Supply the nonce and, for TLS-bound reports, the peer SPKI fingerprint your client observed.

For a quote with an embedded PCK certificate chain, `parseIntelCollateralParams` reads the FMSPC and CA type needed to select Intel PCS collateral. It runs locally. Verify the quote after fetching the collateral.

Use `verifyModelAttestation` when you already have the model report and the verification responses. Pass the nonce your client sent. For Intel PCS or PCCS, keep each response body and its issuer-chain headers.

```ts
import { verifyModelAttestation } from '@nearai/inference-sdk';

async function pcs(response: Response) {
  return {
    body: new Uint8Array(await response.arrayBuffer()),
    headers: Object.fromEntries(response.headers),
  };
}

const verified = await verifyModelAttestation({
  attestation,
  clientBinding: { nonce },
  collateral: {
    cpu: {
      kind: 'intel',
      collateral: {
        pckCrl: await pcs(pckCrlResponse),
        tcbInfo: await pcs(tcbInfoResponse),
        qeIdentity: await pcs(qeIdentityResponse),
        rootCaCrl: new Uint8Array(await rootCaCrlResponse.arrayBuffer()),
      },
    },
    gpu: { kind: 'nvidia', requestPayload, attestationJwt: nrasResponse[0][1], trustedJwks },
  },
});
```

Supply `pckCertificate` as another PCS response when the quote omits its certificate chain. A report containing NVIDIA evidence requires the overall NRAS JWT and a JWKS from an independently trusted NVIDIA key source. For a CPU-only report, omit `gpu`. To verify the Compose Manager report, also pass its CPU collateral as `composeManager`. Omitting it leaves `verified.deployment.composeManager` unset.

Pair each NRAS response with the exact request body in `requestPayload`. The SDK checks that body against the report. A successful local GPU check returns `nonce_only` because the signed verdict authenticates the nonce but does not identify the request body.

For a runnable example that fetches the model report and verification collateral, see [local model attestation verification](../../examples/example-js/gateway/verify-model-attestation-local.ts).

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
