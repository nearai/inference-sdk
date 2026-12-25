# TypeScript verification guide

Use `InferenceClient` for Chat Completions with deployment verification and optional E2EE.
Use `AttestationClient` and the standalone verification functions to manage
the verification steps yourself.

The client verifies the Gateway before inference. For models that support NEAR
attestation, it also verifies the model deployment. E2EE
and model deployment policies require NEAR model attestation.

## Send an E2EE chat completion

`InferenceClient` uses OpenAI Chat Completions types. Set `e2ee: true` to
encrypt the Chat payload to an attested model. Before sending a request, the
client verifies Gateway and model evidence or reuses cached results. A
verification failure prevents the request from being sent.

This Node.js example connects directly to the Gateway with a server-side API
key. The Node client verifies the Gateway's TLS identity and pins subsequent
requests to that identity. For browser applications, see
[Connect through an application proxy](#connect-through-an-application-proxy).

```ts
import { InferenceClient } from '@nearai/inference-sdk/node';

const model = 'z-ai/glm-5.3-flash';
const client = new InferenceClient({
  apiKey: process.env.NEARAI_API_KEY!,
  e2ee: true,
});

const completion = await client.chat.completions.create({
  model,
  messages: [{ role: 'user', content: 'Hello' }],
});

await client.verifyResponse(completion.id);
console.log(completion.choices[0].message.content);
```

To select ECDSA instead of the default Ed25519 protocol:

```ts
const client = new InferenceClient({
  apiKey: process.env.NEARAI_API_KEY!,
  signingAlgo: 'ecdsa',
  e2ee: true,
});
```

`signingAlgo` selects the algorithm for attestation, E2EE, and response signatures.

### Use OHTTP

Set `ohttp: true` for Gateway Chat, Embeddings, image generation, Responses, or Messages.

```ts
const client = new InferenceClient({
  apiKey: process.env.NEARAI_API_KEY!,
  ohttp: true,
});
```

OHTTP requires Ed25519 and an endpoint serving `/ohttp`.

OHTTP encrypts encapsulated requests and responses to the Gateway. `Authorization` and configured forwarded headers remain on the outer
HTTP request. Chat, Embeddings, and image generation can also use E2EE to encrypt the payload for the model.

Chat calls and `verifyResponse(id)` use the same interfaces with OHTTP enabled.

### Cache deployment verification

Call `verify(model)` when the user selects a model or opens a chat to complete
deployment verification before their first message:

```ts
const result = await client.verify(model);

// Populate your verification UI from these results.
console.log('Gateway TCB status:', result.gateway.tcbStatus);
for (const attestation of result.models) {
  console.log('Model TCB status:', attestation.tcbStatus);
  console.log('Measurements:', attestation.deployment.runtimeMeasurements);
}

// Later, send the user's message using the same client and model.
const completion = await client.chat.completions.create({
  model,
  messages: [{ role: 'user', content: 'Hello' }],
});
```

`verify(model)` returns the verified attestations and the verification time.
`models` is empty for Gateway-only verification.

Each verified attestation includes the original `report` alongside verified
fields such as `signer`, `tcbStatus`, and `deployment`.

Deployment verification is cached per model for one hour by default. Set
`attestationCacheTimeToLiveMs` to `0` to verify every request.
Use `await client.verify(model, { forceRefresh: true })` to refresh one model before expiry.
Other requests can use the current session until it expires or a successful refresh replaces it.

Use `deploymentPolicy` to restrict accepted model deployments; throw to reject.

Reusable deployment checks can also be passed through
`gatewayVerification.verifiers.deployment` and
`modelVerification.verifiers.deployment`. For models, this check runs before
`deploymentPolicy`, which also receives the requested model name. If both are
configured, both must pass.

## Messages API

Gateway clients support Messages creation as JSON or SSE. Leave model E2EE
disabled. OHTTP is available with Ed25519.

Verify the message `id` for JSON responses. For streams, verify
`message_start.message.id` after `message_stop`. Messages use Gateway receipts.

```ts
const message = await client.messages.create({
  model: 'anthropic/claude-haiku-4-5',
  max_tokens: 128,
  messages: [{ role: 'user', content: 'Hello' }],
});
const receipt = await client.verifyResponse(message.id);
console.log(receipt.signatureKind, message.content);
```

Set `stream: true` for typed Anthropic events. `InferenceMessages` exposes the
official `create` overloads. An external `@anthropic-ai/sdk` client can use
`fetch: client.fetch` and `maxRetries: 0`. Set its `baseURL` to
`https://cloud-api.near.ai` (Anthropic appends `/v1/messages`); configure the
inference client's `baseUrl` as `https://cloud-api.near.ai/v1/`. The transport uses
the inference client's configured authentication for inference and signatures;
Gateway attestation requests omit authentication headers; model reports use configured authentication.
See the [native example](../../examples/example-js/gateway/messages.ts) and
[official SDK example](../../examples/example-js/gateway/messages-with-anthropic-sdk.ts)
for JSON and streaming calls with receipt verification.

## Responses API

Gateway clients support Responses creation as JSON or SSE. Leave model E2EE
disabled. OHTTP is available with Ed25519.

Verify the response `id` for JSON responses. For streams, verify
`event.response.id` after a terminal event or EOF. Responses use Gateway receipts.

```ts
const response = await client.responses.create({
  model: 'z-ai/glm-5.3-flash',
  input: 'Reply with the word ok.',
  store: false,
});
const receipt = await client.verifyResponse(response.id);
console.log(receipt.signatureKind, response.output_text);
```

Set `stream: true` and iterate the returned stream for typed Responses events.
The same API works with an external OpenAI client using `fetch: client.fetch`.
`InferenceResponses` exposes the official OpenAI `create` overloads.

## System One decisions

Use `systemOne()` for Jev decision models. It verifies the required
deployments before sending state, using the client's attestation cache and
policies. Use a Gateway client with `e2ee: false` and `ohttp: false`;
System One returns a complete JSON response.

```ts
import { InferenceClient } from '@nearai/inference-sdk/node';

const client = new InferenceClient({ apiKey, baseUrl, e2ee: false, ohttp: false });
const result = await client.systemOne({
  model: canonicalModelId,
  state: { message: 'I was charged twice.' },
  questions: {
    billing: { type: 'noul', instructions: 'Is this about billing?' },
  },
});

const verified = await client.verifyResponse(result.decisionId);
console.log(verified.signatureKind, result.answers);
```

`result.decisionId` comes from `X-Generation-Id`. Pass it to `verifyResponse()`
before using the answers.

### Use the official TypeSafe SDK

Pass `fetch: client.fetch` to `TypeSafeClient` from `@typesafe-ai/sdk`. Use the
Gateway URL without its trailing `/v1/` and set `compression: false`. Set
`retry: { maxRetries: 0 }` on `TypeSafeClient` so `InferenceClient` handles retries.

Read `X-Generation-Id` from the response returned by `.withResponse()` and pass
it to `client.verifyResponse()`. [Runnable example](../../examples/example-js/gateway/systemone-with-typesafe-sdk.ts)

## Connect through an application proxy

A proxy lets your backend keep the NEAR AI API key while users' devices verify
evidence and encrypt prompts. Direct server-to-Gateway integrations do not
need a proxy.

Set `baseUrl` to your backend's API endpoint and `headers` to the credentials
it accepts:

```ts
import { InferenceClient } from '@nearai/inference-sdk';

const client = new InferenceClient({
  baseUrl: 'https://api.example.com/v1',
  e2ee: true,
  headers: {
    Authorization: 'Bearer <browser-scoped token>',
  },
});
```

The proxy must forward `/v1/model/{model}`, `/v1/attestation/report`,
`/v1/chat/completions`, `/v1/responses`, `/v1/messages`, and `/v1/signature/{id}`. For System One
decisions, also forward `POST /v1/systemone`. Preserve the URL-encoded model and
completion IDs. The proxy authenticates the user and supplies its upstream NEAR AI credential.
Preserve the request and response bodies, model-key routing header, and encryption
headers unchanged so decryption and signature verification work. Forward the
`X-Generation-Id` response header for System One and expose it through
`Access-Control-Expose-Headers` when the proxy is cross-origin.

Browser Fetch does not expose the TLS peer certificate, so the generic client
does not verify Gateway TLS binding. Depending on the browser build, the default
Intel verifier may need `crypto`, `buffer`, and `stream` polyfills. A custom
quote verifier can be supplied through `gatewayVerification.verifiers.cpu.intel`
and `modelVerification.verifiers.cpu.intel`.

For a Node client connecting through a proxy, disable Gateway TLS binding
because the observed certificate belongs
to the proxy:

```ts
import { InferenceClient } from '@nearai/inference-sdk/node';

const client = new InferenceClient({
  baseUrl: 'https://api.example.com/v1',
  e2ee: true,
  headers: {
    Authorization: 'Bearer <server-scoped token>',
  },
  gatewayVerification: { includeSpkiFingerprint: false },
});
```

## Configure attestation service URLs

| Service | Default URL |
| --- | --- |
| Intel PCS | `https://api.trustedservices.intel.com` |
| Intel SGX Root CA CRL | `https://certificates.trustedservices.intel.com/IntelSGXRootCA.der` |
| AMD KDS | `https://kdsintf.amd.com` |
| NVIDIA NRAS | `https://nras.attestation.nvidia.com/v3/attest/gpu` |
| NVIDIA signing keys | `https://nras.attestation.nvidia.com/.well-known/jwks.json` |

If CORS blocks a request, configure a proxy for that service. The SDK never
switches to a proxy automatically. This example routes Intel collateral
requests and NVIDIA GPU evidence through NEAR AI. The SDK still fetches
AMD collateral and NVIDIA signing keys directly from the vendors.

```ts
import {
  InferenceClient,
  createDefaultIntelCpuVerifier,
  createDefaultNvidiaGpuVerifier,
} from '@nearai/inference-sdk';

const cpu = {
  intel: createDefaultIntelCpuVerifier({
    pccsUrl: 'https://cloud.near.ai/api/proxy/pccs',
  }),
};
const gpu = {
  nvidia: createDefaultNvidiaGpuVerifier({
    nrasUrl: 'https://cloud.near.ai/api/proxy/nras/v3/attest/gpu',
  }),
};

const client = new InferenceClient({
  apiKey,
  gatewayVerification: { verifiers: { cpu } },
  modelVerification: { verifiers: { cpu, gpu } },
});
```

The Gateway and model use separate verifier settings. The model's Intel
verifier also checks the Compose Manager quote when the model runs on AMD.
For standalone model verification, pass `{ cpu, gpu }` as `verifiers`.

Use a base URL for Intel `pccsUrl` and AMD `kdsUrl`, including any proxy path
prefix and omitting query strings and fragments. The SDK appends the collateral
paths and derives the VCEK query parameters from the AMD report.

If a custom `pccsUrl` cannot serve the root CRL, the verifier can fetch it
directly from Intel. To allow this fallback, include the root CRL origin in
`connect-src`.

Use the full POST URL for `nrasUrl`. Set `jwksUrl` only to a trusted source of
NVIDIA signing keys. Both URLs can include query strings but not fragments.

The built-in verifiers reuse verified Intel DCAP collateral, AMD KDS collateral
and NVIDIA signing keys for up to 30 seconds per service URL, including custom
URLs. They verify each CPU report and submit each GPU payload to NRAS once. If
the signing keys expire while waiting for the verdict or lack its key ID, the
SDK refreshes them once without resubmitting the payload. Caller-supplied
collateral bypasses these downloads and caches.

To replace verification logic, supply an `IntelCpuVerifier`, `AmdCpuVerifier` or
`NvidiaGpuVerifier` callback. The deprecated `tdxQuote` and `gpuEvidence`
callbacks still apply when their corresponding vendor slots are unset.
The policy and result fields named `gpuEvidence` are unchanged.

### AMD model reports

`dstackAttestation` can contain either Intel TDX or AMD SEV-SNP evidence.
For AMD, check `snpLaunchMeasurement` in your deployment policy.
The SDK leaves the OS image hash unset.

The built-in AMD verifier checks Turin v5 reports against the SDK firmware
baseline. It fetches the revocation list and any missing certificates from AMD KDS.
Concurrent checks share downloads for the same URL. After SNP verification succeeds,
the SDK can reuse those certificates and revocation lists for up to 30 seconds.
It verifies each report separately. On HTTP 429, it waits for the delay in
`Retry-After`, or 10 seconds if the header is unavailable. It retries once if
the wait fits within the original 15-second timeout.

The [model attestation example](../../examples/example-js/gateway/verify-model-attestation.ts)
passes the default verifier as `verifiers.cpu.amd`. To require embedded
certificates, wrap it and reject an empty chain before calling the verifier.

```ts
const verifyAmd = createDefaultAmdCpuVerifier();
const amd: AmdCpuVerifier = (evidence) => {
  if (evidence.certChain.length === 0)
    throw new Error('Expected embedded AMD certificates');
  return verifyAmd(evidence);
};

await verifyModelAttestation({
  attestation,
  clientBinding,
  verifiers: { cpu: { amd } },
});
```

If the callback throws, `verifyModelAttestation` rejects. Reports with embedded
certificates still go through the default checks, including revocation.

A custom `AmdCpuVerifier` receives the raw `report` and `certChain` in wire order.
If you replace the default verifier entirely, your callback must authenticate
the certificate chain and report signature and enforce guest policy and firmware
checks. The SDK treats success as `UpToDate` and uses the returned `reportData`
(64 bytes), `hostData` (32 bytes) and `measurement` (48 bytes) to check request
and deployment bindings.

## E2EE scope and response handling

E2EE v4 encrypts the request and response payloads for Chat,
[Embeddings](./api-reference.md#embeddings), and [image generation](./api-reference.md#image-generation). The model name
and Chat stream flag remain visible for routing. Embeddings and image generation use the
default model key. For Chat, set `e2eeVersion: 3` to use v3 field encryption.
[Wire protocol](https://github.com/nearai/inference-proxy/blob/main/docs/e2ee.md)

| Chat feature | V3 behavior |
| --- | --- |
| String `messages[].content` | Each string is encrypted independently. |
| Rich message content | An array-valued `messages[].content` is serialized and encrypted as one value. |
| Assistant context | String `reasoning_content`, `reasoning`, and `audio.data` message fields are encrypted. |
| Function and tool fields | Recognized function definitions, function calls, and related message fields are encrypted. Other tool forms are preserved without E2EE transformation. |
| `web_context_search` | The request is forwarded normally; supported search-tool output is decrypted. |
| Other Chat request-body fields | Forwarded without encryption. |
| Streaming Chat | Each complete SSE event is decrypted before it reaches the caller. |

### Stream an E2EE completion

Set `stream: true` and iterate the decrypted chunks. After consuming the stream,
verify its completion ID as shown in [Verify a response](#verify-a-response).

### Send plaintext after deployment verification

`e2ee: false` disables Chat E2EE while retaining deployment and response
verification. This is also the setting for Gateway-only models.

```ts
const client = new InferenceClient({
  apiKey: process.env.NEARAI_API_KEY!,
  e2ee: false,
});
```

## Verify a response

Call `verifyResponse()` before using a JSON answer:

```ts
const completion = await client.chat.completions.create({
  model,
  messages: [{ role: 'user', content: 'Hello' }],
});
const verified = await client.verifyResponse(completion.id);
render(completion.choices[0]?.message.content);
console.log(verified.signatureKind);
```

For streaming Chat, verify the completion ID when iteration finishes.

```ts
const stream = await client.chat.completions.create({
  model,
  messages: [{ role: 'user', content: 'Hello' }],
  stream: true,
});
let completionId: string | undefined;
for await (const chunk of stream) {
  completionId = chunk.id;
  renderIncrementally(chunk);
}
if (completionId !== undefined) {
  const verified = await client.verifyResponse(completionId);
  console.log(verified.signatureKind);
}
```

If signature retrieval fails transiently, retry `verifyResponse(id)` for the
existing completion.

`verified.attestations` contains all verified reports sharing the model signer.
For a Gateway receipt, use `verified.attestation`.

### Use the official OpenAI SDK

Pass the client's Fetch adapter to the OpenAI SDK and disable its automatic
inference retries:

```ts
import OpenAI from 'openai';

const openai = new OpenAI({
  apiKey,
  baseURL: client.getBaseUrl(),
  fetch: client.fetch,
  maxRetries: 0,
});
const completion = await openai.chat.completions.create({
  model,
  messages: [{ role: 'user', content: 'Hello' }],
});
const verified = await client.verifyResponse(completion.id);
render(completion.choices[0]?.message.content);
```

Streaming uses the same ID-based verification as the built-in client.

Configure credentials on `InferenceClient`. With raw `client.fetch()`, consume
the response body before verification.

## Verify Gateway requests manually

The manual flow below uses a TEE model and has distinct stages:

1. Verify Gateway and model deployment evidence before sending a request.
2. Send the request and retain the exact body bytes sent and received.
3. Fetch the completion signature later and verify it against the retained
   evidence and bytes.

`fetchModelMetadata(model)` returns the provider and attestation support listed in the model catalog.

### Verify Gateway and model evidence

```ts
import {
  AttestationClient,
  createPinnedTlsFetch,
  supportsNearModelAttestation,
  verifyGatewayAttestation,
  verifyModelAttestation,
} from '@nearai/inference-sdk/node';

const model = 'z-ai/glm-5.3-flash';
const apiKey = process.env.NEARAI_API_KEY!;
const bootstrapClient = new AttestationClient({ apiKey });

const fetchedGateway = await bootstrapClient.fetchGatewayAttestation({
  signingAlgo: 'ed25519',
});
const gateway = await verifyGatewayAttestation({
  attestation: fetchedGateway.attestation,
  clientBinding: fetchedGateway.clientBinding,
});
if (gateway.tlsBinding.kind !== 'attested') {
  throw new Error('Expected TLS-bound Gateway evidence');
}
const pinnedTlsFetch = createPinnedTlsFetch(
  gateway.tlsBinding.spkiFingerprint,
);
const client = new AttestationClient({ apiKey, fetch: pinnedTlsFetch });

const metadata = await client.fetchModelMetadata(model);
let modelAttestations: Awaited<ReturnType<typeof verifyModelAttestation>>[] =
  [];
// This example permits Gateway-only verification. If your application requires
// model attestation, throw when this check is false, before sending the request.
if (supportsNearModelAttestation(metadata)) {
  const fetchedModelAttestations = await client.fetchModelAttestations({
    model,
    signingAlgo: 'ed25519',
  });
  if (fetchedModelAttestations.attestations.length === 0) {
    throw new Error('Gateway returned no model attestation');
  }

  modelAttestations = await Promise.all(
    fetchedModelAttestations.attestations.map((attestation) =>
      verifyModelAttestation({
        attestation,
        clientBinding: fetchedModelAttestations.clientBinding,
      }),
    ),
  );
}
```

Use `pinnedTlsFetch` instead of `fetch` for raw direct-Gateway requests that
your application sends itself. It performs normal certificate and hostname
verification, then requires each TLS peer to present the attested SPKI.

### Encrypt a raw Chat request

`prepareE2eeChatRequest` encrypts a Chat request using a verified model public key
and its signing algorithm. It returns the request and a paired response decryptor.

```ts
import { prepareE2eeChatRequest } from '@nearai/inference-sdk/node';

const selectedModelAttestation = modelAttestations.find(
  (attestation) =>
    attestation.signer.signingAlgo === 'ed25519' &&
    attestation.signingPublicKey !== undefined,
);
if (
  selectedModelAttestation === undefined ||
  selectedModelAttestation.signingPublicKey === undefined
) {
  throw new Error('No verified model key is available');
}
const request = new Request('https://cloud-api.near.ai/v1/chat/completions', {
  method: 'POST',
  headers: {
    Authorization: `Bearer ${process.env.NEARAI_API_KEY!}`,
    'Content-Type': 'application/json',
    'Accept-Encoding': 'identity',
  },
  body: JSON.stringify({
    model,
    messages: [{ role: 'user', content: 'Hello' }],
  }),
});
const prepared = await prepareE2eeChatRequest({
  request,
  modelKey: {
    signingAlgo: 'ed25519',
    publicKey: selectedModelAttestation.signingPublicKey,
  },
});
const requestBytes = await prepared.request.clone().arrayBuffer();
const requestBody = new Uint8Array(requestBytes);
const encryptedResponse = await pinnedTlsFetch(prepared.request);
const verificationResponse = encryptedResponse.clone();
const response = await prepared.decryptResponse(encryptedResponse);
const [responseBytes, plaintext] = await Promise.all([
  verificationResponse.arrayBuffer(),
  response.text(),
]);
const responseBody = new Uint8Array(responseBytes);
```

Pass the captured `requestBody` and `responseBody` to the response-signature
functions below. With `stream: true`, `decryptResponse` returns a decrypted
SSE `Response`; consume its body as events arrive while retaining the encrypted
response clone for signature verification. HTTP error responses pass through
unchanged. The [bare example](../../examples/example-js/gateway/chat-completions-bare.ts) demonstrates
both response modes without handling protocol keys or encryption headers.

### Standalone post-quantum requests

Select `ml-dsa-65` or `ml-dsa-87` in `fetchModelAttestations`. The SDK
requests ephemeral keys. Verify the returned report with its client binding
and take both public keys from that same verified result.

```ts
import { prepareE2eeV4Request, verifyModelResponse } from '@nearai/inference-sdk/node';

const { signer, signingPublicKey, report } = verifiedModel;
const { signingAlgo } = signer;
if (
  (signingAlgo !== 'ml-dsa-65' && signingAlgo !== 'ml-dsa-87') ||
  !signingPublicKey ||
  !report.encryptionPublicKey
) {
  throw new Error('Expected a verified ML-DSA and X-Wing key pair');
}
const prepared = await prepareE2eeV4Request({
  request,
  modelKey: {
    signingAlgo,
    publicKey: signingPublicKey,
    encryptionPublicKey: report.encryptionPublicKey,
  },
});
```

Send the prepared request and retain both encrypted bodies as above.
After consuming the response, fetch the model signature using the response
ID and the same signing algorithm. Verify it before trusting the result.

```ts
verifyModelResponse({
  requestBody,
  responseBody,
  signature,
  attestation: verifiedModel,
  endpointPath: prepared.endpointPath,
  requestNonce: prepared.requestNonce,
});
```

The receipt uses the request nonce created during encryption. The attestation
challenge is a separate value.

### Optional image build provenance

`verifyDeploymentImageProvenance` reads image digests from `appCompose`, fetches
their GitHub Sigstore bundles, and verifies them against your build policies.
Use it in a deployment callback so the quote and configuration binding are
checked first:

```ts
import {
  verifyDeploymentImageProvenance,
  verifyGatewayAttestation,
  type ImageProvenancePolicy,
} from '@nearai/inference-sdk';

const imagePolicies: Record<string, ImageProvenancePolicy> = {
  'nearaidev/cloud-api': {
    repository: 'nearai/cloud-api',
    workflow: '.github/workflows/build.yml',
  },
};

const gateway = await verifyGatewayAttestation({
  attestation: fetchedGateway.attestation,
  clientBinding: fetchedGateway.clientBinding,
  verifiers: {
    deployment: ({ appCompose }) =>
      verifyDeploymentImageProvenance({ appCompose, imagePolicies }),
  },
});
```

Each map key is a required container image repository; its value identifies the
trusted GitHub repository and workflow. Every reference to a listed image must
have a literal SHA-256 digest. Tags alongside digests are accepted, but tags
alone are not. Image variables are not resolved. Other literal images are not
verified. For `InferenceClient`, pass the same callback as
`gatewayVerification.verifiers.deployment`.

The checks cover signatures, certificates, transparency-log evidence, artifact
digests, and signed SLSA source. Each source commit must match the certificate's
authenticated source SHA. Set `ref` or `commit` to restrict builds further.
For individual digests or other configuration formats, use
`fetchImageProvenance` and `verifyImageProvenance` directly.

For a reusable signing workflow in another repository, set `signerIdentity` to
its exact certificate SAN URI. Keep `repository`, `workflow`, `ref`, and `commit`
pointing to the source and caller workflow:

```ts
const imagePolicy: ImageProvenancePolicy = {
  repository: 'example/app',
  workflow: '.github/workflows/release.yml',
  ref: 'refs/heads/main',
  signerIdentity:
    'https://github.com/example/build-workflows/.github/workflows/build.yml@refs/tags/v1',
};
```

The signer URI can use a ref or a full workflow commit SHA. Without this option,
the signer must be the source workflow at the same ref. In both cases, the
certificate's source repository, ref, and commit must match the signed source.
Proofs are still fetched from the source repository, not the signer repository.

#### Model images deployed by Compose Manager

A model's measured `appCompose` can describe its launcher rather than the
model-serving containers deployed later. To verify those images, define this
callback before the [model evidence check](#verify-gateway-and-model-evidence)
and pass `verifiers: { deployment: verifyModelImages }` to its
`verifyModelAttestation` call:

```ts
import {
  verifyComposeManagerDeploymentImageProvenance,
  type DeploymentVerifier,
  type ImageProvenancePolicy,
} from '@nearai/inference-sdk';

const modelImagePolicies: Record<string, ImageProvenancePolicy> = {
  'nearaidev/vllm-proxy-rs': {
    repository: 'nearai/inference-proxy',
    workflow: '.github/workflows/build.yml',
  },
};

const verifyModelImages: DeploymentVerifier = (deployment) =>
  verifyComposeManagerDeploymentImageProvenance({
    deployment,
    imagePolicies: modelImagePolicies,
    composeManagerImagePolicy: {
      imageRepository: 'nearaidev/compose-manager',
      repository: 'nearai/compose-manager',
      workflow: '.github/workflows/build.yml',
    },
  });
```

This callback requires the configured image builds in the authenticated
deployment record, including the manager's startup image.

Use `composeFile` to select a project's file and `composeRepository` to change the
trusted repository. Configure this callback as `modelVerification.verifiers.deployment`
on Gateway inference clients. The policy runs for every model report
and requires Compose Manager evidence in each one.

See the [API reference](./api-reference.md#image-build-provenance)
for file selection and GitHub access options.

#### GitHub API access

Requests use `https://api.github.com` by default, with optional `githubToken`
authentication. When using a GitHub token in a frontend is impractical, set
`githubApiUrl` to a GitHub-compatible endpoint on your backend. The backend
supplies the GitHub credentials; the SDK ignores `githubToken` when
`githubApiUrl` is set.

The API base URL must be absolute HTTP(S), without credentials, a query, or
a fragment. The SDK preserves its path prefix and appends these GitHub API routes:

| Path appended to the API URL | Response |
| --- | --- |
| `/repos/{owner}/{repo}/attestations/{digest}?per_page=100` | GitHub JSON with inline `attestations[].bundle` and a `Link` header for pagination. |
| `/repos/{owner}/{repo}/contents/{file}?ref={commit}` | Exact file bytes, requested with `Accept: application/vnd.github.raw+json`. |

The custom endpoint must preserve GitHub status codes, pagination, and response
bodies. For browser access, allow `Accept` and `X-GitHub-Api-Version` and expose
`Link` through CORS.

### Verify the response signature

Configure the `client` below with `apiKey` or, with that option unset,
`headers.Authorization` for Gateway signature lookup.
For workspace-scoped lookup, use a key from the completion's organization and
workspace, even when inference uses a separate client.

`signature.kind` identifies the signer and therefore the proof made by a
successful verification:

| Kind | Verify with | Establishes |
| --- | --- | --- |
| `provider_tee` | The verified model attestation selected for the request | The model-serving TEE signer signed the exact request and response body bytes. |
| `gateway` | The verified Gateway attestation | The Gateway signer signed the exact client-visible request and response body bytes. |

For an E2EE request, preserve the encrypted JSON body bytes—not the plaintext
object after decryption. Do not parse and reserialize either body before
verification.

```ts
import {
  findModelAttestationsForSignature,
  verifyGatewayResponse,
  verifyModelResponse,
} from '@nearai/inference-sdk/node';

const signature = await client.fetchCompletionSignature({
  completionId,
  signingAlgo: 'ed25519',
});

if (signature.kind === 'provider_tee') {
  // Preserve the routing/encryption key selected before sending the request.
  verifyModelResponse({
    requestBody,
    responseBody,
    signature,
    attestation: selectedModelAttestation,
  });
  const matchingAttestations = findModelAttestationsForSignature({
    attestations: modelAttestations,
    signature,
  });
  console.log(`Verified signature against ${matchingAttestations.length} matching reports.`);
} else {
  verifyGatewayResponse({
    requestBody,
    responseBody,
    signature,
    attestation: gateway,
  });
}
console.log(plaintext);
```

For model-signed `verifyResponse()` results (`signatureKind === 'provider_tee'`),
read the matching model reports from `result.attestations`. For `'gateway'`,
read the Gateway report from `result.attestation`.

## Signature lookup access and retries

**A bearer credential is required for the Gateway signature API.** Configure
`apiKey`, or supply an `Authorization` header through `headers.Authorization`
while leaving the API key option unset. Both paths authenticate signature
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

Request and evidence-selection failures use `ApiError`; verification failures use
`VerificationError`. Handle errors by `failure.code`. For exceptions wrapped by
OpenAI or Anthropic, use `getSdkError()`. See the
[API reference](./api-reference.md#errors).

```ts
import { ApiError } from '@nearai/inference-sdk';

try {
  await client.fetchCompletionSignature({ completionId });
} catch (error) {
  if (!(error instanceof ApiError)) throw error;
  console.log(error.failure.code);
}
```
