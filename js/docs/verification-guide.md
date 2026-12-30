# TypeScript verification guide

`InferenceClient` verifies the Gateway before inference. Call `verifyResponse` after
reading the reply to check who signed the request and response bytes.
The Node.js examples use `apiKey` for your server-side NEAR AI Cloud key.
For browsers, see [Connect through an application proxy](#connect-through-an-application-proxy).

## Send an E2EE chat completion

```ts
import { InferenceClient } from '@nearai/inference-sdk';

const model = 'z-ai/glm-5.3-flash';
const apiKey = process.env.NEARAI_API_KEY!;
const client = new InferenceClient({ apiKey, e2ee: true });

const completion = await client.chat.completions.create({
  model,
  messages: [{ role: 'user', content: 'Hello' }],
});

await client.verifyResponse(completion.id);
console.log(completion.choices[0].message.content);
```

The Node client pins the Gateway TLS key before checking model capabilities.
For models supporting NEAR attestation, the SDK requires at least one report
and verifies every report by default. Other models use Gateway-only
verification. E2EE, Golden Measurements and model policies require model
evidence.

`signingAlgo` defaults to `'ed25519'`. Set it to `'ecdsa'` to use ECDSA for
attestation, E2EE and signatures.

### Post-quantum signatures and encryption

Select `'ml-dsa-65'` or `'ml-dsa-87'` for Gateway signatures. Add `e2ee: true`
to encrypt the request with X-Wing and verify the selected model’s signature.
In browsers, X-Wing requires Web Crypto in a secure context such as HTTPS
or localhost.

```ts
const messages = [{ role: 'user' as const, content: 'Hello' }];
const client = new InferenceClient({ apiKey, signingAlgo: 'ml-dsa-65', e2ee: true });
const result = await client.chat.completions.create({ model, messages });
await client.verifyResponse(result.id);
```

For standalone calls in Node.js, request a replica key and pin the Gateway
connection for inference and signature lookup.

```ts
import {
  createChatCompletion, createPinnedTlsFetch, createResponseReceipt,
  verifyDeployment, verifyResponse,
} from '@nearai/inference-sdk';

const { gateway, models, modelKey } = await verifyDeployment(model, {
  signingAlgo: 'ml-dsa-65',
  modelKeyMode: 'ephemeral',
});
if (gateway.tlsBinding.kind !== 'attested' || !modelKey) {
  throw new Error('Missing Gateway TLS pin or model key');
}
const connection = {
  apiKey,
  fetch: createPinnedTlsFetch(gateway.tlsBinding.spkiFingerprint),
};
const receipt = createResponseReceipt();
await createChatCompletion({ model, messages }, {
  ...connection, modelKey, e2ee: true, receipt,
});
await verifyResponse(receipt, { ...connection, gateway, models });
```

[Supported endpoints, receipt IDs and key rotation](../../docs/post-quantum.md)

### Use OHTTP

Set `ohttp: true` with Ed25519 to encrypt Chat, Embeddings, image generation, Responses or
Messages to the Gateway. `Authorization` and configured forwarded headers
remain visible on the outer request. Chat, Embeddings and image generation can also use E2EE
to encrypt the payload for the model.

### Cache deployment verification

Call `verifyDeployment` to inspect the evidence before sending a prompt.

```ts
const result = await client.verifyDeployment(model);
console.log(result.verifiedAt, result.gateway.tcbStatus);
for (const report of result.models) {
  console.log(report.tcbStatus, report.deployment.runtimeMeasurements);
}
```

Intel reports the TCB status returned by its verifier. On AMD, `UpToDate` is a
compatibility value. The built-in SNP verifier checks a minimum firmware
baseline. A custom AMD verifier defines its own checks.

`models` is empty for Gateway-only verification. Each client caches
deployments per model for one hour. Set `attestationCacheTimeToLiveMs: 0`
to disable reuse. For [standalone inference](./api-reference.md#standalone-inference),
choose when to call `verifyDeployment` and which key to use.

`client.verifyDeployment(model, { forceRefresh: true })` refreshes this
model's reports and the online Golden catalog if enabled. Other requests can
reuse the current session until it expires or the refresh succeeds.
[Cache example](../../examples/example-js/cache-reuse.ts)

### Check Golden Measurements

Enable [Golden Measurements](../../GOLDEN_MEASUREMENTS.md) to compare the
Gateway and returned model reports with a signed catalog before each
inference attempt, including cache hits. With ML-DSA, the client checks
the Gateway and the selected replica.

```ts
const client = new InferenceClient({ apiKey, goldenMeasurements: true });
const evidence = await client.verifyDeployment(model);
console.log(evidence.goldenMeasurements?.digest);
```

To share the online catalog and its Compose files across calls, pass the
same verifier from `createDefaultGoldenMeasurementsVerifier()`. If CORS
blocks the download, [use a mirror or local catalog](./api-reference.md#golden-measurements).

[Golden example](../../examples/example-js/verify-golden-measurements.ts)

### Set deployment policy

The Gateway policy runs before model lookup. The model policy runs after
each report passes hardware verification. Throw to reject a deployment.

```ts
import { verifyDeployment } from '@nearai/inference-sdk';

await verifyDeployment(model, {
  gatewayVerification: {
    policy: {
      deployment({ runtimeMeasurements }) {
        if (runtimeMeasurements.appId !== expectedGatewayAppId) {
          throw new Error('Unexpected Gateway deployment');
        }
      },
    },
  },
  modelVerification: {
    policy: {
      deployment({ model, deployment }) {
        if (model === managedModel && !deployment.composeManager) {
          throw new Error('Missing Compose Manager log');
        }
      },
    },
  },
});
```

Pass the same options to `InferenceClient` to apply these checks whenever it
establishes a session. For individual attestations, check the `deployment`
returned by `verifyGatewayAttestation` or `verifyModelAttestation`.

## Embeddings

With Ed25519 or ECDSA, the model signs embedding receipts with or without
E2EE. With ML-DSA, the Gateway signs plaintext responses and the model
signs E2EE v4 responses.

To verify a single batch, pass a fresh receipt to `createEmbedding`.
The result ID comes from the response body or, for plaintext ML-DSA,
from the `Inference-Id` header. [Image generation](../../examples/example-js/image-generation.ts)
uses the same rule.

```ts
import {
  createEmbedding,
  createResponseReceipt,
  verifyDeployment,
  verifyResponse,
} from '@nearai/inference-sdk';

const model = 'Qwen/Qwen3-Embedding-0.6B';
const { gateway, models, modelKey } = await verifyDeployment(model);
const receipt = createResponseReceipt();
const result = await createEmbedding(
  { model, input: ['hello', 'world'] },
  { apiKey, modelKey, e2ee: true, receipt },
);
await verifyResponse(receipt, { apiKey, gateway, models });
console.log(result.data.map(({ embedding }) => embedding.length));
```

For repeated calls, use [`client.embeddings.create`](./api-reference.md#embeddings).
[Client example](../../examples/example-js/embeddings.ts) · [OpenAI example](../../examples/example-js/embeddings-with-openai-sdk.ts)

## Responses and Messages

Both endpoints require Gateway signatures. Leave E2EE off. OHTTP is
available with Ed25519. For JSON, verify the returned response or message ID.

```ts
const client = new InferenceClient({ apiKey });
const response = await client.responses.create({ model, input: 'Hello', store: false });
await client.verifyResponse(response.id);
console.log(response.output_text);

const message = await client.messages.create({
  model: 'anthropic/claude-haiku-4-5',
  max_tokens: 128,
  messages: [{ role: 'user', content: 'Hello' }],
});
await client.verifyResponse(message.id);
console.log(message.content);
```

For `stream: true`, save `event.response.id` at `response.created` for
[Responses](../../examples/example-js/responses.ts) or `event.message.id` at
`message_start` for [Messages](../../examples/example-js/messages.ts).
Finish reading the stream before verifying that ID.

Both official SDKs accept `fetch: client.fetch` and `maxRetries: 0`. Use
`client.getBaseUrl()` with [OpenAI](../../examples/example-js/responses-with-openai-sdk.ts).
For [Anthropic](../../examples/example-js/messages-with-anthropic-sdk.ts),
omit the trailing `/v1/` because the SDK appends `/v1/messages`.

## System One decisions

Use a System One model ID and leave E2EE and OHTTP off. The SDK reads
`decisionId` from the `X-Generation-Id` response header.

```ts
const client = new InferenceClient({ apiKey });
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

The [decision example](../../examples/example-js/systemone.ts)
also shows how to submit an image and verify the result.

### Use the official TypeSafe SDK

Pass `fetch: client.fetch` to `TypeSafeClient` from `@typesafe-ai/sdk`. Use the
Gateway URL without its trailing `/v1/` and set `compression: false`. Set
`retry: { maxRetries: 0 }` on `TypeSafeClient` so `InferenceClient` handles retries.

Read `X-Generation-Id` from the response returned by `.withResponse()` and pass
it to `client.verifyResponse()`. [Runnable example](../../examples/example-js/systemone-with-typesafe-sdk.ts)

## Connect through an application proxy

Keep the Cloud key on your backend. Set `baseUrl` to your proxy's API
root and supply the browser's credentials in `headers`.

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

Forward the inference routes you use plus `GET /v1/model/{model}`,
`GET /v1/attestation/report` and `GET /v1/signature/{id}`. OHTTP uses
`POST /ohttp` at the origin root. Preserve encoded IDs, queries, routing
and encryption headers, signed bodies and SSE framing. Forward `X-Generation-Id`
for System One and `Inference-Id` for plaintext ML-DSA embeddings and
image generation. Expose these headers with `Access-Control-Expose-Headers` for
cross-origin requests.

The Gateway report request omits `Authorization`, `Api-Key` and `X-API-Key`.
Use credentials from the same workspace for inference and signature lookup.

Browser Fetch cannot access the TLS peer certificate, so the browser SDK
skips Gateway TLS binding. Some builds need `crypto`, `buffer` and `stream`
polyfills for the default Intel verifier. In Node.js, only set
`gatewayVerification: { includeSpkiFingerprint: false }` when you trust
the proxy terminating TLS.

## Configure attestation service URLs

The Gateway and Compose Manager use Intel TDX. Model reports can contain
Intel TDX or AMD SEV-SNP evidence and optional NVIDIA GPU evidence.
For SEV-SNP, inspect `snpLaunchMeasurement` in the runtime measurements.
The OS image hash is unset. Golden Measurements rejects SEV-SNP deployments
that use Compose Manager.

The built-in verifiers contact vendor services directly. If CORS blocks a
service, configure a trusted proxy for it.

```ts
import {
  createDefaultIntelCpuVerifier,
  createDefaultAmdCpuVerifier,
  createDefaultNvidiaGpuVerifier,
} from '@nearai/inference-sdk';

const intel = createDefaultIntelCpuVerifier({
  pccsUrl: 'https://attestation.example.com/pccs',
});
const amd = createDefaultAmdCpuVerifier({
  kdsUrl: 'https://attestation.example.com/kds',
});
const nvidia = createDefaultNvidiaGpuVerifier({
  nrasUrl: 'https://attestation.example.com/nras/v3/attest/gpu',
  jwksUrl: 'https://attestation.example.com/nras/.well-known/jwks.json',
});
const client = new InferenceClient({
  apiKey,
  gatewayVerification: { verifiers: { cpu: { intel } } },
  modelVerification: { verifiers: { cpu: { intel, amd }, gpu: { nvidia } } },
});
```

Use base URLs without queries or fragments for Intel PCCS and AMD KDS.
If the PCCS lacks the root revocation list, the SDK can fetch it from
`certificates.trustedservices.intel.com`. For NVIDIA, use the full NRAS
and JWKS URLs. Changing NRAS leaves the signing key source unchanged.
Choose a trusted source for those keys.

Each verifier caches verified Intel or AMD collateral or NVIDIA signing
keys for up to 30 seconds. Reuse the same instance to share its cache.
Each GPU challenge still requires a fresh verdict.
[Model verification example](../../examples/example-js/verify-model-attestation.ts)

## E2EE scope and response handling

E2EE v4 encrypts the request and response payloads for Chat, Embeddings and image generation.
The model ID and Chat stream flag remain visible for routing. Embeddings and image generation
use the default model key with Ed25519 and ECDSA, and an ephemeral key with ML-DSA.

For v4 Chat, `modelKeyMode: 'ephemeral'` requires a model signature.
During deployment verification the SDK selects a verified replica at random.
Replicas that fail attestation can be excluded if an eligible replica remains.
Golden Measurements checks every retained report.

With Ed25519 or ECDSA, a rejected key makes the client try another verified key or
refresh the reports on the next attempt. An ordinary rate limit keeps the
same key. Standalone retries always use the supplied key. Run a new deployment
check to select a replacement.

For [v3 field encryption](https://github.com/nearai/inference-proxy/blob/main/docs/e2ee.md),
set `e2eeVersion: 3` and omit `modelKeyMode`. V3 encrypts message content,
reasoning, audio data and recognized function fields. Other fields can remain
in plaintext.

## Verify a response

For [standalone calls](./api-reference.md#standalone-inference), finish reading
the response, then pass the receipt and verified reports to `verifyResponse`
with the same connection settings.

Call `client.verifyResponse(id)` on the client that sent the request.
For `signatureKind === 'provider_tee'`, `attestations` lists all verified
reports sharing the selected model signer. For `'gateway'`, `attestation`
holds the verified Gateway report.

The client keeps signed bytes until verification reaches a final result or
the receipt expires. By default, receipts expire one hour after the body
finishes. Set `responseCacheTimeToLiveMs: 0` to disable retention or call
`client.clearResponseCache()` to discard receipts.

For streaming Chat, verify the completion ID when iteration finishes. Buffer
the text until then if your UI must display only verified output.

```ts
const stream = await client.chat.completions.create({
  model,
  messages: [{ role: 'user', content: 'Hello' }],
  stream: true,
});
let completionId: string | undefined;
let text = '';
for await (const chunk of stream) {
  if (chunk.id) completionId = chunk.id;
  text += chunk.choices[0]?.delta.content ?? '';
}
if (!completionId) throw new Error('Missing completion ID');
await client.verifyResponse(completionId);
console.log(text);
```

### Use the official OpenAI SDK

Pass the client's Fetch adapter to the OpenAI SDK. Set `maxRetries: 0` on
the OpenAI client so only `InferenceClient` retries requests.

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
await client.verifyResponse(completion.id);
console.log(completion.choices[0]?.message.content);
```

Streaming uses the same ID-based verification as the built-in client.

Configure credentials on `InferenceClient`. With raw `client.fetch()`, consume
the response body before verification.

## Verify Gateway requests manually

Use these steps when your application sends its own HTTP requests.

### Verify Gateway and model evidence

Fetch the Gateway report without credentials. In Node.js, verify its binding
to the observed TLS key before using the pinned connection.

```ts
import {
  createPinnedTlsFetch,
  fetchGatewayAttestation,
  fetchModelAttestations,
  verifyGatewayAttestation,
  verifyModelAttestation,
} from '@nearai/inference-sdk';

const signingAlgo = 'ed25519';

const fetchedGateway = await fetchGatewayAttestation({ signingAlgo });
const gateway = await verifyGatewayAttestation(fetchedGateway);
if (gateway.tlsBinding.kind !== 'attested') {
  throw new Error('Expected TLS-bound Gateway evidence');
}
const pinnedTlsFetch = createPinnedTlsFetch(gateway.tlsBinding.spkiFingerprint);
const connection = { fetch: pinnedTlsFetch };

const { attestations, clientBinding } = await fetchModelAttestations({
  model,
  signingAlgo,
  ...connection,
});
if (attestations.length === 0) {
  throw new Error('Gateway returned no model attestation');
}
const modelAttestations = await Promise.all(
  attestations.map((attestation) =>
    verifyModelAttestation({ attestation, clientBinding }),
  ),
);
```

### Encrypt a raw Chat request

Choose a report from `modelAttestations` with a `signingPublicKey` and
the requested `signingAlgo`. Pass its key to `prepareE2eeChatRequest`.
Send `prepared.request` with `pinnedTlsFetch`. Save the exact encrypted
request and response bodies before calling `prepared.decryptResponse`.
Read the completion ID from the decrypted JSON or a stream chunk.

### Verify the response signature

Call `fetchCompletionSignature` with the completion ID, signing algorithm
and pinned connection. Verify the original encrypted bytes according to
`signature.kind`.

| Kind | Function | Evidence |
| --- | --- | --- |
| `provider_tee` | `verifyModelResponse` | The model report that supplied the encryption key |
| `gateway` | `verifyGatewayResponse` | The verified Gateway report |

### Verify evidence offline

The [offline example](../../examples/example-js/verify-offline.ts)
verifies the Gateway and model reports with downloaded hardware collateral.
It then uses the verified reports to fetch the Golden catalog and required
Compose files for a separate offline check. To transfer the catalog, use
[`catalog.exportMaterials()`](./api-reference.md#golden-measurements).
Protect the original client bindings and trusted NVIDIA public keys.

## Signature lookup access and retries

Use a bearer credential from the original workspace. HTTP 404 can mean
the signature is pending, unknown or inaccessible. Retry `verifyResponse`
with the same ID or receipt to repeat only the lookup.

Encrypted ML-DSA receipts have a separate budget of three lookups per
verification. A rejected ML-DSA key ends the call. The next call selects
a new key.

`maxRetries` defaults to zero. For inference, the OpenAI, Anthropic and
TypeSafe SDKs apply their own retry and timeout policies. A retry can repeat
a request the server already accepted. A partially read stream never restarts.

`client.fetch`, deployment checks and signature lookups retry transient
network errors and HTTP 408, 409, 429 and 5xx. Model metadata, attestation
reports and signature lookups also retry 425. Signature lookups can retry 404.
`x-should-retry` overrides the status decision. Delays above 120 seconds
in `retry-after-ms` or `Retry-After` stop these retries.

Hardware and Golden downloads have a separate 30-second budget including
waits and reads. Intel requests for one quote share that budget. Each
download allows two retries for transient network errors or HTTP 408,
429 and 5xx. AMD KDS uses a 10-second fallback for 429 without a delay.

## Handle errors

Use `getSdkError(error)` to unwrap provider SDK exceptions. Branch on
`failure.code` for both `ApiError` and `VerificationError`. When available,
`partialResult` contains evidence accepted before the failure.
See the [API reference](./api-reference.md#errors).
