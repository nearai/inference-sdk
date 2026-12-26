# NEAR AI Inference SDK for TypeScript

Send Chat Completions, Embeddings, image generation, Responses, Messages and System One requests
through the NEAR AI Cloud Gateway. `InferenceClient` checks the deployment before inference
and lets you verify each response by ID.

## Install

Node.js 24.22.1+ or a modern browser. The package uses ESM.

```sh
npm install @nearai/inference-sdk
```

## Send and verify a Chat completion

Set `NEARAI_API_KEY` in your environment. This request uses end-to-end
encryption (E2EE) and verifies the response before printing the answer.

```js
import { InferenceClient } from '@nearai/inference-sdk';

const client = new InferenceClient({
  apiKey: process.env.NEARAI_API_KEY,
  e2ee: true,
});

const completion = await client.chat.completions.create({
  model: 'z-ai/glm-5.3-flash',
  messages: [{ role: 'user', content: 'Hello!' }],
});

const verified = await client.verifyResponse(completion.id);
console.log(`Verified ${verified.signatureKind} response`);
console.log(completion.choices[0]?.message.content ?? '');
```

Reuse the client to cache verified deployments. For streaming, read the full
response before calling `verifyResponse`.

[Standalone functions](./docs/api-reference.md#standalone-inference) send
requests directly. Call `verifyDeployment` to obtain the model key and evidence.
Pass a fresh receipt to each request. After reading the response, call
`verifyResponse` to fetch the signature and check the receipt.

## Browsers

The package selects the Node.js or browser entry automatically. You can also
import `@nearai/inference-sdk/node` or `@nearai/inference-sdk/browser` explicitly.

Keep your API key on the server with an
[application proxy](./docs/verification-guide.md#connect-through-an-application-proxy).
If a verification service blocks cross-origin requests,
[configure its URL](./docs/verification-guide.md#configure-attestation-service-urls)
to use a proxy. For Golden Measurements, you can use a
[mirror or local catalog](../GOLDEN_MEASUREMENTS.md#choose-a-catalog-source).

## Client configuration

| Feature | Default and options |
| --- | --- |
| Gateway and supported model attestation | Enabled. Node.js also checks the Gateway TLS public key. |
| [Golden Measurements](../GOLDEN_MEASUREMENTS.md) | Off. Set `goldenMeasurements: true` to check signed deployments. |
| Signing algorithm | Ed25519. Set `signingAlgo` to `'ecdsa'`, [`'ml-dsa-65'` or `'ml-dsa-87'`](./docs/verification-guide.md#post-quantum-signatures-and-encryption). |
| E2EE | Off. Set `e2ee: true` for supported Chat, Embeddings and image generation models. |
| Oblivious HTTP (OHTTP) | Off. Set `ohttp: true` for Chat, Embeddings, image generation, Responses or Messages with Ed25519. |

To inspect a deployment without sending a prompt, call
`await client.verifyDeployment(model)`. For models without NEAR model attestation,
the client verifies only the Gateway by default. E2EE, Golden Measurements
and model policies require verified model evidence.

## Documentation

- [Verification guide](./docs/verification-guide.md)
- [API reference](./docs/api-reference.md)
- [Runnable examples](../examples/README.md#javascript-setup)
- [Offline verification](../examples/README.md#offline-verification)
- [Live E2E tests](../e2e/README.md)
- [TypeScript source guide](./docs/source-guide.md)
