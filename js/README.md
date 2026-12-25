# NEAR AI Inference SDK for TypeScript

`@nearai/inference-sdk` provides Chat Completions,
[Embeddings](./docs/api-reference.md#embeddings), [image generation](./docs/api-reference.md#image-generation), Responses,
Messages, and System One with deployment attestation, response signature
verification, and optional encryption.

## Install

Node.js 24.22.1+ or a modern browser. The package uses ESM.

```sh
npm install @nearai/inference-sdk
```

## Send and verify a Chat completion

Set `NEARAI_API_KEY`, then send a request with E2EE enabled:

```sh
export NEARAI_API_KEY='your-api-key'
```

```js
import { InferenceClient } from '@nearai/inference-sdk/node';

const apiKey = process.env.NEARAI_API_KEY;
if (!apiKey) throw new Error('Set NEARAI_API_KEY before running this example');

const client = new InferenceClient({
  apiKey,
  e2ee: true,
});

const completion = await client.chat.completions.create({
  model: 'z-ai/glm-5.3-flash',
  messages: [{ role: 'user', content: 'Hello!' }],
});

// Verify the completion signature before using the answer.
const verified = await client.verifyResponse(completion.id);
console.log(`Verified ${verified.signatureKind} response`);
console.log(completion.choices[0]?.message.content ?? '');
```

The client uses the NEAR AI Cloud Gateway by default. Before inference, it
verifies the Gateway and supported model deployments.
Call `verifyResponse(id)` to verify the response signature.
For streams, you can verify as soon as the terminal event arrives.

In Node.js, import from `@nearai/inference-sdk/node` for attested Gateway TLS
pinning. In browsers, import from `@nearai/inference-sdk`; browser Fetch does not
expose the TLS peer certificate. If CORS blocks a verification request,
[configure a proxy for the affected service](./docs/verification-guide.md#configure-attestation-service-urls).

## Configuration

| Feature | Default |
| --- | --- |
| Gateway and supported model attestation | Enabled |
| Signing algorithm | Ed25519 by default. ECDSA, ML-DSA-65 and ML-DSA-87 are also supported |
| E2EE for supported Chat, Embeddings, and image generation models | Disabled; enable with `e2ee: true` |
| OHTTP for Chat, Embeddings, image generation, Responses, and Messages | Disabled; enable with `ohttp: true`; requires Ed25519 |

Call `await client.verify(model)` to verify a deployment before sending a prompt.
Use deployment and image provenance policies to restrict accepted deployments.
For models without NEAR model attestation, the SDK can verify just the Gateway.
To allow this, leave E2EE disabled and omit model
attestation policies and deployment checks.

## Documentation

- [Post-quantum inference](../docs/post-quantum.md) covers encrypted requests, streaming, and receipt recovery.

- [Verification guide](./docs/verification-guide.md): streaming, official SDK integration,
  encryption, deployment policies, and standalone verification.
- [API reference](./docs/api-reference.md): options, methods, and result fields.
- [Runnable examples](../examples/README.md#javascript-setup) for Gateway inference and standalone verification.
- [Live E2E tests](../e2e/README.md).
