# Following a TypeScript request

Start with the [SDK flow diagrams](../../ARCHITECTURE.md) for the public operations.
The [Node](../src/node.ts) and [browser](../src/browser.ts) entry points re-export
the [shared API](../src/public.ts). Both use the same [deployment verification](../src/deployment/verify.ts).
[Node](../src/node/deployment.ts) pins the Gateway TLS key by default.
[Browsers](../src/browser/deployment.ts) use standard Fetch.

## How a request gets its destination

The [client](../src/client/inference-client.ts) and [standalone functions](../src/inference/api.ts)
use the same provider adapters. They differ in how they choose a target.

- The [client target](../src/client/target.ts) obtains a verified session for the
  model. That session provides the transport, the selected model key when available,
  and the evidence used to verify the response.
- A [standalone request](../src/inference/standalone.ts) uses the supplied
  connection, optional model key and optional receipt.

The [inference plan](../src/inference/plan.ts) decides whether to pin a model key,
which signatures to accept and where to read the response ID. Responses can pin a
model key while accepting only a Gateway signature.

## What survives a retry

The provider SDK handles retries for inference methods. The [Cloud transport](../src/transport/retry.ts)
handles retries for `client.fetch`. [Request execution](../src/inference/execute.ts)
selects a target for each attempt.
For classical E2EE, the client can replace a rejected ephemeral key on retry.
A standalone call keeps its supplied key. A rejected ML-DSA key ends the call.

[Encryption](../src/encryption/request.ts) produces the outgoing bytes and their
matching response decryptor. [Receipt capture](../src/response/capture.ts)
keeps the exchange from the final attempt. For a stream, the ID can arrive
before the signed bytes are complete. [Verification](../src/response/verify.ts)
waits for those bytes and uses the evidence from that attempt.

## Where state lives

| Owner | Lifetime |
| --- | --- |
| [Client deployments](../src/client/deployments.ts) | A session per model, shared by concurrent callers and reused until expiry or replacement. |
| [Client receipts](../src/client/receipts.ts) | The retention period starts when the response body finishes or fails. |
| [Hardware verifiers](../src/attestation/verifiers.ts) | Each verifier owns its collateral cache. Sharing a verifier shares that cache. |
| [Golden verifier](../src/golden/source.ts) | An online catalog and its Compose files refresh together. Each check [matches the evidence](../src/golden/match.ts) against the current snapshot. |
