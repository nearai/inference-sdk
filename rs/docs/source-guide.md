# Following a Rust request

Start with the [SDK flow diagrams](../../ARCHITECTURE.md).
[Client methods](../src/client/mod.rs) and [standalone functions](../src/inference/api.rs)
use the same request preparation, HTTP transport and response handling.

## How a request gets its destination

[Target selection](../src/inference/target.rs) resolves the connection for one attempt.

- A client obtains a [verified session](../src/deployment/session.rs) for the
  model. The session supplies the transport, routing key when needed and
  evidence for checking the response.
- A [standalone call](../src/inference/standalone.rs) uses the supplied
  connection, optional model key and optional receipt.

The [inference plan](../src/inference/plan.rs) determines whether to pin a
model key, which signatures to accept and where to read the response ID.
A Responses request can pin a model key and still require a Gateway signature.

## What survives a retry

[Execution](../src/inference/execute.rs) keeps the original input and
[prepares the request](../src/inference/request.rs) again for each attempt.
For classical E2EE, the client can replace a rejected ephemeral key on retry.
A standalone call keeps its supplied key. A rejected ML-DSA key ends the call.

[Receipt capture](../src/response/capture.rs) retains the signed bytes
from the final attempt. A stream can expose its ID while the body is still
arriving. [Verification](../src/response/verify.rs) uses the completed body
and the evidence from that attempt.

## Where state lives

| Owner | Lifetime |
| --- | --- |
| [Deployments](../src/client/deployments.rs) | Clones of a client share a session per model until expiry or replacement. |
| [Receipts](../src/response/records.rs) | The retention period starts when the response body finishes or fails. |
| [Hardware verifiers](../src/attestation/verifiers.rs) | Sharing a verifier shares its collateral cache. |
| [Golden verifier](../src/golden/source.rs) | The catalog and its Compose files refresh together. Each check matches the current evidence. |
