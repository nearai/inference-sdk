# Following a Python request

Start with the [SDK flow diagrams](../../ARCHITECTURE.md). The
[client methods](../src/nearai_inference_sdk/client/calls.py) and
[standalone functions](../src/nearai_inference_sdk/inference/api.py)
use the same [provider adapters](../src/nearai_inference_sdk/providers/resources.py).

## How a request gets its destination

- The [client target](../src/nearai_inference_sdk/client/target.py) obtains a
  verified session for the model. The session supplies the HTTP client, the
  routing key when needed and the evidence for checking the response.
- A [standalone call](../src/nearai_inference_sdk/inference/standalone.py)
  uses the supplied connection, optional model key and optional receipt.
  The caller owns any HTTP client it supplies.

The [inference plan](../src/nearai_inference_sdk/inference/plan.py) determines
whether to pin a key, which signatures to accept and where to read the
response ID. A Responses request can pin a model key and still require a
Gateway signature.

## What survives a retry

The provider SDK owns retries for its methods. The
[HTTP transport](../src/nearai_inference_sdk/transport/retry.py) owns retries
for raw requests. Each [attempt](../src/nearai_inference_sdk/inference/execute.py)
selects a target and [prepares the request](../src/nearai_inference_sdk/inference/request.py)
again.
For classical E2EE, the client can replace a rejected ephemeral key on retry.
A standalone call keeps its supplied key. A rejected ML-DSA key ends the call.

[Receipt capture](../src/nearai_inference_sdk/response/capture.py) binds the
outgoing bytes to the final attempt. A stream can expose its ID before the
last bytes arrive. [Verification](../src/nearai_inference_sdk/response/verify.py)
uses the completed body and the evidence from that attempt.

## Where state lives

| Owner | Lifetime |
| --- | --- |
| [Deployments](../src/nearai_inference_sdk/client/deployments.py) | Concurrent calls share a session per model until expiry or replacement. |
| [Receipts](../src/nearai_inference_sdk/client/receipts.py) | The retention period starts when the response body finishes or fails. |
| [Hardware verifiers](../src/nearai_inference_sdk/attestation/verifiers.py) | Sharing a verifier shares its collateral cache. |
| [Golden verifier](../src/nearai_inference_sdk/golden/source.py) | The catalog and its Compose files refresh together. Each check matches the current evidence. |
