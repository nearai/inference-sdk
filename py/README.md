# NEAR AI Inference SDK for Python

`nearai-inference-sdk` provides Chat Completions, Embeddings, image generation, Responses,
Messages, and System One with deployment attestation, response signature
verification, and optional encryption.

## Install

Python 3.12+. The client uses `asyncio`.

```sh
pip install nearai-inference-sdk
```

## Send and verify a Chat completion

Set `NEARAI_API_KEY`, then send a request with E2EE enabled:

```sh
export NEARAI_API_KEY='your-api-key'
```

```python
import asyncio
import os

from nearai_inference_sdk import InferenceClient


async def main() -> None:
    async with InferenceClient(
        os.environ['NEARAI_API_KEY'],
        e2ee=True,
    ) as client:
        completion = await client.chat.completions.create(
            model='z-ai/glm-5.3-flash',
            messages=[{'role': 'user', 'content': 'Hello!'}],
        )

        # Verify the completion signature before using the answer.
        verified = await client.verify_response(completion.id)
        print(f'Verified {verified.signature_kind} response')
        print(completion.choices[0].message.content or '')


if __name__ == '__main__':
    asyncio.run(main())
```

The client uses the NEAR AI Cloud Gateway by default. Before inference, it
verifies the Gateway and supported model deployments.
Call `verify_response(id)` to verify the response signature.
For streams, you can verify as soon as the terminal event arrives.

Use the client as an asynchronous context manager, or close it with
`await client.aclose()` when finished.

## Configuration

| Feature | Default |
| --- | --- |
| Gateway and supported model attestation | Enabled |
| Signing algorithm | Ed25519 by default. ECDSA and [ML-DSA](../docs/post-quantum.md) are also supported. |
| E2EE for supported Chat, Embeddings, and image generation models | Off by default. Enable with `e2ee=True`. |
| OHTTP for Chat, Embeddings, image generation, Responses, and Messages | Off by default. Enable with `ohttp=True` and Ed25519. |

Call `await client.verify(model)` to verify a deployment before sending a prompt.
Use deployment and image provenance policies to restrict accepted deployments.
For models without NEAR model attestation, the SDK can verify just the Gateway.
To allow this, leave E2EE disabled and omit model
attestation policies and deployment checks.

## Documentation

- [Post-quantum inference](https://github.com/nearai/inference-sdk/blob/main/docs/post-quantum.md)
  covers encrypted requests, streaming, and receipt recovery.
- [Verification guide](https://github.com/nearai/inference-sdk/blob/main/py/docs/verification-guide.md):
  streaming, official SDK integration, encryption, deployment policies, and standalone verification.
- [API reference](https://github.com/nearai/inference-sdk/blob/main/py/docs/api-reference.md):
  options, methods, and result fields.
- [Runnable examples](https://github.com/nearai/inference-sdk/blob/main/examples/README.md#python-setup)
  for Gateway inference and standalone verification.
- [Live E2E tests](https://github.com/nearai/inference-sdk/blob/main/e2e/README.md).

## Development checks

See the [Python Makefile](https://github.com/nearai/inference-sdk/blob/main/py/Makefile) for local checks and the [E2E guide](https://github.com/nearai/inference-sdk/blob/main/e2e/README.md) for live tests.
