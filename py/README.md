# NEAR AI Inference SDK for Python

Send Chat Completions, Embeddings, image generation, Responses, Messages and System One requests
through the NEAR AI Cloud Gateway. `InferenceClient` checks the deployment before inference
and lets you verify each response by ID.

## Install

Use Python 3.12 or later with `asyncio`.

```sh
pip install nearai-inference-sdk
```

For [ML-DSA signing and X-Wing encryption](https://github.com/nearai/inference-sdk/blob/main/py/docs/verification-guide.md#use-a-post-quantum-profile),
run `pip install 'nearai-inference-sdk[pq]'`.

## Send and verify a Chat completion

Set `NEARAI_API_KEY` in your environment. This request uses end-to-end
encryption (E2EE) and verifies the response before printing the answer.

```python
import asyncio
import os

from nearai_inference_sdk import InferenceClient


async def main() -> None:
    async with InferenceClient(os.environ['NEARAI_API_KEY'], e2ee=True) as client:
        completion = await client.chat.completions.create(
            model='z-ai/glm-5.3-flash',
            messages=[{'role': 'user', 'content': 'Hello!'}],
        )
        verified = await client.verify_response(completion.id)
        print(f'Verified {verified.signature_kind} response')
        print(completion.choices[0].message.content or '')


asyncio.run(main())
```

Reuse the client to cache verified deployments. Finish reading streams and verifying responses
before leaving the `async with` block. Outside a context manager, call
`await client.aclose()` when done.

[Standalone functions](https://github.com/nearai/inference-sdk/blob/main/py/docs/api-reference.md#standalone-inference)
send directly without checking the deployment. For manual verification, call
`verify_deployment` first and send each request with a fresh receipt, the
selected key and the verified transport. After reading the response, call
`verify_response` with the receipt and verified reports to check the signature.

## Client configuration

| Feature | Default and options |
| --- | --- |
| Gateway and supported model attestation | Enabled, including Gateway TLS binding. |
| [Golden Measurements](https://github.com/nearai/inference-sdk/blob/main/GOLDEN_MEASUREMENTS.md) | Off. Set `golden_measurements=True` to check signed deployments. |
| Signing algorithm | Ed25519. Set `signing_algo` to `'ecdsa'`, `'ml-dsa-65'` or `'ml-dsa-87'` to opt in. |
| E2EE | Off. Set `e2ee=True` for supported Chat, Embeddings and image generation models. |
| Oblivious HTTP (OHTTP) | Off. Set `ohttp=True` for Chat, Embeddings, image generation, Responses or Messages with Ed25519. |

To inspect a deployment without sending a prompt, call
`await client.verify_deployment(model)`. For models without NEAR model attestation,
the client verifies only the Gateway by default. E2EE, Golden Measurements
and model policies require verified model evidence.

## Documentation

- [Verification guide](https://github.com/nearai/inference-sdk/blob/main/py/docs/verification-guide.md)
- [API reference](https://github.com/nearai/inference-sdk/blob/main/py/docs/api-reference.md)
- [Runnable examples](https://github.com/nearai/inference-sdk/blob/main/examples/README.md#python-setup)
- [Offline verification](https://github.com/nearai/inference-sdk/blob/main/examples/README.md#offline-verification)
- [Live E2E tests](https://github.com/nearai/inference-sdk/blob/main/e2e/README.md)
- [Python source guide](https://github.com/nearai/inference-sdk/blob/main/py/docs/source-guide.md)
