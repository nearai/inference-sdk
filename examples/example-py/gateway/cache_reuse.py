"""Compare client session reuse with sharing hardware and Golden verifiers."""

import asyncio
import os

from nearai_inference_sdk import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    AttestationVerificationResult,
    CpuVerifiers,
    GatewayAttestationVerifiers,
    GatewayVerificationOptions,
    GpuVerifiers,
    InferenceClient,
    ModelAttestationVerifiers,
    ModelVerificationOptions,
    PreflightOptions,
    create_default_amd_cpu_verifier,
    create_default_golden_measurements_verifier,
    create_default_intel_cpu_verifier,
    create_default_nvidia_gpu_verifier,
    verify_deployment,
)

MODEL = os.environ.get('NEARAI_MODEL', 'deepseek-ai/DeepSeek-V4.1-Flash-1017')


def show(label: str, result: AttestationVerificationResult) -> None:
    if result.golden_measurements is None:
        raise RuntimeError('Missing Golden Measurements result')
    nonce = result.gateway.report.nonce
    digest = result.golden_measurements['digest']
    print(f'{label:16} Gateway nonce {nonce[:12]}  Catalog digest {digest[:12]}')


async def main() -> None:
    cpu = CpuVerifiers(
        intel=create_default_intel_cpu_verifier(),
        amd=create_default_amd_cpu_verifier(),
    )
    gpu = GpuVerifiers(nvidia=create_default_nvidia_gpu_verifier())
    # Pass the same verifier instances to each client and standalone check.
    shared = {
        'base_url': os.environ.get('NEARAI_BASE_URL', DEFAULT_NEAR_AI_CLOUD_BASE_URL),
        'gateway_verification': GatewayVerificationOptions(
            verifiers=GatewayAttestationVerifiers(cpu=cpu)
        ),
        'model_verification': ModelVerificationOptions(
            verifiers=ModelAttestationVerifiers(cpu=cpu, gpu=gpu)
        ),
        'golden_measurements': create_default_golden_measurements_verifier(),
    }
    options = PreflightOptions(**shared)
    async with InferenceClient(**shared) as a, InferenceClient(**shared) as b:
        # Only the second call on A reuses a session. All five calls check Golden.
        show('Client A', await a.verify_deployment(MODEL))
        show('Client A again', await a.verify_deployment(MODEL))
        show('Client B', await b.verify_deployment(MODEL))
        show('Standalone 1', await verify_deployment(MODEL, options=options))
        show('Standalone 2', await verify_deployment(MODEL, options=options))


if __name__ == '__main__':
    asyncio.run(main())
