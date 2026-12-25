import asyncio
import os

from nearai_inference_sdk import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    CpuVerifiers,
    GatewayAttestationVerifiers,
    GatewayVerificationOptions,
    GpuVerifiers,
    InferenceClient,
    ModelAttestationVerifiers,
    ModelVerificationOptions,
    VerifyDeploymentOptions,
    create_default_amd_cpu_verifier,
    create_default_golden_measurements_verifier,
    create_default_intel_cpu_verifier,
    create_default_nvidia_gpu_verifier,
    verify_deployment,
)

BASE_URL = os.environ.get('NEARAI_BASE_URL', DEFAULT_NEAR_AI_CLOUD_BASE_URL)
MODEL = os.environ.get('NEARAI_MODEL', 'deepseek-ai/DeepSeek-V4.1-Flash-1017')


async def main() -> None:
    # Both clients and standalone calls share the same verifier caches.
    cpu = CpuVerifiers(
        intel=create_default_intel_cpu_verifier(),
        amd=create_default_amd_cpu_verifier(),
    )
    gpu = GpuVerifiers(nvidia=create_default_nvidia_gpu_verifier())
    golden_measurements = create_default_golden_measurements_verifier()

    shared = {
        'base_url': BASE_URL,
        'gateway_verification': GatewayVerificationOptions(
            verifiers=GatewayAttestationVerifiers(cpu=cpu)
        ),
        'model_verification': ModelVerificationOptions(
            verifiers=ModelAttestationVerifiers(cpu=cpu, gpu=gpu)
        ),
        'golden_measurements': golden_measurements,
    }

    async with (
        InferenceClient(**shared) as client_a,
        InferenceClient(**shared) as client_b,
    ):
        await client_a.verify_deployment(MODEL)
        await client_b.verify_deployment(MODEL)

    options = VerifyDeploymentOptions(**shared)
    await verify_deployment(MODEL, options=options)
    await verify_deployment(MODEL, options=options)


if __name__ == '__main__':
    asyncio.run(main())
