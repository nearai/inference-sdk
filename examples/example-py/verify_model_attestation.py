import asyncio
import os
import sys
from dataclasses import asdict

from nearai_inference_sdk import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    ApiError,
    VerificationError,
    fetch_model_attestations,
    fetch_model_collateral,
    verify_model_attestation,
)

BASE_URL = os.environ.get('NEARAI_BASE_URL', DEFAULT_NEAR_AI_CLOUD_BASE_URL)


async def verify_model(model: str) -> None:
    fetched = await fetch_model_attestations(model, base_url=BASE_URL)
    if not fetched.attestations:
        raise RuntimeError('No model attestation returned')

    for report in fetched.attestations:
        collateral = await fetch_model_collateral(report, fetched.client_binding)
        verified = await verify_model_attestation(
            report, fetched.client_binding, collateral=collateral
        )
        deployment = verified.deployment
        print(
            {
                'model': model,
                'cpu': collateral.cpu.kind,
                **asdict(deployment.runtime_measurements),
                'tcb': verified.tcb_status,
                'gpu': verified.gpu_evidence,
                'compose_manager_verified': deployment.compose_manager is not None,
            }
        )


async def main() -> None:
    selected = os.environ.get('NEARAI_MODEL')
    models = (
        [selected]
        if selected
        else ['z-ai/glm-5.3-flash', 'deepseek-ai/DeepSeek-V4.1-Flash-1214']
    )
    failed = False
    for model in models:
        try:
            await verify_model(model)
        except (ApiError, VerificationError, RuntimeError) as error:
            print(f'Attestation rejected for {model}: {error}', file=sys.stderr)
            failed = True
    if failed:
        raise SystemExit(1)


if __name__ == '__main__':
    asyncio.run(main())
