import asyncio
import os

from nearai_inference_sdk import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    list_model_catalog,
    list_models,
    retrieve_model,
)

BASE_URL = os.environ.get('NEARAI_BASE_URL', DEFAULT_NEAR_AI_CLOUD_BASE_URL)
MODEL = os.environ.get('NEARAI_MODEL', 'z-ai/glm-5.3-flash')


async def main() -> None:
    available = await list_models(base_url=BASE_URL)
    print(f'Available models: {len(available.data)}')

    page = await list_model_catalog(base_url=BASE_URL, limit=5, offset=0)
    for entry in page.models:
        print(f'{entry.model_id} ({entry.metadata.provider_type})')

    entry = await retrieve_model(MODEL, base_url=BASE_URL)
    # Catalog flags describe capabilities. Use verify_deployment to check the deployment.
    print(
        f'{entry.model_id} advertises attestation support: '
        f'{entry.metadata.attestation_supported}'
    )


if __name__ == '__main__':
    asyncio.run(main())
