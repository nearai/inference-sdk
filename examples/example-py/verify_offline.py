import asyncio
import os
import sys
from dataclasses import dataclass

from nearai_inference_sdk import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    ChatCompletionOptions,
    CompletionSignature,
    FetchedGatewayAttestation,
    GatewayCollateral,
    GoldenMeasurementsCatalog,
    GoldenMeasurementsMaterials,
    GoldenMeasurementsResult,
    ModelAttestation,
    ModelClientBinding,
    ModelCollateral,
    ResponseReceipt,
    VerifiedGatewayAttestation,
    VerifiedModelAttestation,
    create_chat_completion,
    create_response_receipt,
    fetch_completion_signature,
    fetch_gateway_attestation,
    fetch_gateway_collateral,
    fetch_golden_measurements_materials,
    fetch_model_attestations,
    fetch_model_collateral,
    verify_gateway_attestation,
    verify_golden_measurements,
    verify_model_attestation,
    verify_response,
)

from utils.config import required

BASE_URL = os.environ.get('NEARAI_BASE_URL', DEFAULT_NEAR_AI_CLOUD_BASE_URL)
MODEL = os.environ.get('NEARAI_MODEL', 'deepseek-ai/DeepSeek-V4.1-Flash-1017')


async def main() -> None:
    api_key = required('NEARAI_API_KEY') if '--chat' in sys.argv[1:] else None
    materials = await fetch_attestation_materials()
    gateway, models = await verify_attestations_offline(materials)

    # The verified reports determine which Compose files to download.
    files = await fetch_golden_measurements_materials(gateway, models)
    result = await verify_golden_measurements_offline(gateway, models, files)
    print(result)
    if api_key is None:
        return

    receipt, signature = await fetch_response_materials(api_key, gateway)
    verified = await verify_response(
        receipt, gateway=gateway, models=models, signature=signature
    )
    print(f'Verified {verified.signature_kind} response offline.')


@dataclass
class AttestationMaterials:
    gateway: FetchedGatewayAttestation
    gateway_collateral: GatewayCollateral
    models: list[tuple[ModelAttestation, ModelCollateral]]
    model_binding: ModelClientBinding


async def fetch_attestation_materials() -> AttestationMaterials:
    gateway = await fetch_gateway_attestation(base_url=BASE_URL)
    fetched = await fetch_model_attestations(MODEL, base_url=BASE_URL)
    if not fetched.attestations:
        raise RuntimeError('No model attestation returned')

    gateway_collateral = await fetch_gateway_collateral(
        gateway.attestation, gateway.client_binding
    )
    models = []
    for report in fetched.attestations:
        collateral = await fetch_model_collateral(report, fetched.client_binding)
        models.append((report, collateral))
    return AttestationMaterials(
        gateway=gateway,
        gateway_collateral=gateway_collateral,
        models=models,
        model_binding=fetched.client_binding,
    )


async def verify_attestations_offline(
    materials: AttestationMaterials,
) -> tuple[VerifiedGatewayAttestation, list[VerifiedModelAttestation]]:
    gateway = await verify_gateway_attestation(
        materials.gateway.attestation,
        materials.gateway.client_binding,
        collateral=materials.gateway_collateral,
    )
    models = [
        await verify_model_attestation(
            report, materials.model_binding, collateral=collateral
        )
        for report, collateral in materials.models
    ]
    return gateway, models


async def verify_golden_measurements_offline(
    gateway: VerifiedGatewayAttestation,
    models: list[VerifiedModelAttestation],
    files: GoldenMeasurementsMaterials,
) -> GoldenMeasurementsResult:
    catalog = GoldenMeasurementsCatalog.from_signed(
        files.catalog_json, files.signature_bundle, compose_files=files.compose_files
    )
    return await verify_golden_measurements(gateway, models, catalog)


async def fetch_response_materials(
    api_key: str,
    gateway: VerifiedGatewayAttestation,
) -> tuple[ResponseReceipt, CompletionSignature]:
    receipt = create_response_receipt()
    await create_chat_completion(
        model=MODEL,
        messages=[{'role': 'user', 'content': 'Reply with the word ok.'}],
        max_completion_tokens=1024,
        options=ChatCompletionOptions(
            api_key=api_key, base_url=BASE_URL, receipt=receipt
        ),
    )
    signature = await fetch_completion_signature(
        receipt.id,
        signing_algo=gateway.signer.signing_algo,
        api_key=api_key,
        base_url=BASE_URL,
    )
    return receipt, signature


if __name__ == '__main__':
    asyncio.run(main())
