import asyncio
import os
from dataclasses import dataclass

from nearai_inference_sdk import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    FetchedGatewayAttestation,
    GatewayCollateral,
    GoldenMeasurementsCatalog,
    GoldenMeasurementsMaterials,
    GoldenMeasurementsResult,
    ModelAttestation,
    ModelClientBinding,
    ModelCollateral,
    VerifiedGatewayAttestation,
    VerifiedModelAttestation,
    fetch_gateway_attestation,
    fetch_gateway_collateral,
    fetch_golden_measurements_materials,
    fetch_model_attestations,
    fetch_model_collateral,
    verify_gateway_attestation,
    verify_golden_measurements,
    verify_model_attestation,
)

BASE_URL = os.environ.get('NEARAI_BASE_URL', DEFAULT_NEAR_AI_CLOUD_BASE_URL)
MODEL = os.environ.get('NEARAI_MODEL', 'deepseek-ai/DeepSeek-V4.1-Flash-1017')


async def main() -> None:
    materials = await fetch_attestation_materials()
    gateway, models = await verify_attestations_offline(materials)

    # The verified reports determine which Compose files to download.
    files = await fetch_golden_measurements_materials(gateway, models)
    result = await verify_golden_measurements_offline(gateway, models, files)
    print(result)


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


if __name__ == '__main__':
    asyncio.run(main())
