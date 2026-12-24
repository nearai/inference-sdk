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
    create_pinned_tls_client,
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
    # Only prepare() needs network access.
    materials = await prepare()
    result = await verify(materials)
    print(result)


@dataclass
class Materials:
    gateway: FetchedGatewayAttestation
    gateway_collateral: GatewayCollateral
    models: list[tuple[ModelAttestation, ModelCollateral]]
    model_binding: ModelClientBinding
    golden: GoldenMeasurementsMaterials


async def prepare() -> Materials:
    gateway = await fetch_gateway_attestation(base_url=BASE_URL)
    gateway_collateral = await fetch_gateway_collateral(
        gateway.attestation, gateway.client_binding
    )
    verified_gateway, pin = await check_gateway(gateway, gateway_collateral)

    async with create_pinned_tls_client(pin) as http:
        fetched = await fetch_model_attestations(
            MODEL, base_url=BASE_URL, http_client=http
        )
    models = []
    for report in fetched.attestations:
        collateral = await fetch_model_collateral(report, fetched.client_binding)
        models.append((report, collateral))
    verified_models = await check_models(models, fetched.client_binding)
    golden = await fetch_golden_measurements_materials(
        verified_gateway, verified_models
    )
    return Materials(
        gateway=gateway,
        gateway_collateral=gateway_collateral,
        models=models,
        model_binding=fetched.client_binding,
        golden=golden,
    )


async def verify(materials: Materials) -> GoldenMeasurementsResult:
    gateway, _ = await check_gateway(materials.gateway, materials.gateway_collateral)
    models = await check_models(materials.models, materials.model_binding)
    files = materials.golden
    catalog = GoldenMeasurementsCatalog.from_signed(
        files.catalog_json, files.signature_bundle, compose_files=files.compose_files
    )
    return await verify_golden_measurements(gateway, models, catalog)


async def check_gateway(
    gateway: FetchedGatewayAttestation, collateral: GatewayCollateral
) -> tuple[VerifiedGatewayAttestation, str]:
    checked = await verify_gateway_attestation(
        gateway.attestation, gateway.client_binding, collateral=collateral
    )
    pin = checked.tls_binding.spki_fingerprint
    if checked.tls_binding.kind != 'attested' or not pin:
        raise RuntimeError('Missing Gateway TLS binding')
    return checked, pin


async def check_models(
    models: list[tuple[ModelAttestation, ModelCollateral]], binding: ModelClientBinding
) -> list[VerifiedModelAttestation]:
    if not models:
        raise RuntimeError('No model attestation returned')
    return [
        await verify_model_attestation(report, binding, collateral=collateral)
        for report, collateral in models
    ]


if __name__ == '__main__':
    asyncio.run(main())
