"""Prepare a trusted local archive online, then verify its evidence offline."""

import argparse
import asyncio
import os
from pathlib import Path

from nearai_inference_sdk import (
    DEFAULT_NEAR_AI_CLOUD_BASE_URL,
    FetchedGatewayAttestation,
    FetchedModelAttestations,
    GatewayCollateral,
    GoldenMeasurementsCatalog,
    GoldenMeasurementsMaterials,
    GoldenMeasurementsResult,
    ModelCollateral,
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
from pydantic import BaseModel, ConfigDict


class Archive(BaseModel):
    # Keep signed bytes intact and require collateral to prevent online fallback.
    model_config = ConfigDict(ser_json_bytes='base64', val_json_bytes='base64')

    gateway: FetchedGatewayAttestation
    gateway_collateral: GatewayCollateral
    models: FetchedModelAttestations
    model_collateral: list[ModelCollateral]
    golden: GoldenMeasurementsMaterials


async def verify_models(
    reports: FetchedModelAttestations, materials: list[ModelCollateral]
) -> list[VerifiedModelAttestation]:
    if not reports.attestations:
        raise RuntimeError('Missing model attestation')
    return [
        await verify_model_attestation(
            report, reports.client_binding, collateral=collateral
        )
        for report, collateral in zip(reports.attestations, materials, strict=True)
    ]


async def prepare() -> Archive:
    base_url = os.environ.get('NEARAI_BASE_URL', DEFAULT_NEAR_AI_CLOUD_BASE_URL)
    model = os.environ.get('NEARAI_MODEL', 'deepseek-ai/DeepSeek-V4.1-Flash-1017')
    report = await fetch_gateway_attestation(base_url=base_url)
    collateral = await fetch_gateway_collateral(
        report.attestation, report.client_binding
    )
    gateway = await verify_gateway_attestation(
        report.attestation, report.client_binding, collateral=collateral
    )
    fingerprint = gateway.tls_binding.spki_fingerprint
    if gateway.tls_binding.kind != 'attested' or not fingerprint:
        raise RuntimeError('Missing Gateway TLS binding')

    async with create_pinned_tls_client(fingerprint) as http:
        reports = await fetch_model_attestations(
            model, base_url=base_url, http_client=http
        )
    materials = [
        await fetch_model_collateral(item, reports.client_binding)
        for item in reports.attestations
    ]
    models = await verify_models(reports, materials)
    return Archive(
        gateway=report,
        gateway_collateral=collateral,
        models=reports,
        model_collateral=materials,
        golden=await fetch_golden_measurements_materials(gateway, models),
    )


async def verify(archive: Archive) -> GoldenMeasurementsResult:
    gateway = await verify_gateway_attestation(
        archive.gateway.attestation,
        archive.gateway.client_binding,
        collateral=archive.gateway_collateral,
    )
    if (
        gateway.tls_binding.kind != 'attested'
        or not gateway.tls_binding.spki_fingerprint
    ):
        raise RuntimeError('Missing Gateway TLS binding')
    models = await verify_models(archive.models, archive.model_collateral)
    files = archive.golden
    catalog = GoldenMeasurementsCatalog.from_signed(
        files.catalog_json, files.signature_bundle, compose_files=files.compose_files
    )
    return await verify_golden_measurements(gateway, models, catalog)


def save(path: Path, archive: Archive) -> None:
    with open(
        path,
        'x',
        encoding='utf-8',
        opener=lambda path, flags: os.open(path, flags, 0o600),
    ) as output:
        output.write(archive.model_dump_json())


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['prepare', 'verify'])
    parser.add_argument('path', type=Path)
    args = parser.parse_args()
    if args.action == 'prepare':
        archive = await prepare()
        save(args.path, archive)
    else:
        # Only trust your own archives. They supply the nonces and NVIDIA public keys.
        archive = Archive.model_validate_json(args.path.read_bytes())
        print(await verify(archive))


if __name__ == '__main__':
    asyncio.run(main())
