import asyncio
import os

import httpx
from nearai_inference_sdk import (
    AttestationClient,
    CpuVerificationMaterials,
    GpuVerificationMaterials,
    IntelPcsResponse,
    IntelTdxCollateral,
    ModelVerificationMaterials,
    parse_intel_collateral_params,
    verify_model_attestation_local,
)

BASE_URL = os.environ.get('NEARAI_BASE_URL', 'https://cloud-api.near.ai/v1/')
MODEL = os.environ.get('NEARAI_MODEL', 'z-ai/glm-5.3-flash')


async def main() -> None:
    async with httpx.AsyncClient(timeout=45) as http:
        client = AttestationClient(base_url=BASE_URL, http_client=http)
        fetched = await client.fetch_model_attestations(MODEL, signing_algo='ed25519')
        if not fetched.attestations:
            raise RuntimeError(f'No attestation returned for {MODEL}')

        for report in fetched.attestations:
            manager = report.compose_manager_attestation
            materials = ModelVerificationMaterials(
                cpu=await intel_materials(http, report.intel_quote),
                gpu=await nvidia_materials(http, report.nvidia_payload)
                if report.nvidia_payload is not None
                else None,
                compose_manager=await intel_materials(http, manager.intel_quote)
                if manager is not None
                else None,
            )
            verified = await verify_model_attestation_local(
                report, fetched.client_binding, materials
            )
            print(
                f'{MODEL}: TCB {verified.tcb_status}, GPU {verified.gpu_evidence}, '
                f'Compose Manager verified: {verified.deployment.compose_manager is not None}'
            )


async def pcs(http: httpx.AsyncClient, url: str) -> IntelPcsResponse:
    response = (await http.get(url)).raise_for_status()
    return IntelPcsResponse(body=response.content, headers=response.headers)


async def intel_materials(
    http: httpx.AsyncClient, encoded: str
) -> CpuVerificationMaterials:
    # Select PCS collateral using the quote's embedded PCK certificate chain.
    params = parse_intel_collateral_params(encoded)
    base = 'https://api.trustedservices.intel.com'
    pck, tcb, qe, root = await asyncio.gather(
        pcs(http, f'{base}/sgx/certification/v4/pckcrl?ca={params.ca}&encoding=der'),
        pcs(http, f'{base}/tdx/certification/v4/tcb?fmspc={params.fmspc}'),
        pcs(http, f'{base}/tdx/certification/v4/qe/identity?update=standard'),
        pcs(http, 'https://certificates.trustedservices.intel.com/IntelSGXRootCA.der'),
    )
    return CpuVerificationMaterials(
        collateral=IntelTdxCollateral(
            pck_crl=pck,
            tcb_info=tcb,
            qe_identity=qe,
            root_ca_crl=root.body,
        )
    )


async def nvidia_materials(
    http: httpx.AsyncClient, payload: str
) -> GpuVerificationMaterials:
    base = 'https://nras.attestation.nvidia.com'
    verdict, keys = await asyncio.gather(
        http.post(
            f'{base}/v3/attest/gpu',
            headers={'content-type': 'application/json'},
            content=payload,
        ),
        http.get(f'{base}/.well-known/jwks.json'),
    )
    match verdict.raise_for_status().json():
        case [['JWT', str(token), *_], *_]:
            return GpuVerificationMaterials(
                request_payload=payload,
                attestation_jwt=token,
                trusted_jwks=keys.raise_for_status().json(),
            )
        case _:
            raise ValueError('Missing NRAS overall JWT')


if __name__ == '__main__':
    asyncio.run(main())
