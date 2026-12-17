import asyncio
import os

import httpx
from nearai_inference_sdk import (
    AmdSnpCollateral,
    AmdSnpCollateralParams,
    AttestationClient,
    CpuCollateral,
    GpuCollateral,
    IntelCollateralParams,
    IntelPcsResponse,
    IntelTdxCollateral,
    ModelCollateral,
    parse_model_collateral_params,
    verify_model_attestation,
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
            params = parse_model_collateral_params(report)
            collateral = ModelCollateral(
                cpu=await amd_collateral(http, params.cpu)
                if isinstance(params.cpu, AmdSnpCollateralParams)
                else await intel_collateral(http, params.cpu),
                gpu=await nvidia_collateral(http, report.nvidia_payload)
                if report.nvidia_payload is not None
                else None,
                compose_manager=await intel_collateral(http, params.compose_manager)
                if params.compose_manager is not None
                else None,
            )
            verified = await verify_model_attestation(
                report, fetched.client_binding, collateral=collateral
            )
            print(
                f'{MODEL}: TCB {verified.tcb_status}, GPU {verified.gpu_evidence}, '
                f'Compose Manager verified: {verified.deployment.compose_manager is not None}'
            )


async def pcs(http: httpx.AsyncClient, url: str) -> IntelPcsResponse:
    response = (await http.get(url)).raise_for_status()
    return IntelPcsResponse(body=response.content, headers=response.headers)


async def amd_collateral(
    http: httpx.AsyncClient, params: AmdSnpCollateralParams
) -> CpuCollateral:
    async def get(path: str | None) -> bytes | None:
        if path is None:
            return None
        return (
            (await http.get('https://kdsintf.amd.com' + path))
            .raise_for_status()
            .content
        )

    crl, vcek, chain = await asyncio.gather(
        get(params.crl_path), get(params.vcek_path), get(params.chain_path)
    )
    assert crl is not None
    return CpuCollateral(
        kind='amd', collateral=AmdSnpCollateral(crl=crl, vcek=vcek, chain=chain)
    )


async def intel_collateral(
    http: httpx.AsyncClient, params: IntelCollateralParams
) -> CpuCollateral:
    base = 'https://api.trustedservices.intel.com'
    pck, tcb, qe, root = await asyncio.gather(
        pcs(http, f'{base}/sgx/certification/v4/pckcrl?ca={params.ca}&encoding=der'),
        pcs(http, f'{base}/tdx/certification/v4/tcb?fmspc={params.fmspc}'),
        pcs(http, f'{base}/tdx/certification/v4/qe/identity?update=standard'),
        pcs(http, 'https://certificates.trustedservices.intel.com/IntelSGXRootCA.der'),
    )
    return CpuCollateral(
        collateral=IntelTdxCollateral(
            pck_crl=pck,
            tcb_info=tcb,
            qe_identity=qe,
            root_ca_crl=root.body,
        )
    )


async def nvidia_collateral(http: httpx.AsyncClient, payload: str) -> GpuCollateral:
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
            return GpuCollateral(
                request_payload=payload,
                attestation_jwt=token,
                trusted_jwks=keys.raise_for_status().json(),
            )
        case _:
            raise ValueError('Missing NRAS overall JWT')


if __name__ == '__main__':
    asyncio.run(main())
