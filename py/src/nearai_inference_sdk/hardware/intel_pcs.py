"""Keep original signed PCS responses for both DCAP and offline verification."""

import asyncio
import re
from urllib.parse import urlencode

import aiohttp
from cryptography import x509
from dcap_qvl import Quote, QuoteCollateralV3, parse_pck_extension_from_pem

from ..transport.verification import fetch_material
from ..types.collateral import IntelPcsResponse, IntelTdxCollateral
from ..utils.consts import INTEL_PCCS_API_URL
from .intel_collateral import check_pck_tcb, decode_intel_collateral, encrypted_ppid

_ROOT_CRL = 'https://certificates.trustedservices.intel.com/IntelSGXRootCA.der'


def _pck_query(raw: bytes, quote: Quote) -> str:
    ppid, cpu_svn, pce_svn, pce_id = encrypted_ppid(raw, quote)
    return urlencode(
        {
            'qeid': quote.header.user_data[:16].hex().upper(),
            'encrypted_ppid': ppid.hex().upper(),
            'cpusvn': cpu_svn.hex().upper(),
            'pcesvn': pce_svn.hex().upper(),
            'pceid': pce_id.hex().upper(),
        }
    )


async def download_intel_collateral(
    url: str,
    raw: bytes,
    quote: Quote,
) -> tuple[IntelTdxCollateral, QuoteCollateralV3]:
    deadline = asyncio.get_running_loop().time() + 30

    async def get(address: str, *names: str) -> IntelPcsResponse:
        response = await fetch_material(
            address, deadline=deadline, allow_redirects=False
        )
        if response.status != 200:
            raise OSError(f'Intel PCS returned HTTP {response.status}')
        # Only archive issuer chains and TCB metadata, never proxy cookies.
        headers = {
            k.lower(): v for k, v in response.headers.items() if k.lower() in names
        }
        return IntelPcsResponse(body=response.body, headers=headers)

    base = re.sub(r'/(?:sgx|tdx)/certification/v4$', '', url.rstrip('/'))
    sgx = f'{base}/sgx/certification/v4'
    tee = sgx if quote.is_sgx() else f'{base}/tdx/certification/v4'
    pck = None
    if quote.cert_chain_pem_bytes() is None:
        pck = await get(
            f'{sgx}/pckcert?{_pck_query(raw, quote)}',
            'sgx-pck-certificate-issuer-chain',
            'sgx-tcbm',
        )
        check_pck_tcb(raw, quote, pck)
        leaf = x509.load_pem_x509_certificate(pck.body)
        ca = 'platform' if 'Platform' in leaf.issuer.rfc4514_string() else 'processor'
        fmspc = parse_pck_extension_from_pem(pck.body).fmspc.hex()
    else:
        ca, fmspc = quote.ca(), quote.fmspc()

    async def root_crl() -> bytes:
        if base != INTEL_PCCS_API_URL:
            try:
                return (await get(f'{sgx}/rootcacrl')).body
            except (aiohttp.ClientError, OSError):
                if asyncio.get_running_loop().time() >= deadline:
                    raise
        return (await get(_ROOT_CRL)).body

    collateral = IntelTdxCollateral(
        pck_certificate=pck,
        pck_crl=await get(
            f'{sgx}/pckcrl?ca={ca}&encoding=der', 'sgx-pck-crl-issuer-chain'
        ),
        tcb_info=await get(
            f'{tee}/tcb?fmspc={fmspc.upper()}',
            'sgx-tcb-info-issuer-chain',
            'tcb-info-issuer-chain',
        ),
        qe_identity=await get(
            f'{tee}/qe/identity?update=standard', 'sgx-enclave-identity-issuer-chain'
        ),
        root_ca_crl=await root_crl(),
    )
    return collateral, decode_intel_collateral(collateral, raw, quote)
