"""AMD SEV-SNP verification with KDS or caller-supplied collateral."""

import time
from typing import NamedTuple

from ..types.collateral import AmdSnpCollateral, CpuCollateral
from ..types.verification import (
    AmdCpuVerifier,
    SnpReportEvidence,
    SnpReportVerificationResult,
)
from ..utils.common import gather_cancel_on_error, validate_verifier_url
from ..utils.consts import AMD_KDS_API_URL
from ..utils.errors import VerificationError, verification_failure
from .snp_collateral import fetch_snp_collateral
from .snp_tdx_verifier import evaluate
from .verified_cache import VerifiedCache


class AmdSnpCollateralParams(NamedTuple):
    crl_path: str
    vcek_path: str | None
    chain_path: str | None


def snp_collateral_paths(report: str, cert_chain: list[str]) -> AmdSnpCollateralParams:
    paths = evaluate(
        {'op': 'snp_collateral_paths', 'report': report, 'cert_chain': cert_chain}
    )
    return AmdSnpCollateralParams(**paths)


def _verify(
    report: str,
    cert_chain: list[str],
    crl: str,
    vcek: str | None,
    chain: str | None,
) -> SnpReportVerificationResult:
    claims = evaluate(
        {
            'op': 'verify_snp_report',
            'report': report,
            'cert_chain': cert_chain,
            'crl': crl,
            'vcek': vcek,
            'chain': chain,
            'now': int(time.time()),
        }
    )
    return SnpReportVerificationResult(
        report_data=bytes.fromhex(claims['report_data']),
        host_data=bytes.fromhex(claims['host_data']),
        measurement=bytes.fromhex(claims['measurement']),
    )


async def _load_snp_collateral(report, cert_chain, kds_url, cache):
    validate_verifier_url(kds_url, 'kds_url')
    paths = snp_collateral_paths(report, cert_chain)
    return await gather_cancel_on_error(
        *(fetch_snp_collateral(cache, path, kds_url) for path in paths)
    )


async def fetch_amd_collateral(
    report: str, cert_chain: list[str], kds_url: str
) -> CpuCollateral:
    crl, vcek, chain = await _load_snp_collateral(
        report, cert_chain, kds_url, VerifiedCache()
    )
    return CpuCollateral(
        kind='amd',
        collateral=AmdSnpCollateral(
            crl=crl.value,
            vcek=vcek.value if vcek else None,
            chain=chain.value if chain else None,
        ),
    )


def create_default_amd_cpu_verifier(kds_url: str = AMD_KDS_API_URL) -> AmdCpuVerifier:
    """Create the SEV-SNP verifier with a KDS-compatible collateral base URL."""

    cache = VerifiedCache[str, bytes]()

    async def verify(evidence: SnpReportEvidence) -> SnpReportVerificationResult:
        report = evidence.report.hex()
        cert_chain = [cert.hex() for cert in evidence.cert_chain]
        crl, vcek, chain = await _load_snp_collateral(
            report, cert_chain, kds_url, cache
        )
        try:
            result = _verify(
                report,
                cert_chain,
                crl.value.hex(),
                vcek.value.hex() if vcek else None,
                chain.value.hex() if chain else None,
            )
        except VerificationError as error:
            reason = (error.failure.details or {}).get('reason')
            if reason == 'AMD CRL outside validity period':
                cache.evict(crl)
            raise
        for entry in (crl, vcek, chain):
            if entry is not None:
                cache.remember(entry)
        return result

    return verify


def local_amd_cpu_verifier(cpu: CpuCollateral) -> AmdCpuVerifier:
    def verify(evidence: SnpReportEvidence) -> SnpReportVerificationResult:
        data = cpu.collateral
        detached = not evidence.cert_chain
        if (
            cpu.kind != 'amd'
            or not isinstance(data, AmdSnpCollateral)
            or not data.crl
            or (detached and (not data.vcek or not data.chain))
            or (not detached and (data.vcek is not None or data.chain is not None))
        ):
            raise verification_failure(
                'input.invalid',
                {'field': 'collateral.cpu', 'reason': 'invalid_collateral'},
            )
        return _verify(
            evidence.report.hex(),
            [cert.hex() for cert in evidence.cert_chain],
            data.crl.hex(),
            data.vcek.hex() if data.vcek else None,
            data.chain.hex() if data.chain else None,
        )

    return verify
