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
from .dstack_wasm import evaluate
from .snp_collateral import (
    cache_verified_snp_collateral,
    evict_snp_crl,
    fetch_snp_collateral,
)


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


def create_default_amd_cpu_verifier(kds_url: str = AMD_KDS_API_URL) -> AmdCpuVerifier:
    """Create the SEV-SNP verifier with a KDS-compatible collateral base URL."""

    async def verify(evidence: SnpReportEvidence) -> SnpReportVerificationResult:
        validate_verifier_url(kds_url, 'kds_url')
        report = evidence.report.hex()
        cert_chain = [cert.hex() for cert in evidence.cert_chain]
        paths = snp_collateral_paths(report, cert_chain)
        crl, vcek, chain = await gather_cancel_on_error(
            fetch_snp_collateral(paths.crl_path, kds_url),
            fetch_snp_collateral(paths.vcek_path, kds_url),
            fetch_snp_collateral(paths.chain_path, kds_url),
        )
        try:
            result = _verify(
                report,
                cert_chain,
                crl.value,
                vcek.value if vcek else None,
                chain.value if chain else None,
            )
        except VerificationError as error:
            reason = (error.failure.details or {}).get('reason')
            if reason == 'AMD CRL outside validity period':
                evict_snp_crl(crl)
            raise
        cache_verified_snp_collateral(crl, vcek, chain)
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
