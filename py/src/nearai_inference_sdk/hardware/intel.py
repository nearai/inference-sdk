"""Default Intel DCAP quote adapter."""

from __future__ import annotations

import hashlib
import json
from typing import NamedTuple, cast

from dcap_qvl import Quote, QuoteCollateralV3, verify

from ..types.attestation_common import SUPPORTED_TCB_STATUSES, TcbStatus
from ..types.collateral import CpuCollateral, IntelTdxCollateral
from ..types.verification import (
    IntelCpuVerifier,
    TdxBootMeasurements,
    TdxQuoteVerificationResult,
)
from ..utils.common import hex_to_bytes, validate_verifier_url
from ..utils.consts import INTEL_PCCS_API_URL
from ..utils.errors import VerificationError, verification_failure
from .intel_collateral import decode_intel_collateral
from .intel_pcs import download_intel_collateral
from .verified_cache import VerifiedCache

type _CollateralKey = tuple[int, bool, bytes]


class IntelCollateralParams(NamedTuple):
    fmspc: str
    ca: str


def parse_intel_collateral_params(encoded: str) -> IntelCollateralParams:
    """Read PCS lookup parameters from the embedded PCK chain without verifying the quote."""
    quote = Quote.parse(hex_to_bytes(encoded, 'attestation.intel_quote'))
    return IntelCollateralParams(quote.fmspc().lower(), quote.ca())


def create_default_intel_cpu_verifier(
    pccs_url: str = INTEL_PCCS_API_URL,
) -> IntelCpuVerifier:
    """Create the Intel DCAP verifier with a PCCS-compatible collateral URL."""

    cache = VerifiedCache[_CollateralKey, QuoteCollateralV3]()

    async def verify_quote(quote: str) -> TdxQuoteVerificationResult:
        validate_verifier_url(pccs_url, 'pccs_url')
        return await verify_dcap_quote(quote, pccs_url, cache)

    return verify_quote


async def verify_dcap_quote(
    quote: str, pccs_url: str, cache: VerifiedCache[_CollateralKey, QuoteCollateralV3]
) -> TdxQuoteVerificationResult:
    """Verify a TDX quote and expose the facts used by the SDK core."""

    quote_bytes, parsed = _parse_quote(quote)
    try:
        # DCAP includes the PCK chain. Without one, scope the lookup to this quote.
        chain = parsed.cert_chain_pem_bytes()
        key = (
            parsed.header.tee_type,
            chain is not None,
            hashlib.sha256(chain if chain is not None else quote_bytes).digest(),
        )

        async def load() -> QuoteCollateralV3:
            _, decoded = await download_intel_collateral(pccs_url, quote_bytes, parsed)
            return decoded

        collateral = await cache.get(key, load)
    except Exception as error:
        raise verification_failure(
            'quote.collateral_unavailable', retryable=True, cause=error
        ) from error

    try:
        result = _verify_with_collateral(quote_bytes, collateral.value)
    except VerificationError as error:
        if 'expired' in str(error.cause).lower():
            cache.evict(collateral)
        raise
    cache.remember(collateral)
    return result


async def fetch_intel_collateral(quote: str, pccs_url: str) -> CpuCollateral:
    validate_verifier_url(pccs_url, 'pccs_url')
    quote_bytes, parsed = _parse_quote(quote)
    try:
        raw, _ = await download_intel_collateral(pccs_url, quote_bytes, parsed)
    except Exception as error:
        raise verification_failure(
            'quote.collateral_unavailable', retryable=True, cause=error
        ) from error
    return CpuCollateral(collateral=raw)


def _parse_quote(quote: str) -> tuple[bytes, Quote]:
    try:
        quote_bytes = hex_to_bytes(quote, 'attestation.intel_quote')
    except VerificationError as error:
        raise verification_failure(
            'quote.verification_failed',
            {'reason': 'invalid_encoding'},
            cause=error,
        ) from error

    try:
        return quote_bytes, Quote.parse(quote_bytes)
    except Exception as error:
        raise verification_failure(
            'quote.verification_failed',
            {'reason': 'invalid_quote'},
            cause=error,
        ) from error


def local_quote_verifier(cpu: CpuCollateral) -> IntelCpuVerifier:
    def verify_quote(quote: str) -> TdxQuoteVerificationResult:
        if cpu.kind != 'intel' or not isinstance(cpu.collateral, IntelTdxCollateral):
            raise verification_failure(
                'input.invalid',
                {'field': 'collateral.cpu', 'reason': 'invalid_collateral'},
            )
        quote_bytes, parsed = _parse_quote(quote)
        try:
            collateral = decode_intel_collateral(cpu.collateral, quote_bytes, parsed)
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise verification_failure(
                'input.invalid',
                {'field': 'collateral.cpu.collateral', 'reason': 'invalid_collateral'},
                cause=error,
            ) from error
        return _verify_with_collateral(quote_bytes, collateral)

    return verify_quote


def _verify_with_collateral(
    quote_bytes: bytes,
    collateral: QuoteCollateralV3,
) -> TdxQuoteVerificationResult:
    try:
        verified = verify(quote_bytes, collateral, _unix_time())
    except Exception as error:
        raise verification_failure(
            'quote.verification_failed',
            {'reason': 'verifier_error'},
            cause=error,
        ) from error

    try:
        raw = json.loads(verified.to_json())
        td10 = _td10_base(raw['report'])
        report_data = _decode_quote_bytes(td10['report_data'], 'report_data')
        mr_config_id = _decode_quote_bytes(td10['mr_config_id'], 'mr_config_id')
        rt_mr3 = _decode_quote_bytes(td10['rt_mr3'], 'rt_mr3')
        boot_measurements = TdxBootMeasurements(
            mr_td=_decode_quote_bytes(td10['mr_td'], 'mr_td'),
            rt_mr0=_decode_quote_bytes(td10['rt_mr0'], 'rt_mr0'),
            rt_mr1=_decode_quote_bytes(td10['rt_mr1'], 'rt_mr1'),
            rt_mr2=_decode_quote_bytes(td10['rt_mr2'], 'rt_mr2'),
        )
        attributes = _decode_quote_bytes(td10['td_attributes'], 'td_attributes')
        status = verified.status
        advisory_ids = tuple(verified.advisory_ids)
    except KeyError as error:
        if error.args == ('TD10',):
            raise verification_failure(
                'quote.unsupported_report_type',
                {'expected': 'TD10'},
                cause=error,
            ) from error
        raise _invalid_quote_result(error) from error
    except (TypeError, ValueError) as error:
        raise _invalid_quote_result(error) from error

    if not isinstance(status, str) or status not in SUPPORTED_TCB_STATUSES:
        raise _invalid_quote_result()
    if not all(isinstance(advisory, str) for advisory in advisory_ids):
        raise _invalid_quote_result()
    if not attributes:
        raise _invalid_quote_result()

    return TdxQuoteVerificationResult(
        tcb_status=cast(TcbStatus, status),
        advisory_ids=advisory_ids,
        debug_enabled=(attributes[0] & 0x01) != 0,
        report_data=report_data,
        mr_config_id=mr_config_id,
        rt_mr3=rt_mr3,
        boot_measurements=boot_measurements,
    )


def _decode_quote_bytes(value: object, path: str) -> bytes:
    """Decode dcap-qvl's JSON byte encoding across supported package releases."""

    if isinstance(value, str):
        try:
            return hex_to_bytes(value, path)
        except VerificationError as error:
            raise ValueError(f'{path} is not hexadecimal text') from error
    if isinstance(value, list) and all(
        isinstance(item, int) and not isinstance(item, bool) and 0 <= item <= 255
        for item in value
    ):
        return bytes(value)
    raise ValueError(f'{path} is not a byte sequence')


def _td10_base(report: object) -> dict[str, object]:
    """Return shared TD1.0 measurements from a verified TDX report."""

    if not isinstance(report, dict):
        raise TypeError('report is not an object')
    if 'TD10' in report:
        td10 = report['TD10']
        if isinstance(td10, dict):
            return td10
        raise TypeError('TD10 is not an object')
    if 'TD15Ex' in report:
        td15 = report['TD15Ex']['base']
    elif 'TD15' in report:
        td15 = report['TD15']
    else:
        raise KeyError('TD10')
    if not isinstance(td15, dict):
        raise TypeError('TD15 is not an object')
    base = td15.get('base')
    if not isinstance(base, dict):
        raise TypeError('TD15.base is not an object')
    return base


def _invalid_quote_result(cause: BaseException | None = None) -> VerificationError:
    return verification_failure(
        'quote.invalid_result',
        {
            'path': 'dcap_result',
            'expected': 'verified TDX quote',
            'actual': 'unreadable',
        },
        cause=cause,
    )


def _unix_time() -> int:
    import time

    return int(time.time())
