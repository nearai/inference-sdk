"""Shared dstack quote and deployment verification for model and Gateway evidence."""

from __future__ import annotations

from dataclasses import dataclass

from ..hardware.intel import create_default_intel_cpu_verifier
from ..types.attestation_common import (
    SUPPORTED_TCB_STATUSES,
    AttestationEventLog,
    AttestationEvidence,
    SigningIdentity,
    TcbStatus,
)
from ..types.verification import (
    AttestationPolicy,
    IntelCpuVerifier,
    MeasuredDeployment,
    TdxBootMeasurements,
    TdxQuoteVerificationResult,
)
from ..utils.common import maybe_await
from ..utils.errors import VerificationError, verification_failure
from .bindings import (
    require_report_data_length,
    verify_app_compose_binding,
    verify_report_data_claim,
    verify_signer,
)
from .event_log import verify_and_replay_rtmr3

DEFAULT_ACCEPTED_TCB_STATUSES: tuple[TcbStatus, ...] = (
    'UpToDate',
    'OutOfDate',
    'TDRelaunchAdvised',
)


@dataclass(frozen=True, kw_only=True)
class VerifiedDstackQuote:
    quote: TdxQuoteVerificationResult
    signer: SigningIdentity


async def verify_dstack_quote(
    *,
    attestation: AttestationEvidence,
    reported_quote_data: str | None,
    nonce: str,
    policy: AttestationPolicy | None,
    tdx_quote_verifier: IntelCpuVerifier | None,
) -> VerifiedDstackQuote:
    signer = verify_signer(attestation, nonce)

    quote = await verify_tdx_quote(attestation.intel_quote, policy, tdx_quote_verifier)
    verify_report_data_claim(reported_quote_data, quote.report_data)
    return VerifiedDstackQuote(quote=quote, signer=signer)


async def verify_tdx_quote(
    intel_quote: str,
    policy: AttestationPolicy | None,
    tdx_quote_verifier: IntelCpuVerifier | None,
) -> TdxQuoteVerificationResult:
    verifier = (
        create_default_intel_cpu_verifier()
        if tdx_quote_verifier is None
        else tdx_quote_verifier
    )
    try:
        quote: TdxQuoteVerificationResult = await maybe_await(verifier(intel_quote))
    except VerificationError:
        raise
    except Exception as error:
        raise verification_failure(
            'quote.verification_failed',
            {'reason': 'verifier_error'},
            cause=error,
        ) from error
    _validate_quote_result(quote)

    if quote.debug_enabled:
        raise verification_failure('policy.debug_enabled')

    require_tcb_status(quote.tcb_status, quote.advisory_ids, policy)
    require_report_data_length(quote.report_data)
    return quote


def require_tcb_status(
    status: TcbStatus, advisory_ids: tuple[str, ...], policy: AttestationPolicy | None
) -> None:
    accepted = _accepted_tcb_statuses(policy)
    if status not in accepted:
        raise verification_failure(
            'policy.tcb_status_not_allowed',
            {
                'actual': status,
                'accepted': list(accepted),
                'advisoryIds': list(advisory_ids),
            },
        )


def verify_dstack_deployment(
    app_compose: str, event_log: AttestationEventLog, quote: TdxQuoteVerificationResult
) -> MeasuredDeployment:
    measurements = verify_and_replay_rtmr3(event_log, quote.rt_mr3)
    verify_app_compose_binding(
        app_compose, quote.mr_config_id, measurements.compose_hash
    )
    return MeasuredDeployment(
        app_compose=app_compose, runtime_measurements=measurements
    )


def _accepted_tcb_statuses(policy: AttestationPolicy | None) -> tuple[TcbStatus, ...]:
    if policy is None or policy.accepted_tcb_statuses is None:
        return DEFAULT_ACCEPTED_TCB_STATUSES
    return policy.accepted_tcb_statuses


def _validate_quote_result(quote: TdxQuoteVerificationResult) -> None:
    if not isinstance(quote, TdxQuoteVerificationResult):
        raise verification_failure(
            'quote.invalid_result',
            {
                'path': 'quote',
                'expected': 'TdxQuoteVerificationResult',
                'actual': type(quote).__name__,
            },
        )
    if (
        not isinstance(quote.tcb_status, str)
        or quote.tcb_status not in SUPPORTED_TCB_STATUSES
    ):
        raise verification_failure(
            'quote.invalid_result',
            {
                'path': 'quote.tcb_status',
                'expected': 'supported TCB status',
                'actual': str(quote.tcb_status),
            },
        )
    for path, value in (
        ('quote.report_data', quote.report_data),
        ('quote.mr_config_id', quote.mr_config_id),
        ('quote.rt_mr3', quote.rt_mr3),
    ):
        if not isinstance(value, bytes):
            raise verification_failure(
                'quote.invalid_result',
                {'path': path, 'expected': 'bytes', 'actual': type(value).__name__},
            )
        if path != 'quote.report_data' and len(value) != 48:
            raise verification_failure(
                'quote.invalid_result',
                {'path': path, 'expected': '48 bytes', 'actual': f'{len(value)} bytes'},
            )
    boot = quote.boot_measurements
    if boot is not None and (
        not isinstance(boot, TdxBootMeasurements)
        or not all(
            isinstance(value, bytes)
            for value in (boot.mr_td, boot.rt_mr0, boot.rt_mr1, boot.rt_mr2)
        )
    ):
        raise verification_failure(
            'quote.invalid_result',
            {
                'path': 'quote.boot_measurements',
                'expected': 'TDX boot registers',
                'actual': 'invalid',
            },
        )
    if (
        not isinstance(quote.debug_enabled, bool)
        or not isinstance(quote.advisory_ids, (list, tuple))
        or not all(isinstance(advisory, str) for advisory in quote.advisory_ids)
    ):
        raise verification_failure(
            'quote.invalid_result',
            {'path': 'quote', 'expected': 'verified quote fields', 'actual': 'invalid'},
        )
