"""Verify model CPU evidence from the dstack Attest envelope."""

from ..hardware.amd import create_default_amd_cpu_verifier
from ..hardware.snp_tdx_verifier import evaluate
from ..types.attestation_model import ModelAttestation
from ..types.verification import (
    AmdCpuVerifier,
    CpuVerifiers,
    ModelAttestationPolicy,
    RuntimeMeasurements,
    SnpReportEvidence,
    SnpReportVerificationResult,
)
from ..utils.common import maybe_await
from ..utils.errors import VerificationError, verification_failure
from .dstack import require_tcb_status, verify_dstack_deployment, verify_tdx_quote


def _prepare(attestation: str | None) -> dict | None:
    if attestation is None:
        return None
    return evaluate({'op': 'prepare', 'attestation': attestation})


async def _verify_snp_report(
    proof: dict, verifier: AmdCpuVerifier | None
) -> SnpReportVerificationResult:
    evidence = SnpReportEvidence(
        report=bytes.fromhex(proof['report']),
        cert_chain=[bytes.fromhex(cert) for cert in proof['cert_chain']],
    )
    if verifier is None:
        verifier = create_default_amd_cpu_verifier()
    try:
        result = await maybe_await(verifier(evidence))
    except VerificationError:
        raise
    except Exception as error:
        raise verification_failure(
            'quote.verification_failed', {'reason': 'verifier_error'}, cause=error
        ) from error
    if not isinstance(result, SnpReportVerificationResult):
        raise verification_failure(
            'quote.invalid_result',
            {
                'path': 'quote',
                'expected': 'SnpReportVerificationResult',
                'actual': type(result).__name__,
            },
        )
    for name, value, length in (
        ('report_data', result.report_data, 64),
        ('host_data', result.host_data, 32),
        ('measurement', result.measurement, 48),
    ):
        if not isinstance(value, bytes) or len(value) != length:
            raise verification_failure(
                'quote.invalid_result',
                {
                    'path': f'quote.{name}',
                    'expected': f'{length} bytes',
                    'actual': f'{len(value)} bytes'
                    if isinstance(value, bytes)
                    else type(value).__name__,
                },
            )
    return result


async def verify_model_hardware(
    model: ModelAttestation,
    policy: ModelAttestationPolicy | None,
    cpu: CpuVerifiers,
):
    attestation = model.dstack_attestation
    proof = _prepare(attestation)
    if proof is None:
        quote = await verify_tdx_quote(model.intel_quote, policy, cpu.intel)
        deployment = verify_dstack_deployment(model.app_compose, model.event_log, quote)
        return (
            quote.report_data,
            quote.tcb_status,
            tuple(quote.advisory_ids),
            deployment.runtime_measurements,
            quote.boot_measurements,
        )

    boot = None
    if proof['kind'] == 'tdx':
        quote = await verify_tdx_quote(proof['quote'], policy, cpu.intel)
        claims = {
            'kind': 'tdx',
            'report_data': quote.report_data.hex(),
            'rtmr3': quote.rt_mr3.hex(),
            'mr_config_id': quote.mr_config_id.hex(),
        }
        boot = quote.boot_measurements
        status, advisories = quote.tcb_status, tuple(quote.advisory_ids)
    else:
        status, advisories = 'UpToDate', ()
        require_tcb_status(status, advisories, policy)
        snp = await _verify_snp_report(proof, cpu.amd)
        claims = {
            'kind': 'sev-snp',
            'report_data': snp.report_data.hex(),
            'host_data': snp.host_data.hex(),
            'measurement': snp.measurement.hex(),
        }
    measured = evaluate(
        {
            'op': 'verify_deployment',
            'attestation': attestation,
            'app_compose': model.app_compose,
            'claims': claims,
        }
    )
    return (
        bytes.fromhex(claims['report_data']),
        status,
        advisories,
        RuntimeMeasurements(**measured),
        boot,
    )
