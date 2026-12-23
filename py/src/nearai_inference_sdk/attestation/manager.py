"""Authenticate Compose Manager actions without claiming successful execution."""

import json
from copy import deepcopy

from ..types.compose_manager import (
    ComposeManagerAttestation,
    VerifiedComposeManagerAttestation,
)
from ..types.verification import (
    AttestationPolicy,
    IntelCpuVerifier,
    RuntimeMeasurements,
    TdxBootMeasurements,
)
from ..utils.common import require_byte_length, sha256, trim_hex_prefix
from ..utils.errors import verification_failure
from .bindings import (
    verify_quote_report_data_nonce,
    verify_report_data_claim,
    verify_reported_nonce,
)
from .dstack import verify_dstack_deployment, verify_tdx_quote


async def verify_compose_manager_attestation(
    attestation: ComposeManagerAttestation,
    app_compose: str,
    nonce: str,
    policy: AttestationPolicy | None = None,
    tdx_quote_verifier: IntelCpuVerifier | None = None,
    *,
    model_boot: TdxBootMeasurements | None,
    model_measurements: RuntimeMeasurements,
) -> VerifiedComposeManagerAttestation:
    verify_reported_nonce(attestation.nonce, nonce, 'composeManagerAttestation')
    quote = await verify_tdx_quote(attestation.intel_quote, policy, tdx_quote_verifier)
    verify_report_data_claim(attestation.reported_quote_data, quote.report_data)
    verify_quote_report_data_nonce(quote.report_data, nonce)
    actions_json = json.dumps(
        attestation.actions, sort_keys=True, separators=(',', ':'), ensure_ascii=False
    )
    actions_hash = sha256(actions_json.encode('utf-8'))
    reported_hash = require_byte_length(
        attestation.actions_hash, 32, 'compose_manager_attestation.actions_hash'
    )
    if actions_hash != reported_hash or quote.report_data[:32] != actions_hash:
        raise verification_failure('binding.compose_manager_actions_mismatch')
    deployment = verify_dstack_deployment(app_compose, attestation.event_log, quote)
    measurements = deployment.runtime_measurements
    if model_measurements.snp_launch_measurement is None and (
        not _same_boot_registers(model_boot, quote.boot_measurements)
        or _boot_identity(model_measurements) != _boot_identity(measurements)
    ):
        raise verification_failure('binding.compose_manager_boot_mismatch')
    return VerifiedComposeManagerAttestation(
        actions=deepcopy(attestation.actions),
        tcb_status=quote.tcb_status,
        advisory_ids=tuple(quote.advisory_ids),
        runtime_measurements=measurements,
    )


def _same_boot_registers(
    model: TdxBootMeasurements | None, manager: TdxBootMeasurements | None
) -> bool:
    if model is None or manager is None:
        return model is manager
    return model == manager and all(
        len(register) == 48
        for register in (model.mr_td, model.rt_mr0, model.rt_mr1, model.rt_mr2)
    )


def _boot_identity(measurements: RuntimeMeasurements) -> tuple[bytes | None, ...]:
    return tuple(
        bytes.fromhex(trim_hex_prefix(value)) if value is not None else None
        for value in (
            measurements.app_id,
            measurements.mr_kms,
            measurements.os_image_hash,
        )
    )
