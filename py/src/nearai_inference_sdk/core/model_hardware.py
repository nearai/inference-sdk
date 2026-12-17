"""Verify model CPU evidence from the dstack Attest envelope."""

import json
import time
from functools import cache
from importlib.resources import files
from typing import NamedTuple

import wasmtime

from ..types.attestation_model import ModelAttestation
from ..types.collateral import AmdSnpCollateral, CpuCollateral
from ..types.verification import (
    ModelAttestationPolicy,
    RuntimeMeasurements,
    TdxQuoteVerifier,
)
from ..utils.common import gather_cancel_on_error
from ..utils.errors import VerificationError, verification_failure
from ..utils.intel import IntelCollateralParams, parse_intel_collateral_params
from .dstack_attestation import (
    VerifiedDstackQuote,
    verify_dstack_deployment,
    verify_tdx_quote,
)
from .snp_collateral import (
    cache_verified_snp_collateral,
    evict_snp_crl,
    fetch_snp_collateral,
)


@cache
def _module() -> tuple[wasmtime.Engine, wasmtime.Module]:
    asset = files('nearai_inference_sdk').joinpath('wasm', 'snp-tdx-verifier.wasm')
    engine = wasmtime.Engine()
    return engine, wasmtime.Module(engine, asset.read_bytes())


def _evaluate(request: dict) -> dict:
    engine, module = _module()
    with wasmtime.Store(engine) as store:
        exports = wasmtime.Instance(store, module, []).exports(store)
        memory = exports['memory']
        data = json.dumps(request).encode()
        offset = exports['alloc'](store, len(data))
        memory.write(store, data, offset)
        packed = exports['run'](store, offset, len(data))
        start, size = packed >> 32, packed & 0xFFFFFFFF
        result = json.loads(memory.read(store, start, start + size))
    if check := result.get('check'):
        details = (
            {'source': 'dstackAttestation'}
            if check['code'] == 'binding.report_data_mismatch'
            else {'reason': check['reason']}
        )
        raise verification_failure(check['code'], details)
    if 'error' in result:
        raise verification_failure(
            'quote.verification_failed', {'reason': result['error']}
        )
    return result['result']


def _prepare(attestation: str | None) -> dict | None:
    if attestation is None:
        return None
    return _evaluate({'op': 'prepare', 'attestation': attestation})


class AmdSnpCollateralParams(NamedTuple):
    crl_path: str
    vcek_path: str | None
    chain_path: str | None


class ModelCollateralParams(NamedTuple):
    cpu: IntelCollateralParams | AmdSnpCollateralParams
    compose_manager: IntelCollateralParams | None


def parse_model_cpu_collateral_params(
    model: ModelAttestation,
) -> IntelCollateralParams | AmdSnpCollateralParams:
    """Read the model CPU lookup parameters without parsing the manager quote."""
    proof = _prepare(model.dstack_attestation)
    if proof is not None and proof['kind'] == 'sev-snp':
        return AmdSnpCollateralParams(
            proof['crl_path'], proof['vcek_path'], proof['chain_path']
        )
    return parse_intel_collateral_params(
        model.intel_quote if proof is None else proof['quote']
    )


def parse_model_collateral_params(model: ModelAttestation) -> ModelCollateralParams:
    """Read unverified CPU and manager lookup parameters without fetching collateral."""
    cpu = parse_model_cpu_collateral_params(model)
    manager = model.compose_manager_attestation
    return ModelCollateralParams(
        cpu,
        parse_intel_collateral_params(manager.intel_quote)
        if manager is not None
        else None,
    )


def model_intel_quote(model: ModelAttestation) -> str:
    """Read the unverified TDX quote for Intel collateral lookup."""
    proof = _prepare(model.dstack_attestation)
    if proof is None:
        return model.intel_quote
    if proof['kind'] != 'tdx':
        raise verification_failure(
            'input.invalid', {'field': 'collateral.cpu', 'reason': 'invalid_collateral'}
        )
    return proof['quote']


async def _verify_snp_report(
    attestation: str, proof: dict, cpu: CpuCollateral | None
) -> dict:
    def verify(crl, vcek, chain):
        return _evaluate(
            {
                'op': 'verify_snp_report',
                'attestation': attestation,
                'crl': crl,
                'vcek': vcek,
                'chain': chain,
                'now': int(time.time()),
            }
        )

    if cpu is not None:
        data = cpu.collateral
        detached = proof['vcek_path'] is not None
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
        return verify(
            data.crl.hex(),
            data.vcek.hex() if data.vcek else None,
            data.chain.hex() if data.chain else None,
        )

    crl, vcek, chain = await gather_cancel_on_error(
        fetch_snp_collateral(proof['crl_path']),
        fetch_snp_collateral(proof['vcek_path']),
        fetch_snp_collateral(proof['chain_path']),
    )
    try:
        claims = verify(
            crl.value, vcek.value if vcek else None, chain.value if chain else None
        )
    except VerificationError as error:
        reason = (error.failure.details or {}).get('reason')
        if reason == 'AMD CRL outside validity period':
            evict_snp_crl(crl)
        raise
    cache_verified_snp_collateral(crl, vcek, chain)
    return claims


async def verify_model_hardware(
    model: ModelAttestation,
    policy: ModelAttestationPolicy | None,
    verifier: TdxQuoteVerifier | None,
    *,
    cpu: CpuCollateral | None = None,
):
    attestation = model.dstack_attestation
    proof = _prepare(attestation)
    if proof is None:
        quote = await verify_tdx_quote(model.intel_quote, policy, verifier)
        deployment = await verify_dstack_deployment(
            VerifiedDstackQuote(attestation=model, quote=quote, signer=model.signer)
        )
        return (
            quote.report_data,
            quote.tcb_status,
            tuple(quote.advisory_ids),
            deployment.runtime_measurements,
            quote.boot_measurements,
        )

    boot = None
    if proof['kind'] == 'tdx':
        quote = await verify_tdx_quote(proof['quote'], policy, verifier)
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
        if (
            policy is not None
            and policy.accepted_tcb_statuses is not None
            and status not in policy.accepted_tcb_statuses
        ):
            raise verification_failure(
                'policy.tcb_status_not_allowed',
                {'actual': status, 'accepted': list(policy.accepted_tcb_statuses)},
            )
        claims = await _verify_snp_report(attestation, proof, cpu)
    measured = _evaluate(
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
