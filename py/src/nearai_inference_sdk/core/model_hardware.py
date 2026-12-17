"""Verify model CPU evidence from the dstack Attest envelope."""

import json
import time
from functools import cache
from importlib.resources import files

import wasmtime

from ..types.attestation_model import ModelAttestation
from ..types.verification import (
    ModelAttestationPolicy,
    RuntimeMeasurements,
    TdxQuoteVerifier,
)
from ..utils.common import gather_cancel_on_error
from ..utils.errors import VerificationError, verification_failure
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


async def verify_model_hardware(
    model: ModelAttestation,
    policy: ModelAttestationPolicy | None,
    verifier: TdxQuoteVerifier | None,
    *,
    offline: bool = False,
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
        )

    if proof['kind'] == 'tdx':
        quote = await verify_tdx_quote(proof['quote'], policy, verifier)
        claims = {
            'kind': 'tdx',
            'report_data': quote.report_data.hex(),
            'rtmr3': quote.rt_mr3.hex(),
            'mr_config_id': quote.mr_config_id.hex(),
        }
        status, advisories = quote.tcb_status, tuple(quote.advisory_ids)
    else:
        if offline:
            raise verification_failure(
                'input.invalid',
                {'field': 'collateral.cpu', 'reason': 'invalid_collateral'},
            )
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
        crl, vcek, chain = await gather_cancel_on_error(
            fetch_snp_collateral(proof['crl_path']),
            fetch_snp_collateral(proof['vcek_path']),
            fetch_snp_collateral(proof['chain_path']),
        )
        try:
            claims = _evaluate(
                {
                    'op': 'verify_snp_report',
                    'attestation': attestation,
                    'crl': crl.value,
                    'vcek': vcek.value if vcek else None,
                    'chain': chain.value if chain else None,
                    'now': int(time.time()),
                }
            )
        except VerificationError as error:
            reason = (error.failure.details or {}).get('reason')
            if reason == 'AMD CRL outside validity period':
                evict_snp_crl(crl)
            raise
        cache_verified_snp_collateral(crl, vcek, chain)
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
    )
