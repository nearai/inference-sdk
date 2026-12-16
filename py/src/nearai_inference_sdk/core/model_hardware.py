"""Verify model CPU evidence from the dstack Attest envelope."""

import json
import time
from functools import cache
from importlib.resources import files

import httpx
import wasmtime

from ..types.attestation_model import ModelAttestation
from ..types.verification import (
    ModelAttestationPolicy,
    RuntimeMeasurements,
    TdxQuoteVerifier,
)
from ..utils.consts import AMD_KDS_API_URL
from ..utils.errors import verification_failure
from .dstack_attestation import (
    VerifiedDstackQuote,
    verify_dstack_deployment,
    verify_tdx_quote,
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


async def _fetch_snp_collateral(client: httpx.AsyncClient, path: str) -> str:
    try:
        response = await client.get(path)
        response.raise_for_status()
    except httpx.HTTPError as error:
        raise verification_failure(
            'quote.collateral_unavailable', retryable=True, cause=error
        ) from error
    return response.content.hex()


async def verify_model_hardware(
    model: ModelAttestation,
    policy: ModelAttestationPolicy | None,
    verifier: TdxQuoteVerifier | None,
):
    if model.dstack_attestation is None:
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

    attestation = model.dstack_attestation
    proof = _evaluate({'op': 'prepare', 'attestation': attestation})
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
        async with httpx.AsyncClient(base_url=AMD_KDS_API_URL, timeout=15) as client:
            crl = await _fetch_snp_collateral(client, proof['crl_path'])
            chain = (
                await _fetch_snp_collateral(client, proof['chain_path'])
                if proof['chain_path']
                else None
            )
            vcek = (
                await _fetch_snp_collateral(client, proof['vcek_path'])
                if proof['vcek_path']
                else None
            )
        claims = _evaluate(
            {
                'op': 'verify_snp_report',
                'attestation': attestation,
                'crl': crl,
                'vcek': vcek,
                'chain': chain,
                'now': int(time.time()),
            }
        )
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
