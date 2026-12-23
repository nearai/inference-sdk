"""Run the shared dstack and SEV-SNP Wasm verifier."""

import json
from functools import cache
from importlib.resources import files

import wasmtime

from ..utils.errors import verification_failure


@cache
def _module() -> tuple[wasmtime.Engine, wasmtime.Module]:
    asset = files('nearai_inference_sdk').joinpath('wasm', 'snp-tdx-verifier.wasm')
    engine = wasmtime.Engine()
    return engine, wasmtime.Module(engine, asset.read_bytes())


def evaluate(request: dict) -> dict:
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
