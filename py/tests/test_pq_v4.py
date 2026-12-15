import json
from hashlib import sha512
from pathlib import Path

import httpx
import pytest

from nearai_inference_sdk import (
    pq_request,
    verify_pq_gateway_binding,
    verify_pq_model_binding,
)

CASES = Path(__file__).resolve().parents[2] / 'test-fixtures' / 'pq-v4.json'


@pytest.mark.parametrize('case', json.loads(CASES.read_text()))
def test_pq_model_binding(case):
    inputs = {
        'algorithm': case['algorithm'],
        'model': case['model'],
        'encryption': b'\x11' * 1216,
        'signing': b'\x22' * case['signing_size'],
        'nonce': b'\x33' * 32,
        'tls': b'\x44' * 32 if case['tls'] else None,
        'report_data': bytes.fromhex(case['report_data']),
    }
    assert verify_pq_model_binding(**inputs) == case['pin']
    for changed in (
        {'model': 'other'},
        {'algorithm': 'unknown'},
        {'nonce': bytes(32)},
        {'signing': inputs['signing'][1:]},
        {'encryption': bytes(1216)},
        {'tls': bytes(32)},
    ):
        with pytest.raises(ValueError):
            verify_pq_model_binding(**(inputs | changed))


@pytest.mark.asyncio
async def test_pq_rejects_an_unbound_quote_before_inference():
    case = json.loads(CASES.read_text())[0]
    signing = bytes(case['signing_size'])
    requests = []

    async def respond(request):
        assert request.url.params.get('include_tls_fingerprint') == 'true'
        requests.append(request.method)
        return httpx.Response(
            200,
            json={
                'signing_algo': case['algorithm'],
                'model_name': case['model'],
                'key_mode': 'ephemeral',
                'signing_address': sha512(signing).hexdigest(),
                'signing_public_key': signing.hex(),
                'encryption_public_key': bytes(1216).hex(),
            },
        )

    async def verify(_report):
        return bytes(64)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(respond), base_url='https://example.test'
    ) as client:
        with pytest.raises(ValueError, match='PQ model binding mismatch'):
            await pq_request(
                client,
                '/v1/embeddings',
                {'model': case['model']},
                algorithm=case['algorithm'],
                tls=bytes(32),
                verify_quote=verify,
            )

    assert requests == ['GET']


@pytest.mark.parametrize(
    'case', json.loads(CASES.with_name('pq-gateway.json').read_text())
)
def test_gateway_receipt(case):
    inputs = {
        'algorithm': case['algorithm'],
        'report': case['report'],
        'nonce': bytes.fromhex(case['nonce']),
        'report_data': bytes.fromhex(case['report_data']),
        'tls': bytes.fromhex(case['tls']) if case['tls'] else None,
    }
    key = verify_pq_gateway_binding(**inputs)
    with pytest.raises(ValueError):
        verify_pq_gateway_binding(**(inputs | {'report_data': bytes(64)}))
    receipt = case['receipt']
    key.verify_receipt('id', b'\1', b'\2', receipt)
    with pytest.raises(ValueError):
        key.verify_receipt('id', b'\1', b'\3', receipt)
    with pytest.raises(ValueError):
        key.verify_receipt(
            'id', b'\1', b'\2', receipt | {'signature_kind': 'provider_tee'}
        )
