import json
from pathlib import Path

import pytest

from nearai_inference_sdk import verify_pq_model_binding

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
