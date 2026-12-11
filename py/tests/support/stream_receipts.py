import json

import pytest

from .paths import SHARED_FIXTURES


def stream_receipt_cases(endpoint):
    cases = json.loads((SHARED_FIXTURES / 'stream-receipts.json').read_text())
    return [
        pytest.param(c['ending'].encode(), c['valid'], id=c['name'])
        for c in cases[endpoint]
    ]
