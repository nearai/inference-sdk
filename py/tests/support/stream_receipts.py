import json

import pytest

from .paths import SHARED_FIXTURES


def stream_receipt_cases(endpoint, *, names=None):
    cases = json.loads((SHARED_FIXTURES / 'stream-receipts.json').read_text())
    return [
        pytest.param(c['ending'].encode(), c['error'], id=c['name'])
        for c in cases[endpoint]
        if names is None or c['name'] in names
    ]
