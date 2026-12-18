"""The base package supports imports without optional cryptography modules."""

import subprocess
import sys


def test_wildcard_import_without_pq():
    probe = """
import sys
from nearai_inference_sdk import *
assert InferenceClient
assert 'nearai_inference_sdk.core.pq_request' not in sys.modules
assert 'nearai_inference_sdk.core.pq_gateway' not in sys.modules
"""
    subprocess.run([sys.executable, '-c', probe], check=True)
