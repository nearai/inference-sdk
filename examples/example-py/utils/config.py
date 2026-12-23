"""Configuration shared by the Gateway examples."""

import os

from nearai_inference_sdk import SigningAlgo


def required(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise ValueError(f'{name} is required')
    return value


def signing_algorithm() -> SigningAlgo:
    value = os.environ.get('NEARAI_SIGNING_ALGO') or 'ed25519'
    if value not in ('ed25519', 'ecdsa'):
        raise ValueError('NEARAI_SIGNING_ALGO must be ed25519 or ecdsa')
    return value
