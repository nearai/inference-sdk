"""Configuration shared by the examples."""

import os


def required(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise ValueError(f'{name} is required')
    return value
