"""Small helpers shared by verification modules."""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import re
import secrets
from collections.abc import Awaitable, Coroutine
from typing import Any
from urllib.parse import urlsplit

from .errors import verification_failure


def validate_verifier_url(url: str, field: str, *, allow_query: bool = False) -> None:
    try:
        parsed = urlsplit(url)
        _ = parsed.port
    except ValueError:
        parsed = None
    if (
        parsed is None
        or parsed.scheme not in ('http', 'https')
        or not parsed.hostname
        or parsed.username is not None
        or re.search(r'[\s\\\x00-\x1f\x7f]', url)
    ):
        raise verification_failure(
            'input.invalid', {'field': field, 'reason': 'invalid_url'}
        )
    if '#' in url or (not allow_query and '?' in url):
        raise verification_failure(
            'input.invalid',
            {
                'field': field,
                'reason': 'invalid_url',
                'expected': (
                    'a URL without a fragment'
                    if allow_query
                    else 'a URL without a query or fragment'
                ),
            },
        )


def hex_to_bytes(value: str, field: str = 'hex') -> bytes:
    normalized = trim_hex_prefix(value)
    if (
        not normalized
        or len(normalized) % 2 != 0
        or re.fullmatch(r'[0-9a-fA-F]+', normalized) is None
    ):
        raise verification_failure(
            'input.invalid', {'field': field, 'reason': 'invalid_hex'}
        )
    return bytes.fromhex(normalized)


def trim_hex_prefix(value: str) -> str:
    if value.startswith(('0x', '0X')):
        return value[2:]
    return value


def require_byte_length(value: str, length: int, field: str) -> bytes:
    raw = hex_to_bytes(value, field)
    if len(raw) != length:
        raise verification_failure(
            'input.invalid',
            {
                'field': field,
                'reason': 'wrong_length',
                'expectedBytes': length,
                'actualBytes': len(raw),
            },
        )
    return raw


def generate_nonce() -> str:
    return secrets.token_hex(32)


def sha256(value: bytes) -> bytes:
    return hashlib.sha256(value).digest()


def sha384(value: bytes) -> bytes:
    return hashlib.sha384(value).digest()


async def maybe_await[T](value: T | Awaitable[T]) -> T:
    if inspect.isawaitable(value):
        return await value
    return value


async def gather_cancel_on_error[T](*coroutines: Coroutine[Any, Any, T]) -> list[T]:
    """Run in parallel, cancelling and awaiting siblings on failure or cancellation."""

    tasks = [asyncio.create_task(item) for item in coroutines]
    try:
        return await asyncio.gather(*tasks)
    except BaseException:
        for task in tasks:
            # gather may already have propagated caller cancellation. A second
            # cancel would interrupt asynchronous cleanup in the task's finally.
            if not task.cancelling():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        raise
