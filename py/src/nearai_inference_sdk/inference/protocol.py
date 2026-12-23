"""Prepare a new wire request per verified session and read only the final reply."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal

import httpx

from ..session.gateway import Session

type DecryptResponse = Callable[[httpx.Response], Awaitable[httpx.Response]]


@dataclass(frozen=True)
class Operation:
    model: str
    resource: Literal['completion', 'systemone']
    prepare: Callable[[Session], tuple[httpx.Request, DecryptResponse | None]]


@dataclass(frozen=True)
class Reply:
    response: httpx.Response
    session: Session
    request: httpx.Request
    decrypt_response: DecryptResponse | None
