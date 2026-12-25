"""Prepare a new wire request per attempt and read only the final reply."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal

import httpx

from ..encryption.model_key import RoutingKey
from ..types.e2ee import PreparedE2eeRequest
from .plan import InferencePlan


@dataclass(frozen=True)
class Exchange:
    id: str
    request_body: bytes
    response_body: asyncio.Future[bytes]
    endpoint_path: str | None = None
    request_nonce: bytes | None = None


@dataclass(frozen=True)
class Target:
    http_client: httpx.AsyncClient
    model_key: RoutingKey | None
    record: Callable[[Exchange], None] | None = None
    retire_key: Callable[[], None] | None = None


type SelectTarget = Callable[[str, InferencePlan], Awaitable[Target]]
type StartRequest = Callable[[], SelectTarget]


@dataclass(frozen=True)
class Operation:
    model: str
    resource: Literal['completion', 'systemone']
    prepare: Callable[[Target], tuple[httpx.Request, PreparedE2eeRequest | None]]
    plan: InferencePlan
    stream: bool | None = None


@dataclass(frozen=True)
class Reply:
    response: httpx.Response
    target: Target
    request: httpx.Request
    encrypted: PreparedE2eeRequest | None
    replay: bool = True
