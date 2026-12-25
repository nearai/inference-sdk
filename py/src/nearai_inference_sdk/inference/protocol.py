"""Prepare a new wire request per attempt and read only the final reply."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal

import httpx

from ..session.gateway import Session
from .options import StandaloneOptions

type DecryptResponse = Callable[[httpx.Response], Awaitable[httpx.Response]]


class StandaloneRoute:
    """A single route supplied by the caller, fixed across retries."""

    def __init__(self, options: StandaloneOptions):
        self.options = options
        self.model_key = options.model_key
        self.ephemeral = options.model_key_mode == 'ephemeral'
        self.http_client = (
            options.http_client
            if options.http_client is not None
            else httpx.AsyncClient(timeout=None)
        )

    async def aclose(self) -> None:
        if self.options.http_client is None:
            await self.http_client.aclose()


type Route = StandaloneRoute | Session


@dataclass(frozen=True)
class Operation:
    model: str
    resource: Literal['completion', 'systemone']
    prepare: Callable[[Route], tuple[httpx.Request, DecryptResponse | None]]
    pin_model_key: bool = True
    stream: bool | None = None


@dataclass(frozen=True)
class Reply:
    response: httpx.Response
    route: Route
    request: httpx.Request
    decrypt_response: DecryptResponse | None
