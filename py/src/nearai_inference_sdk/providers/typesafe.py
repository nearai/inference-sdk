"""TypeSafe client for a single Gateway decision."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING

import httpx
import typesafe_sdk as typesafe
from pydantic import BaseModel

from ..inference.systemone import _capture
from ..transport.retry import validate_retries
from ..types.systemone import SystemOneDecision
from . import PLACEHOLDER_API_KEY
from .httpx2 import _create_httpx2_client

if TYPE_CHECKING:
    from ..inference.execute import Inference


async def create_decision(
    owner: Inference,
    state: typesafe.Content,
    questions: Mapping[str, typesafe.Question],
    *,
    model: str,
    response_model: type[BaseModel] | None,
    retry: typesafe.RetryPolicy | None = None,
    **options,
) -> BaseModel:
    policy = (
        retry
        if retry is not None
        else typesafe.RetryPolicy(max_retries=owner.max_retries)
    )
    validate_retries(policy.max_retries)
    select = owner.start_request()
    register: Callable[[], None] | None = None

    async def send(request: httpx.Request) -> httpx.Response:
        nonlocal register
        response, register = await _capture(
            owner,
            request,
            owner._request_headers(request.headers, provider=True),
            provider_target=select,
        )
        return response

    async with typesafe.AsyncTypeSafeClient(
        api_key=PLACEHOLDER_API_KEY,
        base_url=owner.base_url,
        model='',
        http_client=_create_httpx2_client(
            send, endpoint=httpx.URL(owner.base_url).join('systemone')
        ),
        compression=False,
        retry=policy,
    ) as client:
        decision = await client.system_one(
            state,
            questions,
            model=model,
            response_model=SystemOneDecision
            if response_model in (None, typesafe.SystemOneResponse)
            else response_model,
            **options,
        )
    # Reached only after the official SDK has also constructed the requested model.
    if register is not None:
        register()
    return decision
