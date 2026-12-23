"""TypeSafe client for a single Gateway decision."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING

import httpx
import typesafe_sdk as typesafe
from pydantic import BaseModel

from ...inference.systemone import _capture
from ...transport.retry import validate_retries
from ...types.systemone import SystemOneDecision
from ...utils.errors import ApiError
from .httpx2 import _create_httpx2_client

if TYPE_CHECKING:
    from ...inference.execute import Inference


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
    max_retries = validate_retries(retry.max_retries) if retry is not None else None
    # Each call owns its pending receipt. The owner shares the verified connections.
    register: Callable[[], None] | None = None

    async def send(request: httpx.Request) -> httpx.Response:
        nonlocal register
        try:
            response, register = await _capture(
                owner,
                request,
                owner._request_headers(request.headers),
                max_retries=max_retries,
                validate_decision=True,
            )
        except ApiError as error:
            # Let TypeSafe classify only a rejected decision, never a failed preflight.
            details = error.failure.details or {}
            status = details.get('status')
            if (
                error.failure.code == 'api.http_status'
                and details.get('resource') == 'systemone'
                and isinstance(status, int)
            ):
                return httpx.Response(status, request=request)
            raise
        return response

    async with typesafe.AsyncTypeSafeClient(
        api_key='verified-transport',
        base_url=owner.base_url,
        model='',
        http_client=_create_httpx2_client(
            send, endpoint=httpx.URL(owner.base_url).join('systemone')
        ),
        compression=False,
        retry=typesafe.RetryPolicy(max_retries=0),
        timeout=120,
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
