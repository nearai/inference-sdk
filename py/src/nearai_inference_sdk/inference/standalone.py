"""A one-shot provider call borrows the supplied transport and uses a fixed key."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

import httpx

from ..providers.resources import ProviderResources, call_provider
from ..response.receipt import _Capture
from .execute import Inference
from .options import InferenceOptions, StandaloneOptions, standalone_options
from .plan import InferencePlan
from .protocol import Exchange, SelectTarget, Target


def standalone_target(
    options: StandaloneOptions, transport: httpx.AsyncClient
) -> SelectTarget:
    receipt = options.receipt

    async def select(_model: str, plan: InferencePlan) -> Target:
        key = options.model_key if plan.pin_model_key else None

        def record(exchange: Exchange) -> None:
            assert receipt is not None
            receipt._id = exchange.id
            receipt._record = _Capture(
                request_body=exchange.request_body,
                response_body=exchange.response_body,
                model_key=key,
                signing_algo=options.signing_algo,
                endpoint_path=exchange.endpoint_path,
                request_nonce=exchange.request_nonce,
                ephemeral=options.model_key_mode == 'ephemeral',
                requires_gateway_signature=plan.requires_gateway_signature,
            )
            exchange.response_body.add_done_callback(receipt._on_body_done)

        return Target(transport, key, record if receipt is not None else None)

    return select


async def standalone[T](
    options: InferenceOptions | None, call: Callable[[ProviderResources], Awaitable[T]]
) -> T:
    settings = standalone_options(options)
    if settings.receipt is not None:
        settings.receipt._claim()
    transport = settings.http_client or httpx.AsyncClient(timeout=None)
    select = standalone_target(settings, transport)
    return await call_provider(
        Inference(settings, lambda: select),
        call,
        owned_transport=transport if settings.http_client is None else None,
    )
