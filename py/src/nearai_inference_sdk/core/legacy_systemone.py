"""Non-streaming decisions: one inference attempt, independently retryable receipt."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import TYPE_CHECKING, cast

import httpx
from typing_extensions import deprecated

from ..types.cloud_api import NO_ALIASING_HEADER
from ..types.legacy_systemone import (
    SystemOneRequest,
    SystemOneResponse,
    SystemOneResult,
)
from .e2ee_request import remove_e2ee_headers
from .systemone import (
    _capture,
    _invalid_input,
    _invalid_response,
    _parse_system_one_response,
    _set_json_body_headers,
)

if TYPE_CHECKING:
    from .inference_client import InferenceClient


@deprecated('Use client.system_one() instead.', category=None)
class InferenceSystemOne:
    def __init__(self, client: InferenceClient) -> None:
        self._client = client

    @deprecated('Use client.system_one() instead.')
    async def create(
        self, request: SystemOneRequest, *, headers: Mapping[str, str] | None = None
    ) -> SystemOneResult:
        """Send once; pass result.decision_id to client.verify_response()."""

        client = self._client
        if client._e2ee or client._ohttp:
            raise _invalid_input('System One requires e2ee=False and ohttp=False')
        if 'stream' in request:
            raise _invalid_input('System One does not support streaming')
        try:
            request_body = json.dumps(request, allow_nan=False).encode()
        except (ValueError, TypeError):
            raise _invalid_input('a JSON-serializable System One request') from None
        # Leave request business rules to the server and retain the exact bytes.
        request_headers = client._request_headers(headers or {})
        remove_e2ee_headers(request_headers)
        _set_json_body_headers(request_headers)
        request_headers.update(
            {
                NO_ALIASING_HEADER: 'true',
                'accept': 'application/json',
                'accept-encoding': 'identity',
            }
        )
        http_request = httpx.Request(
            'POST',
            httpx.URL(client.base_url).join('systemone'),
            headers=request_headers,
            content=request_body,
        )
        response, register = await _capture(client, http_request, request_headers)
        data = _parse_system_one_response(response.content)
        if data.usage.input_tokens is None or data.usage.output_tokens is None:
            raise _invalid_response('systemone.usage')
        register()
        return SystemOneResult(
            data=cast(SystemOneResponse, data.model_dump(exclude_unset=True)),
            decision_id=response.headers['x-generation-id'],
        )
