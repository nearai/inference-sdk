"""Non-streaming decisions: one inference attempt, independently retryable receipt."""

from __future__ import annotations

import asyncio
import json
from base64 import b64encode
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager, suppress
from email import message_from_bytes, policy
from typing import TYPE_CHECKING

import httpx
from pydantic import ValidationError
from typesafe_sdk import AsyncTypeSafeClient, RetryPolicy

from ..integrations.httpx2 import _create_httpx2_client
from ..schemas import (
    CompletionRequestModelSchema,
    CompletionResponseIdSchema,
    SystemOneResponseSchema,
)
from ..types.cloud_api import NO_ALIASING_HEADER
from ..utils.errors import (
    ApiError,
    VerificationError,
    api_failure,
)
from .e2ee_request import remove_e2ee_headers

if TYPE_CHECKING:
    from .inference_client import InferenceClient


@asynccontextmanager
async def native_system_one_client(
    owner: InferenceClient,
) -> AsyncIterator[AsyncTypeSafeClient]:
    # Each call owns its pending receipt. The owner shares the verified connections.
    register: Callable[[], None] | None = None

    async def send(request: httpx.Request) -> httpx.Response:
        nonlocal register
        response, register = await _capture(
            owner,
            request,
            owner._request_headers(request.headers),
            validate_decision=True,
        )
        return response

    async with AsyncTypeSafeClient(
        api_key='verified-transport',
        base_url=owner.base_url,
        model='',
        http_client=_create_httpx2_client(
            send, endpoint=httpx.URL(owner.base_url).join('systemone')
        ),
        compression=False,
        retry=RetryPolicy(max_retries=0),
        timeout=120,
    ) as client:
        yield client
    # Reached only after the official SDK has also constructed the requested model.
    if register is not None:
        register()


def _parse_system_one_response(body: bytes) -> SystemOneResponseSchema:
    try:
        return SystemOneResponseSchema.model_validate_json(body)
    except ValidationError:
        raise _invalid_response('System One response') from None


async def send_system_one(
    client: InferenceClient, request: httpx.Request
) -> httpx.Response:
    """Retain exact JSON bytes; the external SDK owns response parsing."""
    headers = client._request_headers(request.headers)
    response, register = await _capture(client, request, headers)
    register()
    return response


async def _capture(
    client: InferenceClient,
    request: httpx.Request,
    headers: httpx.Headers,
    *,
    validate_decision: bool = False,
) -> tuple[httpx.Response, Callable[[], None]]:
    generation = client._response_generation
    if client._e2ee or client._ohttp:
        raise _invalid_input('System One requires e2ee=False and ohttp=False')
    # Both entry points merge configured headers exactly once. Native create()
    # also removes headers belonging to the body it replaces.
    request_headers = httpx.Headers(headers)
    encoding = request_headers.get('content-encoding', '').strip().lower()
    content_type = request_headers.get('content-type', '')
    media_type = content_type.partition(';')[0].strip().lower()
    if encoding not in ('', 'identity') or media_type not in (
        'application/json',
        'multipart/form-data',
    ):
        raise _invalid_input('an uncompressed System One request')
    request_body = await request.aread()
    if media_type == 'multipart/form-data':
        parsed = _inline_image_assets(content_type, request_body)
        request_body = json.dumps(parsed, separators=(',', ':')).encode()
        _set_json_body_headers(request_headers)
    else:
        try:
            parsed = json.loads(request_body)
        except ValueError as cause:
            raise _invalid_input(
                'a JSON System One request with a non-empty model'
            ) from cause
    try:
        model = CompletionRequestModelSchema.model_validate(parsed).model
    except ValidationError as cause:
        raise api_failure(
            'api.invalid_input',
            {
                'field': 'model',
                'reason': 'missing_model',
                'expected': 'a non-empty model ID',
            },
            cause=cause,
        ) from cause
    if 'stream' in parsed:
        raise _invalid_input('System One does not support streaming')
    questions = parsed.get('questions')
    if validate_decision and (
        not isinstance(parsed.get('state'), (str, dict, list))
        or not isinstance(questions, dict)
        or not questions
        or not all(
            isinstance(q, dict)
            and isinstance(q.get('type'), str)
            and isinstance(q.get('instructions'), (str, dict, list))
            for q in questions.values()
        )
    ):
        raise _invalid_input('a state and named questions with instructions')
    remove_e2ee_headers(request_headers)
    for name in ('content-length', 'transfer-encoding', 'trailer'):
        request_headers.pop(name, None)
    request_headers[NO_ALIASING_HEADER] = 'true'
    request_headers['accept'] = 'application/json'
    request_headers['accept-encoding'] = 'identity'
    http_request = httpx.Request(
        request.method,
        request.url,
        headers=request_headers,
        content=request_body,
        extensions=request.extensions,
    )
    session = await client._start_verification(model)
    if session.model_key is not None:
        http_request.headers['x-model-pub-key'] = session.model_key.public_key
    try:
        response = await session.http_client.send(http_request, stream=True)
    except (ApiError, VerificationError):
        raise
    except httpx.HTTPError as error:
        raise api_failure(
            'api.transport_failed',
            {'resource': 'systemone', 'reason': 'request'},
            cause=error,
        ) from error
    try:
        if not response.is_success:
            # Do not retain error bodies, which can contain private state.
            raise api_failure(
                'api.http_status',
                {'resource': 'systemone', 'status': response.status_code},
            )
        try:
            decision_id = CompletionResponseIdSchema.model_validate(
                {'id': response.headers.get('x-generation-id')}
            ).id
        except ValidationError:
            raise _invalid_response('System One X-Generation-Id') from None
        try:
            response_body = await response.aread()
        except httpx.HTTPError as error:
            raise api_failure(
                'api.transport_failed',
                {'resource': 'systemone', 'reason': 'response_body'},
                cause=error,
            ) from error
    finally:
        with suppress(Exception):
            await response.aclose()

    if validate_decision:
        answers = _parse_system_one_response(response_body).answers
        for name, question in parsed['questions'].items():
            if name not in answers or answers[name].type != question['type']:
                raise _invalid_response('System One answers')

    def register() -> None:
        captured = asyncio.get_running_loop().create_future()
        captured.set_result(response_body)
        client._register_response(
            decision_id, request_body, captured, session, generation=generation
        )

    # HTTPX decodes the body but retains the original compression headers.
    response_headers = response.headers.copy()
    response_headers.pop('content-encoding', None)
    response_headers.pop('content-length', None)
    return httpx.Response(
        response.status_code,
        headers=response_headers,
        content=response_body,
        extensions=response.extensions,
        request=http_request,
    ), register


def _inline_image_assets(content_type: str, body: bytes) -> dict:
    try:
        message = message_from_bytes(
            b'Content-Type: ' + content_type.encode('ascii') + b'\r\n\r\n' + body,
            policy=policy.default,
        )
        parts = {
            part.get_param('name', header='content-disposition'): part
            for part in message.iter_parts()
        }
        request = json.loads(parts['request'].get_payload(decode=True))
        formats = {'image/png': 'png', 'image/jpeg': 'jpeg'}
        for name, asset in request['assets'].items():
            part = parts[asset['part']]
            request['assets'][name] = {
                'type': 'image',
                'format': formats[part.get_content_type()],
                'data_base64': b64encode(part.get_payload(decode=True)).decode('ascii'),
            }
        return request
    except (AttributeError, KeyError, TypeError, ValueError) as cause:
        raise _invalid_input(
            'a TypeSafe System One request with PNG or JPEG images'
        ) from cause


def _set_json_body_headers(headers: httpx.Headers) -> None:
    for name in (
        'content-length',
        'content-encoding',
        'transfer-encoding',
        'trailer',
        'content-md5',
        'digest',
        'content-digest',
        'repr-digest',
    ):
        headers.pop(name, None)
    headers['content-type'] = 'application/json'


def _invalid_input(expected: str) -> ApiError:
    return api_failure(
        'api.invalid_input',
        {'field': 'systemone', 'reason': 'unsupported_value', 'expected': expected},
    )


def _invalid_response(path: str) -> ApiError:
    return api_failure(
        'api.invalid_response',
        {
            'path': path,
            'expected': 'a valid System One response and receipt ID',
            'actual': 'missing or invalid',
        },
    )
