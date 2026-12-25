"""Non-streaming decisions with independent receipt verification."""

from __future__ import annotations

import asyncio
import json
from base64 import b64encode
from collections.abc import Callable
from contextlib import suppress
from email import message_from_bytes, policy
from typing import TYPE_CHECKING

import httpx
from pydantic import ValidationError

from ..schemas import CompletionRequestModelSchema, SystemOneResponseSchema
from ..transport.headers import _set_json_body_headers, remove_e2ee_headers
from ..types.cloud_api import NO_ALIASING_HEADER
from ..utils.errors import ApiError, api_failure
from ..utils.json import parse_json
from .plan import SYSTEM_ONE, plan_inference
from .protocol import Exchange, Operation, SelectTarget, Target

if TYPE_CHECKING:
    from .execute import Inference


def _parse_system_one_response(body: bytes) -> SystemOneResponseSchema:
    try:
        return SystemOneResponseSchema.model_validate(parse_json(body))
    except ValueError:
        raise _invalid_response('System One response') from None


async def send_system_one(client: Inference, request: httpx.Request) -> httpx.Response:
    """Retain exact JSON bytes; the external SDK owns response parsing."""
    headers = client._request_headers(request.headers)
    response, register = await _capture(client, request, headers)
    register()
    return response


async def _capture(
    client: Inference,
    request: httpx.Request,
    request_headers: httpx.Headers,
    *,
    provider_target: SelectTarget | None = None,
) -> tuple[httpx.Response, Callable[[], None]]:
    plan = plan_inference(SYSTEM_ONE, client.options)
    validate_decision = provider_target is not None
    select = provider_target or client.start_request()
    request_headers.pop('api-key', None)
    if 'api-key' in client._headers:
        request_headers['api-key'] = client._headers['api-key']
    model, request_body, parsed = await _prepare_decision_request(
        request, request_headers, validate_decision
    )

    def prepare(target: Target):
        attempt = httpx.Request(
            request.method,
            request.url,
            headers=request_headers,
            content=request_body,
            extensions=request.extensions,
        )
        if target.model_key is not None:
            attempt.headers['x-model-pub-key'] = target.model_key.public_key
        return attempt, None

    reply = await client.exchange(
        Operation(model, 'systemone', prepare, plan), select, provider=validate_decision
    )
    response = reply.response
    if validate_decision and not response.is_success:
        # Let TypeSafe honor the response status and retry headers. A rejected
        # decision has no receipt, and its body can contain private state.
        with suppress(Exception):
            await response.aclose()
        retry_headers = {
            key: value
            for key, value in response.headers.items()
            if key in ('retry-after', 'retry-after-ms', 'x-should-retry')
        }
        return httpx.Response(
            response.status_code, headers=retry_headers, request=request
        ), lambda: None
    decision_id, response_body = await _read_decision(response)
    if validate_decision:
        answers = _parse_system_one_response(response_body).answers
        for name, question in parsed['questions'].items():
            if name not in answers or answers[name].type != question['type']:
                raise _invalid_response('System One answers')

    def register() -> None:
        if reply.target.record:
            captured = asyncio.get_running_loop().create_future()
            captured.set_result(response_body)
            reply.target.record(Exchange(decision_id, request_body, captured))

    # HTTPX decodes the body but retains the original compression headers.
    response_headers = response.headers.copy()
    response_headers.pop('content-encoding', None)
    response_headers.pop('content-length', None)
    return httpx.Response(
        response.status_code,
        headers=response_headers,
        content=response_body,
        extensions=response.extensions,
        request=response.request,
    ), register


def _validate_decision_request(parsed: dict) -> None:
    expected = 'a state and named questions with instructions'
    if not isinstance(parsed.get('state'), (str, dict, list)):
        raise _invalid_input(expected)
    questions = parsed.get('questions')
    if not isinstance(questions, dict) or not questions:
        raise _invalid_input(expected)
    for question in questions.values():
        if not isinstance(question, dict) or not isinstance(question.get('type'), str):
            raise _invalid_input(expected)
        if not isinstance(question.get('instructions'), (str, dict, list)):
            raise _invalid_input(expected)


async def _prepare_decision_request(
    request: httpx.Request,
    request_headers: httpx.Headers,
    validate_decision: bool,
) -> tuple[str, bytes, dict]:
    encoding = request_headers.get('content-encoding', '').strip().lower()
    content_type = request_headers.get('content-type', '')
    media_type = content_type.partition(';')[0].strip().lower()
    if not validate_decision and encoding not in ('', 'identity'):
        raise _invalid_input('an uncompressed System One request')
    if media_type not in ('application/json', 'multipart/form-data'):
        raise _invalid_input('an uncompressed System One request')
    request_body = await request.aread()
    if media_type == 'multipart/form-data':
        parsed = _inline_image_assets(content_type, request_body)
        request_body = json.dumps(parsed, separators=(',', ':')).encode()
    else:
        try:
            parsed = parse_json(request_body)
        except ValueError as cause:
            raise _invalid_input(
                'a JSON System One request with a non-empty model'
            ) from cause
    # Native calls generate uncompressed bodies. Keep the multipart boundary until parsing finishes.
    if validate_decision or media_type == 'multipart/form-data':
        _set_json_body_headers(request_headers)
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
    if validate_decision:
        _validate_decision_request(parsed)
    remove_e2ee_headers(request_headers)
    for name in ('content-length', 'transfer-encoding', 'trailer'):
        request_headers.pop(name, None)
    request_headers[NO_ALIASING_HEADER] = 'true'
    request_headers['accept'] = 'application/json'
    request_headers['accept-encoding'] = 'identity'
    return model, request_body, parsed


async def _read_decision(response: httpx.Response) -> tuple[str, bytes]:
    try:
        if not response.is_success:
            # Do not retain error bodies, which can contain private state.
            raise api_failure(
                'api.http_status',
                {'resource': 'systemone', 'status': response.status_code},
            )
        decision_id = response.headers.get('x-generation-id')
        if not decision_id:
            raise _invalid_response('System One X-Generation-Id')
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

    return decision_id, response_body


def _inline_image_assets(content_type: str, body: bytes) -> dict:
    try:
        message = message_from_bytes(
            b'Content-Type: ' + content_type.encode('ascii') + b'\r\n\r\n' + body,
            policy=policy.default,
        )
        parts = {}
        for part in message.iter_parts():
            name = part.get_param('name', header='content-disposition')
            parts.setdefault(name, []).append(part)
        (request_part,) = parts['request']
        if request_part.get_filename() is not None:
            raise ValueError('Expected one JSON request part')
        request = parse_json(request_part.get_payload(decode=True))
        formats = {'image/png': 'png', 'image/jpeg': 'jpeg'}
        for name, asset in request['assets'].items():
            (part,) = parts[asset['part']]
            if not asset['part'] or part.get_filename() is None:
                raise ValueError('Expected one image file')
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
