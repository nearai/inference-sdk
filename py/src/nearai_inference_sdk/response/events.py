"""Identify response IDs, provider errors and terminal events in SSE records."""

from __future__ import annotations

from dataclasses import dataclass

from ..schemas import CompletionResponseIdSchema
from ..utils.errors import ApiError, api_failure
from ..utils.json import parse_json
from ..utils.sse import split_sse_lines, sse_fields


@dataclass(frozen=True)
class ReceiptEvent:
    id: str | None = None
    terminal: bool = False
    provider_error: bool = False


def observe_receipt_event(
    protocol: str, raw: bytes, previous_id: str | None, *, first: bool, complete: bool
) -> ReceiptEvent:
    if protocol == 'messages' and not complete:
        raise invalid_completion_id()
    try:
        text = raw.decode('utf-8-sig' if first else 'utf-8')
        name, fields = sse_fields(split_sse_lines(text))
        data = '\n'.join(fields)
        if name != 'error':
            if not data:
                return ReceiptEvent()
            if data == '[DONE]' and protocol != 'messages':
                return ReceiptEvent(terminal=True)
        event = parse_json(data)
        if not isinstance(event, dict):
            raise invalid_completion_id()
        if name == 'error' or event.get('type') == 'error':
            return ReceiptEvent(provider_error=True)
        if protocol == 'messages':
            return _observe_message(event, name, previous_id)
        return _observe_openai_event(protocol, event, previous_id)
    except ValueError:
        # JSON and schema errors can include private response text.
        raise invalid_completion_id() from None


def _observe_message(
    event: dict, name: str | None, previous_id: str | None
) -> ReceiptEvent:
    kind = event.get('type')
    if not isinstance(kind, str) or not kind or (name is not None and name != kind):
        raise invalid_completion_id()
    if kind == 'message_stop':
        return ReceiptEvent(terminal=True)
    if kind != 'message_start':
        return ReceiptEvent()
    if previous_id is not None:
        raise invalid_completion_id()
    return ReceiptEvent(
        id=CompletionResponseIdSchema.model_validate(event.get('message')).id
    )


def _observe_openai_event(
    protocol: str, event: dict, previous_id: str | None
) -> ReceiptEvent:
    if 'error' in event:
        return ReceiptEvent(provider_error=True)
    terminal = False
    if protocol == 'responses':
        terminal = event.get('type') in (
            'response.completed',
            'response.incomplete',
            'response.failed',
        )
        if not terminal and 'response' not in event:
            return ReceiptEvent()
        value = event.get('response')
    else:
        if 'id' not in event:
            return ReceiptEvent()
        value = event
    current_id = CompletionResponseIdSchema.model_validate(value).id
    if previous_id is not None and current_id != previous_id:
        raise invalid_completion_id()
    return ReceiptEvent(id=current_id, terminal=terminal)


def json_completion_id(body: bytes) -> str:
    try:
        return CompletionResponseIdSchema.model_validate(parse_json(body)).id
    except ValueError:
        raise invalid_completion_id() from None


def invalid_completion_id() -> ApiError:
    return api_failure(
        'api.invalid_response',
        {
            'path': 'completion response ID or SSE lifecycle',
            'expected': 'a non-empty ID and a complete valid stream',
            'actual': 'missing or invalid',
        },
    )
