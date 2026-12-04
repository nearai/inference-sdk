"""Public types for System One decisions."""

from collections.abc import Mapping
from typing import NotRequired, Self, TypedDict
from warnings import warn

import httpx2
from typesafe_sdk import Answer as SystemOneAnswer
from typesafe_sdk import (
    Asset,
    Content,
    Question,
    SystemOneResponse,
    TypeSafeAPIResponseValidationError,
)
from typesafe_sdk import BoxCoordinates as SystemOneBoxCoordinates
from typesafe_sdk import Question as SystemOneQuestion

__all__ = [
    'SystemOneAnswer',
    'SystemOneBoxCoordinates',
    'SystemOneDecision',
    'SystemOneQuestion',
    'SystemOneRequest',
    'SystemOneResponse',
]


class SystemOneRequest(TypedDict):
    """Keyword arguments accepted by InferenceClient.system_one."""

    model: str
    state: Content
    questions: Mapping[str, Question]
    assets: NotRequired[Mapping[str, Asset]]


class SystemOneDecision(SystemOneResponse):
    """A TypeSafe response with the ID used by verify_response()."""

    @classmethod
    def _decode(cls, response: httpx2.Response) -> Self:
        try:
            return super()._decode(response)
        except TypeSafeAPIResponseValidationError as error:
            if not error.field_path.endswith('.confidence'):
                raise
            # TypeSafe requires nullable confidence on box answers. Adapt only
            # its decoding input, leaving raw_http_response and the receipt intact.
            body = error.body
            answers = body.get('answers') if isinstance(body, dict) else None
            if not isinstance(answers, dict):
                raise
            missing = [
                answer
                for answer in answers.values()
                if isinstance(answer, dict)
                and answer.get('type') == 'box'
                and 'confidence' not in answer
            ]
            if not missing:
                raise
            for answer in missing:
                answer['confidence'] = None
        return super()._decode(
            httpx2.Response(
                response.status_code,
                json=body,
                headers=response.headers,
            )
        )

    @property
    def decision_id(self) -> str:
        return self.raw_http_response.headers['x-generation-id']


# Preserve imports of the previous JSON request and result types.
def __getattr__(name: str):
    from . import legacy_systemone

    if name.startswith('SystemOne') and name in vars(legacy_systemone):
        warn(
            f'{name} from this module is deprecated; use the TypeSafe decision types.',
            DeprecationWarning,
            stacklevel=2,
        )
        return getattr(legacy_systemone, name)
    raise AttributeError(name)
