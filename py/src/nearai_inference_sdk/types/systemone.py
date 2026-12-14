"""Public types for System One decisions."""

from collections.abc import Mapping
from typing import NotRequired, Self, TypedDict

import httpx2
import typesafe_sdk as typesafe

from .legacy_systemone import (
    SystemOneAnswer,
    SystemOneBoxAnswer,
    SystemOneBoxCoordinates,
    SystemOneBoxQuestion,
    SystemOneChoiceAnswer,
    SystemOneChoiceQuestion,
    SystemOneContent,
    SystemOneImageAsset,
    SystemOneNoulAnswer,
    SystemOneNoulCriteria,
    SystemOneNoulQuestion,
    SystemOneQuestion,
    SystemOneRequest,
    SystemOneResponse,
    SystemOneResult,
    SystemOneScoreAnswer,
    SystemOneScoreQuestion,
    SystemOneUsage,
)

__all__ = [
    'SystemOneAnswer',
    'SystemOneBoxAnswer',
    'SystemOneBoxCoordinates',
    'SystemOneBoxQuestion',
    'SystemOneChoiceAnswer',
    'SystemOneChoiceQuestion',
    'SystemOneContent',
    'SystemOneDecision',
    'SystemOneImageAsset',
    'SystemOneNoulAnswer',
    'SystemOneNoulCriteria',
    'SystemOneNoulQuestion',
    'SystemOneParams',
    'SystemOneQuestion',
    'SystemOneRequest',
    'SystemOneResponse',
    'SystemOneResult',
    'SystemOneScoreAnswer',
    'SystemOneScoreQuestion',
    'SystemOneUsage',
]


class SystemOneParams(TypedDict):
    """Keyword arguments accepted by InferenceClient.system_one."""

    model: str
    state: typesafe.Content
    questions: Mapping[str, typesafe.Question]
    assets: NotRequired[Mapping[str, typesafe.Asset]]


class SystemOneDecision(typesafe.SystemOneResponse):
    """A TypeSafe response with the ID used by verify_response()."""

    @classmethod
    def _decode(cls, response: httpx2.Response) -> Self:
        try:
            return super()._decode(response)
        except typesafe.TypeSafeAPIResponseValidationError as error:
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
