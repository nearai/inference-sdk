"""Typed System One questions, answers, and explicit receipt verification."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, NotRequired, TypedDict

from typesafe_sdk import SystemOneResponse as TypeSafeResponse


class SystemOneDecision(TypeSafeResponse):
    """A TypeSafe response with the ID used by verify_response()."""

    @property
    def decision_id(self) -> str:
        return self.raw_http_response.headers['x-generation-id']


SystemOneContent = str | dict[str, Any] | list[Any]


class SystemOneImageAsset(TypedDict):
    type: NotRequired[Literal['image']]
    format: Literal['png', 'jpg', 'jpeg']
    data_base64: str


class SystemOneNoulCriteria(TypedDict, total=False):
    true: SystemOneContent
    false: SystemOneContent


class SystemOneNoulQuestion(TypedDict):
    type: Literal['noul']
    instructions: SystemOneContent
    criteria: NotRequired[SystemOneNoulCriteria]


class SystemOneChoiceQuestion(TypedDict):
    type: Literal['choice']
    instructions: SystemOneContent
    criteria: dict[str, SystemOneContent | None]


class SystemOneScoreQuestion(TypedDict):
    type: Literal['score']
    instructions: SystemOneContent
    criteria: list[SystemOneContent]


class SystemOneBoxQuestion(TypedDict):
    type: Literal['box']
    instructions: SystemOneContent


SystemOneQuestion = (
    SystemOneNoulQuestion
    | SystemOneChoiceQuestion
    | SystemOneScoreQuestion
    | SystemOneBoxQuestion
)


class SystemOneRequest(TypedDict):
    model: str
    state: SystemOneContent
    questions: dict[str, SystemOneQuestion]
    assets: NotRequired[dict[str, SystemOneImageAsset]]


class SystemOneNoulAnswer(TypedDict):
    type: Literal['noul']
    noul: float


class SystemOneChoiceAnswer(TypedDict):
    type: Literal['choice']
    choice: str
    confidence: float
    probabilities: dict[str, float]


class SystemOneScoreAnswer(TypedDict):
    type: Literal['score']
    score: float
    confidence: float
    probabilities: dict[str, float]
    legend: dict[str, SystemOneContent]


class SystemOneBoxCoordinates(TypedDict):
    top: float
    bottom: float
    left: float
    right: float


class SystemOneBoxAnswer(TypedDict):
    type: Literal['box']
    box: SystemOneBoxCoordinates
    confidence: NotRequired[float | None]


SystemOneAnswer = (
    SystemOneNoulAnswer
    | SystemOneChoiceAnswer
    | SystemOneScoreAnswer
    | SystemOneBoxAnswer
)


class SystemOneUsage(TypedDict):
    input_tokens: int | None
    output_tokens: int | None


class SystemOneResponse(TypedDict):
    id: NotRequired[str | None]
    model: str
    answers: dict[str, SystemOneAnswer]
    usage: SystemOneUsage


@dataclass(frozen=True, kw_only=True)
class SystemOneResult:
    """Unverified output; pass decision_id to client.verify_response()."""

    #: Deprecated: use ``client.system_one()`` to read answers, model, and usage directly.
    data: SystemOneResponse
    # X-Generation-Id indexes the signature independently of optional data['id'].
    decision_id: str
