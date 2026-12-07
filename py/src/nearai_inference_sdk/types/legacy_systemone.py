"""Typed System One questions, answers, and explicit receipt verification."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, NotRequired, TypedDict

from typing_extensions import deprecated

SystemOneContent = str | dict[str, Any] | list[Any]


@deprecated('Use typesafe_sdk.Image instead.', category=None)
class SystemOneImageAsset(TypedDict):
    type: NotRequired[Literal['image']]
    format: Literal['png', 'jpg', 'jpeg']
    data_base64: str


@deprecated('Use SystemOneParams and SystemOneDecision instead.', category=None)
class SystemOneNoulCriteria(TypedDict, total=False):
    true: SystemOneContent
    false: SystemOneContent


@deprecated('Use SystemOneParams and SystemOneDecision instead.', category=None)
class SystemOneNoulQuestion(TypedDict):
    type: Literal['noul']
    instructions: SystemOneContent
    criteria: NotRequired[SystemOneNoulCriteria]


@deprecated('Use SystemOneParams and SystemOneDecision instead.', category=None)
class SystemOneChoiceQuestion(TypedDict):
    type: Literal['choice']
    instructions: SystemOneContent
    criteria: dict[str, SystemOneContent | None]


@deprecated('Use SystemOneParams and SystemOneDecision instead.', category=None)
class SystemOneScoreQuestion(TypedDict):
    type: Literal['score']
    instructions: SystemOneContent
    criteria: list[SystemOneContent]


@deprecated('Use SystemOneParams and SystemOneDecision instead.', category=None)
class SystemOneBoxQuestion(TypedDict):
    type: Literal['box']
    instructions: SystemOneContent


SystemOneQuestion = (
    SystemOneNoulQuestion
    | SystemOneChoiceQuestion
    | SystemOneScoreQuestion
    | SystemOneBoxQuestion
)


@deprecated('Use SystemOneParams with system_one().', category=None)
class SystemOneRequest(TypedDict):
    model: str
    state: SystemOneContent
    questions: dict[str, SystemOneQuestion]
    assets: NotRequired[dict[str, SystemOneImageAsset]]


@deprecated('Use SystemOneParams and SystemOneDecision instead.', category=None)
class SystemOneNoulAnswer(TypedDict):
    type: Literal['noul']
    noul: float


@deprecated('Use SystemOneParams and SystemOneDecision instead.', category=None)
class SystemOneChoiceAnswer(TypedDict):
    type: Literal['choice']
    choice: str
    confidence: float
    probabilities: dict[str, float]


@deprecated('Use SystemOneParams and SystemOneDecision instead.', category=None)
class SystemOneScoreAnswer(TypedDict):
    type: Literal['score']
    score: float
    confidence: float
    probabilities: dict[str, float]
    legend: dict[str, SystemOneContent]


@deprecated('Use SystemOneParams and SystemOneDecision instead.', category=None)
class SystemOneBoxCoordinates(TypedDict):
    top: float
    bottom: float
    left: float
    right: float


@deprecated('Use SystemOneParams and SystemOneDecision instead.', category=None)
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


@deprecated('Use SystemOneParams and SystemOneDecision instead.', category=None)
class SystemOneUsage(TypedDict):
    input_tokens: int | None
    output_tokens: int | None


@deprecated('Use SystemOneParams and SystemOneDecision instead.', category=None)
class SystemOneResponse(TypedDict):
    id: NotRequired[str | None]
    model: str
    answers: dict[str, SystemOneAnswer]
    usage: SystemOneUsage


@dataclass(frozen=True, kw_only=True)
@deprecated('Use SystemOneDecision instead.', category=None)
class SystemOneResult:
    """Unverified output; pass decision_id to client.verify_response()."""

    data: SystemOneResponse
    # X-Generation-Id indexes the signature independently of optional data['id'].
    decision_id: str
