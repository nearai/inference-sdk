"""Public types for System One decisions."""

from collections.abc import Mapping
from typing import NotRequired, TypedDict
from warnings import warn

from typesafe_sdk import Answer as SystemOneAnswer
from typesafe_sdk import Asset, Content, Question, SystemOneResponse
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
