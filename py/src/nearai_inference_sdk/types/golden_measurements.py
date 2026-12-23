"""Results of matching deployment attestations against a signed catalog."""

from dataclasses import dataclass
from typing import Literal, NotRequired, TypedDict


class GoldenMeasurementsReport(TypedDict):
    boot: Literal['verified']
    mr_kms: Literal['verified', 'unavailable']
    compose_manager: NotRequired[Literal['verified']]
    compose_files: NotRequired[list[str]]


class GoldenMeasurementsResult(TypedDict):
    schema_version: Literal[1]
    digest: str
    published_at: str
    gateway: GoldenMeasurementsReport
    models: list[GoldenMeasurementsReport]


@dataclass(frozen=True, kw_only=True)
class GoldenMeasurementsMaterials:
    """Original signed catalog and active Compose files for offline verification."""

    catalog_json: bytes
    signature_bundle: bytes
    compose_files: list[bytes]
