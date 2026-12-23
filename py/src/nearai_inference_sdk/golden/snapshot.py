"""Schema of the signed v1 Golden catalog, including optional VM constraints."""

import re
from datetime import datetime
from typing import Annotated, NotRequired, TypedDict

from pydantic import AfterValidator, Field, FiniteFloat, TypeAdapter


def parse_timestamp(value: str) -> datetime:
    if not re.fullmatch(
        r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)',
        value,
        re.ASCII,
    ):
        raise ValueError('Expected a Golden timestamp with a time zone')
    return datetime.fromisoformat(value)


def _timestamp(value: str) -> str:
    parse_timestamp(value)
    return value


type _Timestamp = Annotated[str, AfterValidator(_timestamp)]
type _Nonempty = Annotated[str, Field(min_length=1)]


class _Validity(TypedDict):
    valid_from: _Timestamp
    revoked_at: NotRequired[_Timestamp]


class _ComposeFile(_Validity):
    repo: _Nonempty
    commit: _Nonempty
    path: _Nonempty


type _Measurement = Annotated[str, Field(pattern='^[0-9a-f]{96}$')]


class _Shape(TypedDict, total=False):
    valid_from: _Timestamp
    vm_config: dict[str, str | int | bool | FiniteFloat]
    measurement: _Measurement
    mrtd: _Measurement
    rtmr0: _Measurement
    rtmr1: _Measurement
    rtmr2: _Measurement


class _OsImage(_Validity):
    kind: _Nonempty
    shapes: list[_Shape]


class _AppIds(TypedDict):
    cloud_api: _Nonempty
    inference: _Nonempty


class _Keys(TypedDict):
    app_ids: _AppIds
    accepted_mr_kms: list[str]


class _Snapshot(TypedDict):
    published_at: _Timestamp
    keys: _Keys
    images: dict[str, dict[str, _Validity]]
    os_images: dict[str, _OsImage]
    compose_files: dict[str, _ComposeFile]


_snapshot = TypeAdapter(_Snapshot)
_TDX = {'mrtd', 'rtmr0', 'rtmr1', 'rtmr2'}


def validate_snapshot(data: dict) -> None:
    snapshot = _snapshot.validate_python(data, strict=True)
    for image in snapshot['os_images'].values():
        for shape in image['shapes']:
            registers = _TDX.intersection(shape)
            if 'measurement' in shape:
                if registers:
                    raise ValueError('Mixed TDX and SNP measurements')
            elif registers != _TDX:
                raise ValueError('Incomplete TDX measurements')
