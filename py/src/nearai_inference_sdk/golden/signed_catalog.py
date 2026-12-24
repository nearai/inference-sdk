"""Authenticate the signed catalog before reading its measurements."""

from __future__ import annotations

import hashlib
import json
from typing import Final

from sigstore.models import Bundle
from sigstore.verify import Verifier
from sigstore.verify.policy import Identity

from ..types.golden_measurements import GoldenMeasurementsMaterials
from ..utils.errors import verification_failure
from .policy import golden_error
from .snapshot import validate_snapshot

_SCHEMA_VERSION: Final = 1
_PRODUCTION_CERTIFICATE_IDENTITY = 'https://github.com/nearai/golden-measurements/.github/workflows/publish.yml@refs/heads/main'
_ISSUER = 'https://token.actions.githubusercontent.com'


class GoldenMeasurementsCatalog:
    """Verify the original release bytes once, then reuse the snapshot across policies."""

    @classmethod
    def from_signed(
        cls,
        catalog_json: bytes,
        signature_bundle: bytes,
        *,
        compose_files: list[bytes] | None = None,
        certificate_identity: str = _PRODUCTION_CERTIFICATE_IDENTITY,
    ) -> GoldenMeasurementsCatalog:
        """Verify the original catalog JSON bytes against their Sigstore bundle."""
        return cls(
            catalog_json,
            signature_bundle,
            compose_files=compose_files,
            certificate_identity=certificate_identity,
        )

    def __init__(
        self,
        catalog_json: bytes,
        signature_bundle: bytes,
        *,
        compose_files: list[bytes] | None = None,
        certificate_identity: str = _PRODUCTION_CERTIFICATE_IDENTITY,
    ):
        catalog_json = bytes(catalog_json)
        signature_bundle = bytes(signature_bundle)
        try:
            Verifier.production(offline=True).verify_artifact(
                catalog_json,
                Bundle.from_json(signature_bundle),
                Identity(identity=certificate_identity, issuer=_ISSUER),
            )
        except Exception as exc:
            raise golden_error('signature') from exc
        self._snapshot = _parse(catalog_json, certificate_identity)
        self._catalog_json = catalog_json
        self._signature_bundle = signature_bundle
        self._digest = hashlib.sha256(catalog_json).hexdigest()
        self._files = {
            hashlib.sha256(raw).hexdigest(): raw
            for raw in map(bytes, compose_files or ())
        }

    @property
    def digest(self) -> str:
        """SHA-256 of the original signed bytes, in lowercase hex."""
        return self._digest

    def export_materials(self) -> GoldenMeasurementsMaterials:
        """Return the original release bytes and Compose files for offline replay."""
        return GoldenMeasurementsMaterials(
            catalog_json=self._catalog_json,
            signature_bundle=self._signature_bundle,
            compose_files=list(self._files.values()),
        )


def _parse(document, certificate_identity=_PRODUCTION_CERTIFICATE_IDENTITY):
    try:
        data = json.loads(document.decode('utf-8'))
        version = data['schema_version']
        if type(version) is float and version.is_integer():
            version = int(version)
        if type(version) is not int or not 1 <= version < 2**53:
            raise golden_error('snapshot')
        if version != _SCHEMA_VERSION:
            raise verification_failure(
                'policy.golden_measurements',
                {
                    'reason': 'unsupported_schema_version',
                    'actual': version,
                    'supported': [_SCHEMA_VERSION],
                },
            )
        if (
            data['environment'] != 'prod'
            or data['signing']['certificate_identity'] != certificate_identity
            or data['signing']['oidc_issuer'] != _ISSUER
        ):
            raise golden_error('snapshot')
        validate_snapshot(data)
        return data
    except (ValueError, TypeError, KeyError) as exc:
        raise golden_error('snapshot') from exc
