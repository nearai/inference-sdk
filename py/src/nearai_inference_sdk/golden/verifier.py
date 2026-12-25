"""Match authenticated TDX and SEV-SNP boot evidence against a signed v1 release."""

from __future__ import annotations

import asyncio
import math
from collections.abc import Awaitable, Sequence
from time import monotonic
from typing import Literal, Protocol

from ..types.golden_measurements import GoldenMeasurementsResult
from ..types.verification import VerifiedGatewayAttestation, VerifiedModelAttestation
from ..utils.common import maybe_await
from ..utils.errors import VerificationError, verification_failure
from .compose import active_files
from .match import _CatalogMatch
from .policy import golden_error
from .signed_catalog import _PRODUCTION_CERTIFICATE_IDENTITY, GoldenMeasurementsCatalog
from .source import (
    _PRODUCTION_CATALOG_URL,
    _catalog_urls,
    _download_compose,
    _latest,
    _observe_download,
)

_DEFAULT_CATALOG_TTL_MS = 60 * 60 * 1000


class GoldenMeasurementsVerifier(Protocol):
    """Check a deployment. A retry already used the catalog refresh opportunity."""

    def __call__(
        self,
        gateway: VerifiedGatewayAttestation,
        models: Sequence[VerifiedModelAttestation],
        *,
        force_refresh: bool = False,
        is_retry: bool = False,
    ) -> GoldenMeasurementsResult | Awaitable[GoldenMeasurementsResult]: ...


def create_default_golden_measurements_verifier(
    *,
    url: str | None = None,
    certificate_identity: str | None = None,
    catalog_cache_time_to_live_ms: float | None = None,
    catalog: GoldenMeasurementsCatalog | None = None,
) -> GoldenMeasurementsVerifier:
    """Create a reusable verifier for an online release or a fixed local catalog."""
    if catalog is not None:
        if not isinstance(catalog, GoldenMeasurementsCatalog):
            raise TypeError('Expected a GoldenMeasurementsCatalog')
        if any(
            value is not None
            for value in (url, certificate_identity, catalog_cache_time_to_live_ms)
        ):
            raise ValueError(
                'Pass either catalog or online Golden Measurements options'
            )
    return _DefaultGoldenMeasurementsVerifier(
        catalog=catalog,
        url=url,
        certificate_identity=certificate_identity,
        catalog_cache_time_to_live_ms=catalog_cache_time_to_live_ms,
    )


def _require_evidence(gateway, models):
    if not isinstance(models, Sequence) or len(models) == 0:
        raise verification_failure('policy.model_attestation_required')
    if not gateway or not gateway.signer or not gateway.signer.signing_address:
        raise golden_error('invalid_evidence')


async def fetch_golden_measurements_catalog(
    gateway: VerifiedGatewayAttestation,
    models: Sequence[VerifiedModelAttestation],
    *,
    url: str | None = None,
    certificate_identity: str | None = None,
) -> GoldenMeasurementsCatalog:
    """Authenticate a catalog and its active Compose files for later verification."""
    _require_evidence(gateway, models)
    catalog = await _latest(
        *_catalog_urls(_PRODUCTION_CATALOG_URL if url is None else url),
        _PRODUCTION_CERTIFICATE_IDENTITY
        if certificate_identity is None
        else certificate_identity,
    )
    files = {}
    try:
        for report in (gateway, *models):
            manager = report.deployment.compose_manager
            if manager is not None:
                files.update(active_files(manager.actions, catalog._snapshot))
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise golden_error('invalid_evidence') from exc
    for digest, entry in files.items():
        catalog._files[digest] = await _download_compose(digest, entry)
    return catalog


async def verify_golden_measurements(
    gateway: VerifiedGatewayAttestation,
    models: Sequence[VerifiedModelAttestation],
    catalog: GoldenMeasurementsCatalog | None = None,
    *,
    verifier: GoldenMeasurementsVerifier | None = None,
    force_refresh: bool = False,
) -> GoldenMeasurementsResult:
    """Check verified Gateway and model attestations against a signed catalog."""
    _require_evidence(gateway, models)
    if verifier is None:
        verifier = create_default_golden_measurements_verifier(catalog=catalog)
    elif catalog is not None:
        raise ValueError('Pass either catalog or verifier')
    return await run_golden_verifier(
        verifier, gateway, models, force_refresh=force_refresh
    )


async def run_golden_verifier(
    verifier: GoldenMeasurementsVerifier,
    gateway,
    models,
    *,
    force_refresh=False,
    is_retry=False,
) -> GoldenMeasurementsResult:
    result = await maybe_await(
        verifier(gateway, models, force_refresh=force_refresh, is_retry=is_retry)
    )
    if not result:
        raise golden_error('invalid_result')
    return result


_REFRESH_INPUTS = {
    'keys': ('catalog', 'attestations'),
    'os_image': ('catalog', 'attestations'),
    'shape': ('catalog', 'attestations'),
    'image': ('catalog', 'attestations'),
    'compose_file': ('catalog', 'attestations'),
    'instance_binding': ('attestations',),
    'missing_manager': ('attestations',),
    'invalid_evidence': ('attestations',),
}


def can_refresh(
    error: VerificationError, source: Literal['catalog', 'attestations']
) -> bool:
    if error.failure.code != 'policy.golden_measurements':
        return False
    reason = (error.failure.details or {}).get('reason')
    return isinstance(reason, str) and source in _REFRESH_INPUTS.get(reason, ())


class _DefaultGoldenMeasurementsVerifier:
    """Share the signed catalog and authenticated Compose content across checks."""

    def __init__(
        self,
        *,
        catalog: GoldenMeasurementsCatalog | None,
        url: str | None,
        certificate_identity: str | None,
        catalog_cache_time_to_live_ms: float | None,
    ):
        if catalog_cache_time_to_live_ms is None:
            catalog_cache_time_to_live_ms = _DEFAULT_CATALOG_TTL_MS
        if isinstance(catalog_cache_time_to_live_ms, bool):
            raise TypeError(
                'Expected a numeric Golden Measurements catalog cache lifetime'
            )
        self._catalog_ttl = catalog_cache_time_to_live_ms / 1000
        if not math.isfinite(self._catalog_ttl) or self._catalog_ttl < 0:
            raise ValueError('Invalid Golden Measurements catalog cache lifetime')
        self._fixed_catalog = _CatalogMatch(catalog) if catalog is not None else None
        if catalog is None:
            self._catalog_urls = _catalog_urls(
                _PRODUCTION_CATALOG_URL if url is None else url
            )
            self._certificate_identity = (
                _PRODUCTION_CERTIFICATE_IDENTITY
                if certificate_identity is None
                else certificate_identity
            )
        self._catalog_expires = 0
        self._cached_catalog = None
        self._pending_catalog = None

    async def _refresh_catalog(self):
        try:
            catalog = _CatalogMatch(
                await _latest(*self._catalog_urls, self._certificate_identity),
                online=True,
            )
            if self._catalog_ttl:
                self._cached_catalog = catalog
                self._catalog_expires = monotonic() + self._catalog_ttl
            return catalog
        finally:
            self._pending_catalog = None

    async def _get_catalog(self, force):
        if self._fixed_catalog is not None:
            return self._fixed_catalog, False
        if not force and self._cached_catalog and monotonic() < self._catalog_expires:
            return self._cached_catalog, True
        if self._pending_catalog is None:
            self._pending_catalog = asyncio.create_task(self._refresh_catalog())
            self._pending_catalog.add_done_callback(_observe_download)
        return await asyncio.shield(self._pending_catalog), False

    async def __call__(
        self,
        gateway: VerifiedGatewayAttestation,
        models: Sequence[VerifiedModelAttestation],
        *,
        force_refresh: bool = False,
        is_retry: bool = False,
    ) -> GoldenMeasurementsResult:
        _require_evidence(gateway, models)
        current, cached = await self._get_catalog(force_refresh)
        try:
            return await current.match(gateway, models)
        except VerificationError as exc:
            if is_retry or not cached or not can_refresh(exc, 'catalog'):
                raise
        fresh, _ = await self._get_catalog(True)
        return await fresh.match(gateway, models)
