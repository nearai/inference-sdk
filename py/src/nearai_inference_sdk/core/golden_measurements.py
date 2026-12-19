"""Match authenticated TDX and SEV-SNP boot evidence against a signed v1 release."""

from __future__ import annotations

import asyncio
import hashlib
import json
import math
import re
from collections.abc import Awaitable, Callable, Sequence
from copy import deepcopy
from datetime import UTC, datetime
from time import monotonic
from typing import Final
from urllib.parse import urlsplit

import httpx
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError
from sigstore.models import Bundle
from sigstore.verify import Verifier
from sigstore.verify.policy import Identity

from ..types.golden_measurements import (
    GoldenMeasurementsReport,
    GoldenMeasurementsResult,
)
from ..types.verification import VerifiedGatewayAttestation, VerifiedModelAttestation
from ..utils.common import maybe_await
from ..utils.errors import VerificationError, verification_failure

_SCHEMA_VERSION: Final = 1
_DEFAULT_CATALOG_TTL_MS = 60 * 60 * 1000
_PRODUCTION_CERTIFICATE_IDENTITY = 'https://github.com/nearai/golden-measurements/.github/workflows/publish.yml@refs/heads/main'
_ISSUER = 'https://token.actions.githubusercontent.com'
_FIELDS = {
    'vcpus': 'cpu_count',
    'memory_bytes': 'memory_size',
    'qemu': 'qemu_version',
    'gpus': 'num_gpus',
    'nvswitches': 'num_nvswitches',
}
_IMAGE = re.compile(
    r'(?:\$\{[A-Za-z_][A-Za-z0-9_]*:?-)?([A-Za-z0-9][A-Za-z0-9._:/-]*)@(sha256:[0-9a-f]{64})\b',
    re.IGNORECASE | re.ASCII,
)
_MANAGER_IMAGES = {'nearaidev/compose-manager', 'nearaidev/compose-manager-launcher'}


def _error(reason: str):
    return verification_failure('policy.golden_measurements', {'reason': reason})


class _Decision:
    """Track the earliest revocation across reports and downloaded files."""

    def __init__(self, now: datetime):
        self.now = now
        self.first: tuple[datetime, str] | None = None

    def check(self, entry, reason):
        if entry is None or datetime.fromisoformat(entry['valid_from']) > self.now:
            raise _error(reason)
        if 'revoked_at' in entry:
            at = datetime.fromisoformat(entry['revoked_at'])
            if self.now >= at:
                raise _error(reason)
            if self.first is None or at < self.first[0]:
                self.first = at, reason

    def finish(self):
        if self.first and datetime.now(UTC) >= self.first[0]:
            raise _error(self.first[1])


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
        try:
            Verifier.production(offline=True).verify_artifact(
                catalog_json,
                Bundle.from_json(signature_bundle),
                Identity(identity=certificate_identity, issuer=_ISSUER),
            )
        except Exception as exc:
            raise _error('signature') from exc
        self._snapshot = _parse(catalog_json, certificate_identity)
        self._digest = hashlib.sha256(catalog_json).hexdigest()
        self._files = {
            hashlib.sha256(raw).hexdigest(): raw for raw in compose_files or ()
        }

    @property
    def digest(self) -> str:
        """SHA-256 of the original signed bytes, in lowercase hex."""
        return self._digest


type GoldenMeasurementsVerifier = Callable[
    [VerifiedGatewayAttestation, Sequence[VerifiedModelAttestation]],
    GoldenMeasurementsResult | Awaitable[GoldenMeasurementsResult],
]


def _parse(document, certificate_identity=_PRODUCTION_CERTIFICATE_IDENTITY):
    try:
        data = json.loads(document)
        version = data['schema_version']
        if type(version) is not int or version < 1:
            raise _error('snapshot')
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
            raise _error('snapshot')
        if datetime.fromisoformat(data['published_at']).tzinfo is None:
            raise _error('snapshot')
        if not all(
            isinstance(data[k], dict)
            for k in ('keys', 'images', 'os_images', 'compose_files')
        ):
            raise _error('snapshot')
        return data
    except (ValueError, TypeError, KeyError) as exc:
        raise _error('snapshot') from exc


def _check(data, kind, boot_measurements, deployment, vm_config, decision):
    runtime = deployment.runtime_measurements
    keys = data['keys']
    if (
        not runtime.app_id
        or runtime.app_id != keys['app_ids'][kind]
        or (
            runtime.snp_launch_measurement is None
            and (not runtime.mr_kms or runtime.mr_kms not in keys['accepted_mr_kms'])
        )
    ):
        raise _error('keys')
    snp = runtime.snp_launch_measurement
    try:
        vm = json.loads(vm_config)
    except (ValueError, TypeError) as exc:
        raise _error('shape') from exc
    if not isinstance(vm, dict):
        raise _error('shape')

    if snp is not None:
        if (
            kind != 'inference'
            or boot_measurements is not None
            or not re.fullmatch('[0-9a-f]{96}', snp)
        ):
            raise _error('shape')
        try:
            launch = json.loads(vm.get('sev_snp_measurement', '{}'))
        except (ValueError, TypeError):
            launch = {}
        for field in ('vcpu_type', 'guest_features'):
            vm[field] = launch.get(field) if isinstance(launch, dict) else None
        os_hash = vm.get('os_image_hash')
        expected = {'measurement': snp}
    elif boot_measurements is not None:
        os_hash = runtime.os_image_hash
        expected = {
            'mrtd': boot_measurements.mr_td.hex(),
            'rtmr0': boot_measurements.rt_mr0.hex(),
            'rtmr1': boot_measurements.rt_mr1.hex(),
            'rtmr2': boot_measurements.rt_mr2.hex(),
        }
        if any(len(value) != 96 for value in expected.values()):
            raise _error('shape')
    else:
        raise _error('shape')
    os = data['os_images'].get(os_hash) if isinstance(os_hash, str) else None
    decision.check(os, 'os_image')
    if os['kind'] != kind:
        raise _error('os_image')

    def matches(shape):
        cfg = shape.get('vm_config')
        return (
            cfg
            and {'vcpus', 'memory_bytes', 'qemu', 'gpus'} <= cfg.keys()
            and (
                'valid_from' not in shape
                or datetime.fromisoformat(shape['valid_from']) <= decision.now
            )
            and {
                k: shape[k]
                for k in ('measurement', 'mrtd', 'rtmr0', 'rtmr1', 'rtmr2')
                if k in shape
            }
            == expected
            and all(
                type(vm.get(_FIELDS.get(k, k))) is type(v)
                and vm[_FIELDS.get(k, k)] == v
                for k, v in cfg.items()
            )
        )

    if not any(matches(shape) for shape in os['shapes']):
        raise _error('shape')
    try:
        text = json.loads(deployment.app_compose)['docker_compose_file']
    except (ValueError, TypeError, KeyError) as exc:
        raise _error('image') from exc
    if not isinstance(text, str):
        raise _error('image')
    images, requires_manager = _compose_images(text)
    _check_images(images, data, decision)
    if kind == 'inference' and requires_manager and deployment.compose_manager is None:
        raise _error('missing_manager')


def _compose_images(text, *, managed=False):
    refs = _image_refs(
        _strip_compose_comments(text) if managed else text, managed=managed
    )
    requires_manager = False
    try:
        compose = YAML(typ='safe').load(text) or {}
        for service in compose.get('services', {'main': compose}).values():
            if 'image' not in service:
                continue
            if (
                managed
                and service.get('build') is not None
                and service.get('pull_policy') == 'build'
                and '@' not in service['image']
            ):
                continue
            if not re.fullmatch(
                r'(?:\$\{[a-z_][a-z0-9_]*:?-)?[a-z0-9][a-z0-9._:/-]*@sha256:[0-9a-f]{64}\}?',
                service['image'],
                re.IGNORECASE | re.ASCII,
            ):
                raise _error('image')
            service_refs = _image_refs(service['image'])
            refs.update(service_refs)
            if any(name in _MANAGER_IMAGES for name, _ in service_refs):
                requires_manager = True
    except (YAMLError, TypeError, AttributeError) as exc:
        raise _error('image') from exc
    return refs, requires_manager


def _image_refs(text, *, managed=False):
    refs = _IMAGE.findall(text)
    markers = (
        len(re.findall(r'@sha256:[0-9a-f]{64}', text, re.IGNORECASE))
        if managed
        else text.lower().count('@sha256:')
    )
    if (not refs and not managed) or len(refs) != markers:
        raise _error('image')
    images = set()
    for ref, digest in refs:
        name = re.sub(
            r'^(?:index\.|registry-1\.)?docker\.io/(?:library/)?', '', ref.lower()
        )
        name = re.sub(r':[^/]*$', '', name)
        images.add((name, digest.lower()))
    return images


def _check_images(images, data, decision):
    for name, digest in images:
        decision.check(data['images'].get(name, {}).get(digest), 'image')


_PRODUCTION_CATALOG_URL = 'https://github.com/nearai/golden-measurements/releases/latest/download/golden-measurements.json'


async def _download(url):
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=20) as client:
            return (await client.get(url)).raise_for_status().content
    except httpx.HTTPError as exc:
        raise _error('unavailable') from exc


def _catalog_urls(url: str) -> tuple[str, str]:
    try:
        parsed = urlsplit(url)
        _ = parsed.port
        if (
            parsed.scheme not in {'http', 'https'}
            or not parsed.hostname
            or parsed.username is not None
            or re.search(r'[\x00-\x20\x7f\\]|%(?![0-9a-fA-F]{2})', url)
        ):
            raise ValueError
    except ValueError:
        raise ValueError(
            'Expected an absolute HTTP(S) Golden Measurements URL without credentials'
        ) from None
    document = parsed._replace(fragment='')
    bundle = document._replace(path=(document.path or '/') + '.sigstore.json')
    return document.geturl(), bundle.geturl()


async def _latest(document_url: str, bundle_url: str, certificate_identity: str):
    if document_url == _PRODUCTION_CATALOG_URL:
        try:
            async with httpx.AsyncClient(follow_redirects=False, timeout=20) as client:
                response = await client.head(
                    'https://github.com/nearai/golden-measurements/releases/latest'
                )
        except httpx.HTTPError as exc:
            raise _error('unavailable') from exc
        match = re.fullmatch(
            r'https://github\.com/nearai/golden-measurements/releases/tag/(prod-[0-9]{4}-[0-9]{2}-[0-9]{2}(?:\.[0-9]+)?)',
            response.headers.get('location', ''),
        )
        if not response.has_redirect_location or not match:
            raise _error('unavailable')
        tag = match[1]
        document_url, bundle_url = _catalog_urls(
            _PRODUCTION_CATALOG_URL.replace('/latest/download/', f'/download/{tag}/')
        )
    raw, bundle = await asyncio.gather(_download(document_url), _download(bundle_url))
    return await asyncio.to_thread(
        GoldenMeasurementsCatalog.from_signed,
        raw,
        bundle,
        certificate_identity=certificate_identity,
    )


def _action_time(entry):
    timestamp = entry['timestamp']
    fraction = re.search(r'\.(\d+)(?:Z|[+-]\d\d:\d\d)$', timestamp)
    digits = fraction[1] if fraction else ''
    if len(digits) > 9:
        raise _error('invalid_evidence')
    # datetime retains microseconds. Keep the remaining nanoseconds for ties.
    return datetime.fromisoformat(timestamp), digits.ljust(9, '0')[6:]


def _deployment_files(actions, data, decision):
    current = {}
    for a in sorted(actions, key=_action_time):
        if a['action'] == 'compose_manager_started':
            _check_images(_image_refs(a['image']), data, decision)
        if a['action'] in ('compose_up', 'compose_down'):
            current[a['file']] = a
    result = {}
    for path, action in current.items():
        if action['action'] != 'compose_up':
            continue
        digest = action['file_sha256']
        entry = data['compose_files'].get(digest)
        decision.check(entry, 'compose_file')
        if entry['path'] != path:
            raise _error('compose_file')
        result[digest] = entry
    if not result:
        raise _error('compose_file')
    return result


def _compose_url(entry):
    repo = re.fullmatch(
        r'https://github\.com/([A-Za-z0-9._-]+/[A-Za-z0-9._-]+)', entry['repo']
    )
    if (
        not repo
        or any(part in ('.', '..') for part in repo[1].split('/'))
        or not re.fullmatch('[a-f0-9]{40}', entry['commit'])
        or not re.fullmatch(r'[a-zA-Z0-9_./-]+', entry['path'])
        or '..' in entry['path'].split('/')
    ):
        raise _error('compose_file')
    return (
        f'https://raw.githubusercontent.com/{repo[1]}/{entry["commit"]}/{entry["path"]}'
    )


async def _compose(digest, entry, source):
    if source is None:
        raw = await _download(_compose_url(entry))
        if hashlib.sha256(raw).hexdigest() != digest:
            raise _error('compose_digest')
    else:
        raw = source.get(digest)
        if raw is None:
            raise _error('missing_compose_file')
    images, _ = _compose_images(raw.decode(), managed=True)
    return images


def _strip_compose_comments(text: str) -> str:
    return re.sub(r'(?:^|[ \t\r\n])#[^\r\n]*', ' ', text)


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


def _require_evidence(
    gateway: VerifiedGatewayAttestation, models: Sequence[VerifiedModelAttestation]
) -> None:
    if not models:
        raise verification_failure('policy.model_attestation_required')
    if gateway is None:
        raise _error('invalid_evidence')


async def verify_golden_measurements(
    gateway: VerifiedGatewayAttestation,
    models: Sequence[VerifiedModelAttestation],
    catalog: GoldenMeasurementsCatalog | None = None,
    *,
    verifier: GoldenMeasurementsVerifier | None = None,
) -> GoldenMeasurementsResult:
    """Check the verified Gateway and at least one verified model report."""
    _require_evidence(gateway, models)
    if verifier is None:
        verifier = create_default_golden_measurements_verifier(catalog=catalog)
    elif catalog is not None:
        raise ValueError('Pass either catalog or verifier')
    result = await maybe_await(verifier(gateway, models))
    if not result:
        raise _error('invalid_result')
    return result


async def run_golden_preflight(verifier: GoldenMeasurementsVerifier, load, force):
    if isinstance(verifier, _DefaultGoldenMeasurementsVerifier):
        return await verifier.preflight(load, force)
    session, _ = await load(force)
    result = deepcopy(session.attestation_result)
    return session, await verify_golden_measurements(
        result.gateway, result.models, verifier=verifier
    )


def _can_refresh(error: VerificationError) -> bool:
    return error.failure.details['reason'] not in (
        'unavailable',
        'missing_compose_file',
        'compose_digest',
    )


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
        self._catalog_ttl = catalog_cache_time_to_live_ms / 1000
        if not math.isfinite(self._catalog_ttl) or self._catalog_ttl < 0:
            raise ValueError('Invalid Golden Measurements catalog cache lifetime')
        self._fixed_catalog = catalog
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
        self._compose_tasks = {}

    async def _refresh_catalog(self):
        try:
            catalog = await _latest(*self._catalog_urls, self._certificate_identity)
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
        return await asyncio.shield(self._pending_catalog), False

    async def _load_compose(self, digest, entry):
        if digest not in self._compose_tasks:
            source = (
                self._fixed_catalog._files if self._fixed_catalog is not None else None
            )
            self._compose_tasks[digest] = asyncio.create_task(
                _compose(digest, entry, source)
            )
        task = self._compose_tasks[digest]
        try:
            return await asyncio.shield(task)
        except Exception:
            if self._compose_tasks.get(digest) is task:
                self._compose_tasks.pop(digest, None)
            raise

    async def _match(
        self, gateway, models, catalog: GoldenMeasurementsCatalog
    ) -> GoldenMeasurementsResult:
        data = catalog._snapshot
        decision = _Decision(datetime.now(UTC))
        checked = set()

        async def check(report, kind) -> GoldenMeasurementsReport:
            try:
                _check(
                    data,
                    kind,
                    report.boot_measurements,
                    report.deployment,
                    report.report.vm_config,
                    decision,
                )
                runtime = report.deployment.runtime_measurements
                result: GoldenMeasurementsReport = {
                    'boot': 'verified',
                    'mr_kms': 'verified'
                    if runtime.snp_launch_measurement is None
                    else 'unavailable',
                }
                manager = report.deployment.compose_manager
                if manager is None:
                    return result
                if runtime.snp_launch_measurement is not None:
                    raise _error('unsupported_snp_manager')
                instance = runtime.instance_id
                other = manager.runtime_measurements.instance_id
                if (
                    not instance
                    or not re.fullmatch('[0-9a-fA-F]{40}', instance)
                    or instance.lower() != (other or '').lower()
                ):
                    raise _error('instance_binding')
                files = _deployment_files(manager.actions, data, decision)
                for digest, entry in files.items():
                    if digest not in checked:
                        images = await self._load_compose(digest, entry)
                        _check_images(images, data, decision)
                        checked.add(digest)
                result['compose_manager'] = 'verified'
                result['compose_files'] = sorted(files)
                return result
            except (KeyError, TypeError, ValueError, AttributeError) as exc:
                raise _error('invalid_evidence') from exc

        gateway_report = await check(gateway, 'cloud_api')
        model_reports = [await check(model, 'inference') for model in models]
        decision.finish()
        return {
            'schema_version': _SCHEMA_VERSION,
            'digest': catalog.digest,
            'published_at': data['published_at'],
            'gateway': gateway_report,
            'models': model_reports,
        }

    async def __call__(
        self,
        gateway: VerifiedGatewayAttestation,
        models: Sequence[VerifiedModelAttestation],
    ) -> GoldenMeasurementsResult:
        _require_evidence(gateway, models)
        catalog, cached = await self._get_catalog(False)
        try:
            return await self._match(gateway, models, catalog)
        except VerificationError as exc:
            if not cached or not _can_refresh(exc):
                raise
        catalog, _ = await self._get_catalog(True)
        return await self._match(gateway, models, catalog)

    async def preflight(self, load, force):
        async def match(session, catalog):
            result = session.attestation_result
            return session, await self._match(result.gateway, result.models, catalog)

        (session, attestation_cached), (catalog, catalog_cached) = await asyncio.gather(
            load(force), self._get_catalog(force)
        )
        try:
            return await match(session, catalog)
        except VerificationError as exc:
            if not (attestation_cached or catalog_cached) or not _can_refresh(exc):
                raise

        async def retry_attestation():
            return (await load(True))[0] if attestation_cached else session

        async def retry_catalog():
            return (await self._get_catalog(True))[0] if catalog_cached else catalog

        session, catalog = await asyncio.gather(retry_attestation(), retry_catalog())
        return await match(session, catalog)
