"""Download a signed release and its referenced Compose files."""

from __future__ import annotations

import asyncio
import hashlib
import re
from urllib.parse import urlsplit

import aiohttp

from ..transport.verification import fetch_material
from ..utils.errors import VerificationError
from .compose import compose_images
from .policy import golden_error
from .signed_catalog import GoldenMeasurementsCatalog

_PRODUCTION_CATALOG_URL = 'https://github.com/nearai/golden-measurements/releases/latest/download/golden-measurements.json'


async def _download(url):
    try:
        response = await fetch_material(url)
        if response.status != 200:
            raise golden_error('unavailable')
        return response.body
    except (aiohttp.ClientError, TimeoutError, OSError) as exc:
        raise golden_error('unavailable') from exc


def _catalog_urls(url: str) -> tuple[str, str]:
    try:
        parsed = urlsplit(url)
        _ = parsed.port
        if (
            parsed.scheme not in {'http', 'https'}
            or '#' in url
            or not parsed.hostname
            or parsed.username is not None
            or re.search(r'[\x00-\x1f\x7f-\x9f\s\ufeff\\]|%(?![0-9a-fA-F]{2})', url)
        ):
            raise ValueError
    except ValueError:
        raise ValueError(
            'Expected an absolute HTTP(S) Golden Measurements URL without credentials'
        ) from None
    document = parsed
    bundle = document._replace(path=(document.path or '/') + '.sigstore.json')
    return document.geturl(), bundle.geturl()


async def _latest(document_url: str, bundle_url: str, certificate_identity: str):
    raw, bundle = await asyncio.gather(_download(document_url), _download(bundle_url))
    return await asyncio.to_thread(
        GoldenMeasurementsCatalog.from_signed,
        raw,
        bundle,
        certificate_identity=certificate_identity,
    )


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
        raise golden_error('compose_file')
    return (
        f'https://raw.githubusercontent.com/{repo[1]}/{entry["commit"]}/{entry["path"]}'
    )


async def _download_compose(digest, entry) -> bytes:
    raw = await _download(_compose_url(entry))
    if hashlib.sha256(raw).hexdigest() != digest:
        raise golden_error('compose_digest')
    return raw


async def _compose(digest, entry, source):
    if source is None:
        raw = await _download_compose(digest, entry)
    else:
        raw = source.get(digest)
        if raw is None:
            raise golden_error('missing_compose_file')
    try:
        images, _ = compose_images(raw.decode(), managed=True)
    except (UnicodeDecodeError, VerificationError):
        # The digest matched. Repeating the same download cannot repair malformed YAML.
        return None
    return images


def _observe_download(task: asyncio.Task) -> None:
    # The download may fail after all waiters have cancelled.
    if not task.cancelled():
        task.exception()
