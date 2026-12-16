import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import openai
import pytest

from nearai_inference_sdk import (
    GoldenCatalog,
    GoldenMeasurementsOptions,
    GoldenMeasurementsReport,
    GoldenMeasurementsResult,
    MeasuredDeployment,
    RuntimeMeasurements,
    VerificationError,
)
from nearai_inference_sdk.core.golden import _check, _compose, _images, _parse

from .support.attestation import BOOT_MEASUREMENTS

SNAPSHOT = _parse(
    (
        Path(__file__).resolve().parents[2] / 'test-fixtures/golden-boot.json'
    ).read_bytes()
)
VM = '{"cpu_count":4,"memory_size":8589934592,"qemu_version":"9","num_gpus":1}'
MEASURED = RuntimeMeasurements(
    app_id='11' * 20, mr_kms='33' * 32, os_image_hash='55' * 32
)


def check(
    *,
    digest='ab',
    vm=VM,
    boot=BOOT_MEASUREMENTS,
    measurements=MEASURED,
    when='2025-02-01T00:00:00Z',
):
    compose = (
        '{"docker_compose_file":"image: ${IMAGE:-docker.io/library/Demo:tag@sha256:'
        + digest * 32
        + '}"}'
    )
    deployment = MeasuredDeployment(
        app_compose=compose, runtime_measurements=measurements
    )
    _check(
        SNAPSHOT,
        'inference',
        boot,
        deployment,
        vm,
        datetime.fromisoformat(when).astimezone(UTC),
    )


def test_golden_boot_matches_at_valid_from_and_before_revocation():
    check(when='2025-01-01T04:00:00Z')
    check(digest='cd', when='2025-01-31T23:59:59Z')


@pytest.mark.parametrize(
    ('change', 'reason'),
    [
        ({'digest': 'cd'}, 'image'),
        ({'digest': 'ef'}, 'image'),
        ({'vm': '{}'}, 'shape'),
        ({'boot': None}, 'shape'),
        ({'boot': replace(BOOT_MEASUREMENTS, rt_mr1=b'\x01' * 48)}, 'shape'),
        ({'measurements': replace(MEASURED, mr_kms='00' * 32)}, 'keys'),
        ({'measurements': replace(MEASURED, app_id=None)}, 'keys'),
        ({'when': '2025-01-01T03:59:59Z'}, 'os_image'),
    ],
)
def test_rejects_unapproved_measurements(change, reason):
    with pytest.raises(VerificationError) as err:
        check(**change)
    assert err.value.failure.code == 'policy.golden_measurements'
    assert err.value.failure.details['reason'] == reason


def test_invalid_signature_rejected_before_matching():
    with pytest.raises(VerificationError) as exc:
        GoldenCatalog(b'{}', b'{}')
    assert exc.value.failure.code == 'policy.golden_measurements'
    assert exc.value.failure.details['reason'] == 'signature'


async def test_fixed_compose_files_are_selected_by_content(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock, Mock

    from nearai_inference_sdk.core import golden

    monkeypatch.setattr(golden.Verifier, 'production', Mock())
    monkeypatch.setattr(golden.Bundle, 'from_json', Mock())
    download = AsyncMock()
    monkeypatch.setattr(golden, '_download', download)
    first, second = b'services: {}\n', b'services: {}\r\n'
    entries = {
        hashlib.sha256(raw).hexdigest(): {
            'path': f'prod/{name}.yaml',
            'valid_from': SNAPSHOT['published_at'],
            'repo': golden._REPO,
            'commit': 'a' * 40,
        }
        for name, raw in [('first', first), ('second', second)]
    }
    document = json.dumps({**SNAPSHOT, 'compose_files': entries}).encode()
    actions = [
        {
            'action': 'compose_up',
            'file': entry['path'],
            'file_sha256': digest,
            'timestamp': SNAPSHOT['published_at'],
        }
        for digest, entry in entries.items()
    ]

    def report(measurements, manager=None):
        return SimpleNamespace(
            boot_measurements=BOOT_MEASUREMENTS,
            report=SimpleNamespace(vm_config=VM),
            deployment=MeasuredDeployment(
                app_compose=json.dumps(
                    {'docker_compose_file': 'image: demo@sha256:' + 'ab' * 32}
                ),
                runtime_measurements=measurements,
                compose_manager=manager,
            ),
        )

    result = SimpleNamespace(
        gateway=report(replace(MEASURED, app_id='22' * 20, os_image_hash='66' * 32)),
        models=[report(MEASURED, SimpleNamespace(actions=actions))],
    )

    async def match(files):
        catalog = GoldenCatalog(document, b'{}', compose_files=files)
        return await golden.GoldenCache(catalog, 0)._match(result, catalog)

    summary = await match([second, b'\xff', first, first])
    assert summary['models'][0]['compose_files'] == sorted(entries)
    for files in (None, [], [first, second.rstrip()]):
        with pytest.raises(VerificationError) as err:
            await match(files)
        assert err.value.failure.details['reason'] == 'missing_compose_file'
    download.assert_not_awaited()


async def test_downloaded_compose_bytes_must_match_the_digest(monkeypatch):
    from unittest.mock import AsyncMock

    from nearai_inference_sdk.core import golden

    entry = {'repo': golden._REPO, 'commit': 'a' * 40, 'path': 'prod/test.yaml'}
    raw = b'services: {}'
    monkeypatch.setattr(golden, '_download', AsyncMock(return_value=raw))
    assert await _compose(hashlib.sha256(raw).hexdigest(), entry, None) == raw.decode()
    with pytest.raises(VerificationError) as err:
        await _compose('00' * 32, entry, None)
    assert err.value.failure.details['reason'] == 'compose_digest'


async def test_catalog_compose_comments_and_image_names():
    ref = 'library/demo@sha256:' + 'ab' * 32
    now = datetime.fromisoformat('2025-02-01T00:00:00Z')
    cases = Path(__file__).resolve().parents[2] / 'test-fixtures/golden-compose.json'
    for case in json.loads(cases.read_bytes()):
        raw = (case['prefix'] + '# ' + ref).encode()
        digest = hashlib.sha256(raw).hexdigest()
        text = await _compose(digest, {}, {digest: raw})
        assert (ref not in text) == case['comment'], case['name']
    _images('docker.io/' + ref, SNAPSHOT, now)
    with pytest.raises(VerificationError):
        _images(ref, SNAPSHOT, now)


async def test_revocation_invalidates_cached_session_before_chat(monkeypatch):
    from unittest.mock import Mock

    from nearai_inference_sdk.core import golden, inference_client

    from .support.gateway import MESSAGES, MODEL, Gateway

    document = (
        Path(__file__).resolve().parents[2] / 'test-fixtures/golden-boot.json'
    ).read_bytes()
    monkeypatch.setattr(golden.Verifier, 'production', Mock())
    monkeypatch.setattr(golden.Bundle, 'from_json', Mock())
    g = GoldenCatalog(document, b'{}')
    assert g.digest == hashlib.sha256(document).hexdigest()
    gateway = Gateway()
    gateway.install(monkeypatch)
    clock = datetime.fromisoformat('2025-01-31T23:59:59Z')
    monkeypatch.setattr(inference_client, 'time', lambda: clock.timestamp())
    monkeypatch.setattr(
        g, 'check', lambda *args: check(digest='cd', when=clock.isoformat())
    )
    async with gateway.client(golden_measurements=g) as client:
        await client.verify(MODEL)
        await client.verify(MODEL)
        assert gateway.gateway_requests == 1
        clock = datetime.fromisoformat('2025-02-01T00:00:00Z')
        with pytest.raises(openai.APIConnectionError) as error:
            await client.chat.completions.create(model=MODEL, messages=MESSAGES)
        cause = error.value.__cause__
        assert isinstance(cause, VerificationError)
        assert cause.failure.code == 'policy.golden_measurements'
        assert cause.failure.details['reason'] == 'image'
        assert gateway.gateway_requests == 2
        assert not gateway.completion_requests


async def test_refresh_both_and_retry_cached_mismatch_once(monkeypatch):
    from unittest.mock import AsyncMock, Mock

    from nearai_inference_sdk.core import golden

    from .support.gateway import MODEL, Gateway

    fixtures = Path(__file__).resolve().parents[2] / 'test-fixtures'
    monkeypatch.setattr(golden.Verifier, 'production', Mock())
    monkeypatch.setattr(golden.Bundle, 'from_json', Mock())
    catalog = GoldenCatalog((fixtures / 'golden-boot.json').read_bytes(), b'{}')
    latest = AsyncMock(return_value=catalog)
    monkeypatch.setattr(golden, '_latest', latest)
    check = Mock()
    monkeypatch.setattr(catalog, 'check', check)
    gw = Gateway()
    gw.install(monkeypatch)
    options = GoldenMeasurementsOptions(golden_measurements=True)
    async with gw.client(**options) as client:
        for step in json.loads((fixtures / 'golden-refresh.json').read_text()):
            result = await client.verify(MODEL, force_refresh=step['force'])
            assert result.golden_measurements is not None
            summary: GoldenMeasurementsResult = result.golden_measurements
            report: GoldenMeasurementsReport = summary['gateway']
            assert summary['digest'] == catalog.digest
            assert report['boot'] == 'verified'
            assert latest.await_count == step['catalogs']
            assert gw.gateway_requests == step['attestations']
        check.side_effect = golden._error('image')
        with pytest.raises(VerificationError):
            await client.verify(MODEL)
        assert latest.await_count == gw.gateway_requests == 4

    latest.reset_mock()
    check.side_effect = None
    async with gw.client(golden_measurements=catalog) as client:
        await client.verify(MODEL)
        before = gw.gateway_requests
        result = await client.verify(MODEL, force_refresh=True)
        assert gw.gateway_requests == before + 1
        assert result.golden_measurements['digest'] == catalog.digest
        latest.assert_not_called()
