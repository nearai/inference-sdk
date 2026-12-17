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


def test_rejects_tag_only_service_beside_approved_digest():
    text = (
        Path(__file__).resolve().parents[2] / 'test-fixtures/golden-mixed-images.yaml'
    ).read_text()
    deployment = MeasuredDeployment(
        app_compose=json.dumps({'docker_compose_file': text}),
        runtime_measurements=MEASURED,
    )
    with pytest.raises(VerificationError) as exc:
        _check(
            SNAPSHOT,
            'inference',
            BOOT_MEASUREMENTS,
            deployment,
            VM,
            datetime(2025, 2, 1, tzinfo=UTC),
        )
    assert exc.value.failure.details['reason'] == 'image'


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


def test_snp_matches_one_active_launch_digest_and_vm_shape():
    snp = RuntimeMeasurements(app_id=MEASURED.app_id, snp_launch_measurement='01' * 48)
    config = dict(
        json.loads(VM),
        os_image_hash=MEASURED.os_image_hash,
        vcpu_type='EPYC-v4',
        guest_features=1,
    )
    valid = {'boot': None, 'measurements': snp, 'vm': json.dumps(config)}
    check(**valid)
    for change, reason in [
        ({'measurements': replace(snp, app_id=None)}, 'keys'),
        ({'measurements': replace(snp, snp_launch_measurement='02' * 48)}, 'shape'),
        ({'vm': json.dumps(dict(config, os_image_hash='66' * 32))}, 'os_image'),
        ({'vm': json.dumps(dict(config, guest_features=True))}, 'shape'),
        (
            {'vm': json.dumps({k: v for k, v in config.items() if k != 'vcpu_type'})},
            'shape',
        ),
        ({'boot': BOOT_MEASUREMENTS}, 'shape'),
        ({'when': '2025-01-14T23:59:59Z'}, 'shape'),
    ]:
        with pytest.raises(VerificationError) as err:
            check(**(valid | change))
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
            'repo': 'https://github.com/Example-Org/compose_files.v2',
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
        models=[
            report(
                replace(MEASURED, instance_id='44' * 20),
                SimpleNamespace(
                    actions=actions,
                    runtime_measurements=replace(MEASURED, instance_id='44' * 20),
                ),
            )
        ],
    )

    async def match(files):
        catalog = GoldenCatalog(document, b'{}', compose_files=files)
        return await golden.GoldenCache(catalog, 0)._match(result, catalog)

    manager = result.models[0].deployment.compose_manager
    for instance in (None, '55' * 20):
        manager.runtime_measurements = replace(MEASURED, instance_id=instance)
        with pytest.raises(VerificationError) as exc:
            await match([first, second])
        assert exc.value.failure.details['reason'] == 'instance_binding'
    manager.runtime_measurements = replace(MEASURED, instance_id='44' * 20)
    summary = await match([second, b'\xff', first, first])
    assert summary['models'][0]['compose_files'] == sorted(entries)
    up = {**actions[0], 'timestamp': '2025-01-31T00:00:00.000000900Z'}
    down = {
        **up,
        'action': 'compose_down',
        'timestamp': '2025-01-31T00:00:00.000000100Z',
    }
    for pair in [(up, down), (down, up)]:
        manager.actions = [*pair, actions[1]]
        assert (await match([first, second]))['models'][0]['compose_files'] == sorted(
            entries
        )
    manager.actions = actions
    snp = report(
        RuntimeMeasurements(
            app_id=MEASURED.app_id,
            snp_launch_measurement='01' * 48,
            instance_id='44' * 20,
        ),
        manager,
    )
    snp.boot_measurements = None
    snp.report.vm_config = json.dumps(
        dict(
            json.loads(VM),
            os_image_hash=MEASURED.os_image_hash,
            vcpu_type='EPYC-v4',
            guest_features=1,
        )
    )
    result.models.append(snp)
    with pytest.raises(VerificationError) as exc:
        await match([first, second])
    assert exc.value.failure.details['reason'] == 'unsupported_snp_manager'
    snp.deployment = replace(snp.deployment, compose_manager=None)
    summary = await match([first, second])
    assert summary['gateway']['mr_kms'] == 'verified'
    assert [r['mr_kms'] for r in summary['models']] == ['verified', 'unavailable']
    for files in (None, [], [first, second.rstrip()]):
        with pytest.raises(VerificationError) as err:
            await match(files)
        assert err.value.failure.details['reason'] == 'missing_compose_file'
    download.assert_not_awaited()


def test_compose_url_uses_the_signed_github_repository():
    from nearai_inference_sdk.core.golden import _compose_url

    cases = (
        Path(__file__).resolve().parents[2] / 'test-fixtures/golden-compose-repos.json'
    )
    for case in json.loads(cases.read_bytes()):
        entry = {'repo': case['repo'], 'commit': 'a' * 40, 'path': 'prod/test.yaml'}
        if 'slug' in case:
            assert (
                _compose_url(entry)
                == f'https://raw.githubusercontent.com/{case["slug"]}/{entry["commit"]}/prod/test.yaml'
            )
        else:
            with pytest.raises(VerificationError) as err:
                _compose_url(entry)
            assert err.value.failure.details['reason'] == 'compose_file'


async def test_downloaded_compose_bytes_must_match_the_digest(monkeypatch):
    from unittest.mock import AsyncMock

    from nearai_inference_sdk.core import golden

    entry = {
        'repo': 'https://github.com/Example-Org/compose_files.v2',
        'commit': 'a' * 40,
        'path': 'prod/test.yaml',
    }
    raw = b'services: {}'
    monkeypatch.setattr(golden, '_download', AsyncMock(return_value=raw))
    assert await _compose(hashlib.sha256(raw).hexdigest(), entry, None) == raw.decode()
    golden._download.assert_awaited_once_with(
        f'https://raw.githubusercontent.com/Example-Org/compose_files.v2/{entry["commit"]}/prod/test.yaml'
    )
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


@pytest.mark.parametrize(
    'url',
    [
        '',
        'golden.json',
        'file:///golden.json',
        'https:///golden.json',
        'https://bad host/golden.json',
        'https://example.org/%zz',
        'https://example.org:invalid/golden.json',
        'https://user:pass@example.org/golden.json',
    ],
)
def test_rejects_invalid_golden_url(url):
    from nearai_inference_sdk.core.golden import GoldenCache

    with pytest.raises(ValueError, match='Golden Measurements URL'):
        GoldenCache(url, 60)


async def test_custom_catalog_url_uses_same_query_and_verification_on_refresh(
    monkeypatch,
):
    from unittest.mock import Mock

    import httpx

    from nearai_inference_sdk.core import golden

    from .support.gateway import MODEL, Gateway

    base = 'http://127.0.0.1:8080/a%2Fb/catalog.json'
    query = '?channel=one%2Btwo&revision=42'
    document = (
        Path(__file__).resolve().parents[2] / 'test-fixtures/golden-boot.json'
    ).read_bytes()
    identity = 'https://example.org/publish'
    document = document.replace(golden._SIGNER.encode(), identity.encode())
    requests = []

    async def send(_transport, request):
        requests.append(str(request.url))
        assert 'authorization' not in request.headers
        assert 'x-client-header' not in request.headers
        body = document if str(request.url) == base + query else b'{}'
        return httpx.Response(200, request=request, content=body)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, 'handle_async_request', send)
    verifier = Mock()
    monkeypatch.setattr(golden.Verifier, 'production', Mock(return_value=verifier))
    monkeypatch.setattr(golden.Bundle, 'from_json', Mock())
    monkeypatch.setattr(GoldenCatalog, 'check', Mock())
    gw = Gateway()
    gw.install(monkeypatch)
    policy = Mock(wraps=golden.Identity)
    monkeypatch.setattr(golden, 'Identity', policy)
    options = GoldenMeasurementsOptions(
        golden_measurements=base + query + '#local',
        golden_certificate_identity=identity,
    )
    async with gw.client(headers={'x-client-header': 'test'}, **options) as client:
        for _ in range(2):
            result = await client.verify(MODEL)
            assert (
                result.golden_measurements['digest']
                == hashlib.sha256(document).hexdigest()
            )
        expected = [base + query, base + '.sigstore.json' + query]
        assert sorted(requests) == sorted(expected)
        verifier.verify_artifact.side_effect = ValueError
        with pytest.raises(VerificationError) as exc:
            await client.verify(MODEL, force_refresh=True)
        assert exc.value.failure.details['reason'] == 'signature'
        assert sorted(requests) == sorted(expected * 2)
        assert policy.call_count == 2
        for call in policy.call_args_list:
            assert call.kwargs == {'identity': identity, 'issuer': golden._ISSUER}

    verifier.verify_artifact.side_effect = None
    fixed = GoldenCatalog(document, b'{}', certificate_identity=identity)
    with pytest.raises(ValueError, match='certificate identity'):
        golden.GoldenCache(fixed, 60, identity)
    with pytest.raises(VerificationError) as exc:
        GoldenCatalog(document, b'{}')
    assert exc.value.failure.details['reason'] == 'snapshot'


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
            latest.assert_awaited_with(
                golden._RELEASE, golden._RELEASE + '.sigstore.json', golden._SIGNER
            )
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
