import asyncio
import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import openai
import pytest

from nearai_inference_sdk import (
    GatewayTlsBinding,
    GoldenMeasurementsCatalog,
    GoldenMeasurementsReport,
    GoldenMeasurementsResult,
    GoldenMeasurementsVerifier,
    InferenceClient,
    MeasuredDeployment,
    RuntimeMeasurements,
    VerificationError,
    VerifiedGatewayAttestation,
    VerifiedModelAttestation,
    create_default_golden_measurements_verifier,
    verify_golden_measurements,
)
from nearai_inference_sdk.core import golden
from nearai_inference_sdk.core.golden import _check, _compose, _parse

from .support.attestation import (
    BOOT_MEASUREMENTS,
    create_gateway_attestation,
    create_model_attestation,
)

SNAPSHOT = _parse(
    (
        Path(__file__).resolve().parents[2] / 'test-fixtures/golden-boot.json'
    ).read_bytes()
)
VM = '{"cpu_count":4,"memory_size":8589934592,"qemu_version":"9","num_gpus":1}'
MEASURED = RuntimeMeasurements(
    app_id='11' * 20, mr_kms='33' * 32, os_image_hash='55' * 32
)
SNP_VM = (
    Path(__file__).resolve().parents[2] / 'test-fixtures/golden-snp-vm.json'
).read_text()
SNP_MEASURED = RuntimeMeasurements(
    app_id=MEASURED.app_id, snp_launch_measurement='01' * 48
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
        golden._Decision(datetime.fromisoformat(when).astimezone(UTC)),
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
            golden._Decision(datetime(2025, 2, 1, tzinfo=UTC)),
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
    valid = {'boot': None, 'measurements': SNP_MEASURED, 'vm': SNP_VM}
    config = json.loads(SNP_VM)
    check(**valid)
    for change, reason in [
        ({'measurements': replace(SNP_MEASURED, app_id=None)}, 'keys'),
        (
            {'measurements': replace(SNP_MEASURED, snp_launch_measurement='02' * 48)},
            'shape',
        ),
        ({'vm': json.dumps(dict(config, os_image_hash='66' * 32))}, 'os_image'),
        ({'boot': BOOT_MEASUREMENTS}, 'shape'),
        ({'when': '2025-01-14T23:59:59Z'}, 'shape'),
    ]:
        with pytest.raises(VerificationError) as err:
            check(**(valid | change))
        assert err.value.failure.details['reason'] == reason


@pytest.mark.parametrize(
    'measurement',
    [
        '{"vcpu_type":"EPYC-v4","guest_features":true}',
        '{"vcpu_type":"EPYC-v4","guest_features":2}',
        '{"vcpu_type":"EPYC-v3","guest_features":1}',
        '{"guest_features":1}',
        '{"vcpu_type":"EPYC-v4"}',
        '{',
        None,
    ],
)
def test_snp_ignores_top_level_launch_parameters(measurement):
    vm = dict(json.loads(SNP_VM), vcpu_type='EPYC-v4', guest_features=1)
    if measurement is None:
        del vm['sev_snp_measurement']
    else:
        vm['sev_snp_measurement'] = measurement
    with pytest.raises(VerificationError) as exc:
        check(boot=None, measurements=SNP_MEASURED, vm=json.dumps(vm))
    assert exc.value.failure.details['reason'] == 'shape'


def test_checks_the_signed_schema_before_decoding_v1_fields():
    newer = b'{"schema_version":2,"published_at":{}}'
    with pytest.raises(VerificationError) as exc:
        GoldenMeasurementsCatalog(newer, b'{}')
    assert exc.value.failure.details['reason'] == 'signature'
    with pytest.raises(VerificationError) as exc:
        _parse(newer)
    assert exc.value.failure.code == 'policy.golden_measurements'
    assert exc.value.failure.details == {
        'reason': 'unsupported_schema_version',
        'actual': 2,
        'supported': [1],
    }
    for doc in [
        b'{}',
        b'{"schema_version":"2"}',
        b'{"schema_version":0}',
        b'{"schema_version":1}',
    ]:
        with pytest.raises(VerificationError, match='snapshot'):
            _parse(doc)


@pytest.fixture
def verified_attestations():
    compose = json.dumps({'docker_compose_file': 'image: demo@sha256:' + 'ab' * 32})
    gateway = create_gateway_attestation(vm_config=VM, app_compose=compose)
    model = create_model_attestation(vm_config=VM, app_compose=compose)
    deployment = MeasuredDeployment(app_compose=compose, runtime_measurements=MEASURED)
    common = {
        'boot_measurements': BOOT_MEASUREMENTS,
        'tcb_status': 'UpToDate',
        'advisory_ids': (),
        'deployment_provenance': 'not_checked',
    }
    return (
        VerifiedGatewayAttestation(
            report=gateway,
            signer=gateway.signer,
            tls_binding=GatewayTlsBinding(kind='none'),
            deployment=replace(
                deployment,
                runtime_measurements=replace(
                    MEASURED, app_id='22' * 20, os_image_hash='66' * 32
                ),
            ),
            **common,
        ),
        VerifiedModelAttestation(
            report=model,
            signer=model.signer,
            gpu_evidence='not_provided',
            deployment=deployment,
            **common,
        ),
    )


@pytest.fixture
def catalog(monkeypatch):
    monkeypatch.setattr(golden.Verifier, 'production', Mock())
    monkeypatch.setattr(golden.Bundle, 'from_json', Mock())
    return GoldenMeasurementsCatalog(json.dumps(SNAPSHOT).encode(), b'{}')


@pytest.fixture
def latest(monkeypatch, catalog):
    fetch = AsyncMock(return_value=catalog)
    monkeypatch.setattr(golden, '_latest', fetch)
    return fetch


async def test_standalone_verifies_gateway_and_every_model(
    latest, verified_attestations, catalog
):
    gateway, model = verified_attestations
    result = await verify_golden_measurements(gateway, [model])
    latest.assert_awaited_once_with(
        golden._RELEASE, golden._RELEASE + '.sigstore.json', golden._SIGNER
    )
    report = {'boot': 'verified', 'mr_kms': 'verified'}
    assert result == {
        'schema_version': 1,
        'digest': catalog.digest,
        'published_at': SNAPSHOT['published_at'],
        'gateway': report,
        'models': [report],
    }
    assert await verify_golden_measurements(gateway, (model,), catalog) == result
    assert await verify_golden_measurements(gateway, [], catalog) == dict(
        result, models=[]
    )
    with pytest.raises(VerificationError) as exc:
        await verify_golden_measurements(
            gateway, [model, replace(model, boot_measurements=None)], catalog
        )
    assert exc.value.failure.details['reason'] == 'shape'
    latest.assert_awaited_once()


async def test_reusable_verifier_refreshes_only_a_cached_catalog(
    latest, verified_attestations
):
    gateway, model = verified_attestations
    url = 'https://example.org/catalog.json'
    identity = 'https://example.org/publish'
    verifier = create_default_golden_measurements_verifier(
        url=url, certificate_identity=identity
    )
    for _ in range(2):
        await verify_golden_measurements(gateway, [model], verifier=verifier)
    latest.assert_awaited_once_with(url, url + '.sigstore.json', identity)
    with pytest.raises(VerificationError):
        await verify_golden_measurements(
            replace(gateway, boot_measurements=None), [], verifier=verifier
        )
    assert latest.await_count == 2
    uncached = create_default_golden_measurements_verifier(
        catalog_cache_time_to_live_ms=0
    )
    for _ in range(2):
        await verify_golden_measurements(gateway, [], verifier=uncached)
    assert latest.await_count == 4


async def test_cached_catalog_rechecks_same_evidence_at_revocation(
    monkeypatch, latest, verified_attestations
):
    gateway, model = verified_attestations
    compose = model.deployment.app_compose.replace('ab' * 32, 'cd' * 32)
    model = replace(
        model,
        report=replace(model.report, app_compose=compose),
        deployment=replace(model.deployment, app_compose=compose),
    )
    clock = Mock(wraps=datetime)
    monkeypatch.setattr(golden, 'datetime', clock)
    verifier = create_default_golden_measurements_verifier()
    clock.now.return_value = datetime.fromisoformat('2025-01-31T23:59:59Z')
    await verify_golden_measurements(gateway, [model], verifier=verifier)
    clock.now.return_value = datetime.fromisoformat('2025-02-01T00:00:00Z')
    with pytest.raises(VerificationError, match='image'):
        await verify_golden_measurements(gateway, [model], verifier=verifier)
    assert latest.await_count == 2


async def test_standalone_custom_verifier_replaces_default(
    latest, verified_attestations, catalog
):
    gateway, model = verified_attestations
    expected = await verify_golden_measurements(gateway, [model], catalog)
    verifier: GoldenMeasurementsVerifier = Mock(return_value=expected)
    result = await verify_golden_measurements(gateway, [model], verifier=verifier)
    assert result is expected
    verifier.assert_called_once_with(gateway, [model])
    with pytest.raises(ValueError, match='catalog or verifier'):
        await verify_golden_measurements(gateway, [model], catalog, verifier=verifier)
    for rejected in (None, False):
        with pytest.raises(VerificationError, match='invalid_result'):
            await verify_golden_measurements(
                gateway, [], verifier=AsyncMock(return_value=rejected)
            )
    failure = RuntimeError('rejected')
    with pytest.raises(RuntimeError) as exc:
        await verify_golden_measurements(
            gateway, [], verifier=AsyncMock(side_effect=failure)
        )
    assert exc.value is failure
    latest.assert_not_called()


def test_client_requires_a_verifier(catalog):
    for value in (True, False, 'https://example.org/catalog.json', catalog):
        with pytest.raises(TypeError, match='GoldenMeasurementsVerifier'):
            InferenceClient(golden_measurements=value)


def test_fixed_catalog_rejects_online_options(catalog):
    for options in (
        {'url': 'https://example.org/catalog.json'},
        {'certificate_identity': 'custom'},
        {'catalog_cache_time_to_live_ms': 0},
    ):
        with pytest.raises(ValueError, match='catalog or online'):
            create_default_golden_measurements_verifier(catalog=catalog, **options)


async def test_client_custom_verifier_rejects_cached_attestations_without_retry(
    monkeypatch, latest, verified_attestations, catalog
):
    from .support.gateway import MESSAGES, MODEL, Gateway

    gateway, model = verified_attestations
    expected = await verify_golden_measurements(gateway, [model], catalog)
    gw = Gateway()
    gw.install(monkeypatch)
    verifier = AsyncMock(return_value=expected)
    async with gw.client(golden_measurements=verifier) as client:
        result = await client.verify(MODEL)
        assert result.golden_measurements == expected
        verifier.assert_awaited_once_with(result.gateway, result.models)
        gateway_arg, models_arg = verifier.await_args.args
        gateway_arg.report.event_log.clear()
        models_arg[0].report.event_log.clear()
        verifier.side_effect = golden._error('image')
        with pytest.raises(openai.APIConnectionError) as exc:
            await client.chat.completions.create(model=MODEL, messages=MESSAGES)
        assert exc.value.__cause__ is verifier.side_effect
        assert verifier.await_count == 2
        verifier.assert_awaited_with(result.gateway, result.models)
        assert gw.gateway_requests == 1
        assert not gw.completion_requests
    latest.assert_not_called()


@pytest.mark.parametrize('kind', ['provider_tee', 'gateway'])
async def test_receipt_cannot_change_cached_golden_evidence(monkeypatch, catalog, kind):
    from .support.gateway import MESSAGES, MODEL, Gateway

    gw = Gateway(kind=kind)
    gw.model_report_count = 2
    gw.install(monkeypatch)
    monkeypatch.setattr(golden, '_check', Mock())
    verifier = create_default_golden_measurements_verifier(catalog=catalog)
    async with gw.client(golden_measurements=verifier) as client:
        completion = await client.chat.completions.create(
            model=MODEL, messages=MESSAGES
        )
        receipt = await client.verify_response(completion.id)
        assert receipt.signature_kind == kind
        assert await client.verify_response(completion.id) is receipt
        receipt.attestation.report.event_log.clear()
        if kind == 'provider_tee':
            assert receipt.attestations[0] is receipt.attestation
            receipt.attestations[1].report.event_log.clear()

        result = await client.verify(MODEL)
        assert result.gateway.report.event_log
        assert all(model.report.event_log for model in result.models)
        assert gw.gateway_requests == 1
        assert gw.model_requests == [MODEL]


async def test_fixed_compose_files_are_selected_by_content(
    monkeypatch, latest, verified_attestations
):
    from types import SimpleNamespace

    gateway, model = verified_attestations
    download = AsyncMock()
    monkeypatch.setattr(golden, '_download', download)
    fixtures = Path(__file__).resolve().parents[2] / 'test-fixtures'
    first = (fixtures / 'golden-managed-build.yaml').read_bytes()
    second = b'services: {}\r\n'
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

    runtime = replace(MEASURED, instance_id='44' * 20)
    manager = SimpleNamespace(actions=actions, runtime_measurements=runtime)
    deployment = replace(
        model.deployment, runtime_measurements=runtime, compose_manager=manager
    )
    models = [replace(model, deployment=deployment)]

    async def match(files):
        catalog = GoldenMeasurementsCatalog(document, b'{}', compose_files=files)
        return await verify_golden_measurements(gateway, models, catalog)

    revoked = replace(
        gateway.deployment,
        app_compose=gateway.deployment.app_compose.replace('ab' * 32, 'cd' * 32),
    )
    with pytest.raises(VerificationError, match='image'):
        await verify_golden_measurements(
            replace(gateway, deployment=revoked),
            models,
            GoldenMeasurementsCatalog(document, b'{}'),
        )

    for instance in (None, '55' * 20):
        manager.runtime_measurements = replace(MEASURED, instance_id=instance)
        with pytest.raises(VerificationError) as exc:
            await match([first, second])
        assert exc.value.failure.details['reason'] == 'instance_binding'
    manager.runtime_measurements = runtime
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
    snp = replace(
        model,
        boot_measurements=None,
        report=replace(model.report, vm_config=SNP_VM),
        deployment=replace(
            deployment,
            runtime_measurements=replace(runtime, snp_launch_measurement='01' * 48),
        ),
    )
    models.append(snp)
    with pytest.raises(VerificationError) as exc:
        await match([first, second])
    assert exc.value.failure.details['reason'] == 'unsupported_snp_manager'
    models[-1] = replace(snp, deployment=replace(snp.deployment, compose_manager=None))
    summary = await match([first, second])
    assert summary['gateway']['mr_kms'] == 'verified'
    assert [r['mr_kms'] for r in summary['models']] == ['verified', 'unavailable']
    for files in (None, [], [first, second.rstrip()]):
        with pytest.raises(VerificationError) as err:
            await match(files)
        assert err.value.failure.details['reason'] == 'missing_compose_file'
    download.assert_not_awaited()
    latest.assert_not_awaited()

    latest.return_value = GoldenMeasurementsCatalog(document, b'{}')
    download.side_effect = [first, second]
    verifier = create_default_golden_measurements_verifier()
    for _ in range(2):
        assert (
            await verify_golden_measurements(gateway, models, verifier=verifier)
            == summary
        )
    latest.assert_awaited_once()
    assert download.await_count == 2

    mixed = (fixtures / 'golden-mixed-images.yaml').read_bytes()
    digest = hashlib.sha256(mixed).hexdigest()
    entries[digest] = entries[actions[0]['file_sha256']]
    document = json.dumps({**SNAPSHOT, 'compose_files': entries}).encode()
    manager.actions = [{**actions[0], 'file_sha256': digest}]
    with pytest.raises(VerificationError) as exc:
        await match([mixed])
    assert exc.value.failure.details['reason'] == 'image'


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
    entry = {
        'repo': 'https://github.com/Example-Org/compose_files.v2',
        'commit': 'a' * 40,
        'path': 'prod/test.yaml',
    }
    raw = b'image: demo@sha256:' + b'ab' * 32
    monkeypatch.setattr(golden, '_download', AsyncMock(return_value=raw))
    refs = await _compose(hashlib.sha256(raw).hexdigest(), entry, None)
    assert refs == {('demo', 'sha256:' + 'ab' * 32)}
    golden._download.assert_awaited_once_with(
        f'https://raw.githubusercontent.com/Example-Org/compose_files.v2/{entry["commit"]}/prod/test.yaml'
    )
    with pytest.raises(VerificationError) as err:
        await _compose('00' * 32, entry, None)
    assert err.value.failure.details['reason'] == 'compose_digest'


def test_catalog_compose_comments_and_image_names():
    ref = 'library/demo@sha256:' + 'ab' * 32
    decision = golden._Decision(datetime.fromisoformat('2025-02-01T00:00:00Z'))
    cases = Path(__file__).resolve().parents[2] / 'test-fixtures/golden-compose.json'
    for case in json.loads(cases.read_bytes()):
        text = case['prefix'] + '# ' + ref
        assert (ref not in golden._strip_compose_comments(text)) == case['comment'], (
            case['name']
        )
    golden._check_images(golden._image_refs('docker.io/' + ref), SNAPSHOT, decision)
    with pytest.raises(VerificationError):
        golden._check_images(golden._image_refs(ref), SNAPSHOT, decision)


async def test_cached_compose_rechecks_image_policy(latest):
    raw = b'image: demo@sha256:' + b'cd' * 32
    digest = hashlib.sha256(raw).hexdigest()
    catalog = GoldenMeasurementsCatalog(
        json.dumps(SNAPSHOT).encode(), b'{}', compose_files=[raw]
    )
    verifier = create_default_golden_measurements_verifier(catalog=catalog)
    images = await verifier._load_compose(digest, {})
    golden._check_images(
        images, SNAPSHOT, golden._Decision(datetime(2025, 1, 31, tzinfo=UTC))
    )
    with pytest.raises(VerificationError, match='image'):
        golden._check_images(
            await verifier._load_compose(digest, {}),
            SNAPSHOT,
            golden._Decision(datetime(2025, 2, 1, tzinfo=UTC)),
        )
    latest.assert_not_awaited()


async def test_revocation_invalidates_cached_session_before_chat(monkeypatch):
    from nearai_inference_sdk.core import inference_client

    from .support.gateway import MESSAGES, MODEL, Gateway

    document = (
        Path(__file__).resolve().parents[2] / 'test-fixtures/golden-boot.json'
    ).read_bytes()
    monkeypatch.setattr(golden.Verifier, 'production', Mock())
    monkeypatch.setattr(golden.Bundle, 'from_json', Mock())
    g = GoldenMeasurementsCatalog(document, b'{}')
    assert g.digest == hashlib.sha256(document).hexdigest()
    gateway = Gateway()
    gateway.install(monkeypatch)
    clock = datetime.fromisoformat('2025-01-31T23:59:59Z')
    monkeypatch.setattr(inference_client, 'time', lambda: clock.timestamp())
    monkeypatch.setattr(
        golden, '_check', lambda *args: check(digest='cd', when=clock.isoformat())
    )
    verifier = create_default_golden_measurements_verifier(catalog=g)
    async with gateway.client(golden_measurements=verifier) as client:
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
    with pytest.raises(ValueError, match='Golden Measurements URL'):
        create_default_golden_measurements_verifier(url=url)


async def test_custom_catalog_url_uses_same_query_and_verification_on_refresh(
    monkeypatch,
):
    import httpx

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
    monkeypatch.setattr(golden, '_check', Mock())
    gw = Gateway()
    gw.install(monkeypatch)
    policy = Mock(wraps=golden.Identity)
    monkeypatch.setattr(golden, 'Identity', policy)
    online = create_default_golden_measurements_verifier(
        url=base + query + '#local', certificate_identity=identity
    )
    async with gw.client(
        headers={'x-client-header': 'test'}, golden_measurements=online
    ) as client:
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
    fixed = GoldenMeasurementsCatalog(document, b'{}', certificate_identity=identity)
    assert fixed.digest == hashlib.sha256(document).hexdigest()
    with pytest.raises(VerificationError) as exc:
        GoldenMeasurementsCatalog(document, b'{}')
    assert exc.value.failure.details['reason'] == 'snapshot'


async def test_client_refreshes_shared_online_verifier_in_parallel(
    monkeypatch, latest, verified_attestations
):
    from .support.gateway import MODEL, Gateway

    gateway, model = verified_attestations
    verifier = create_default_golden_measurements_verifier()
    await verify_golden_measurements(gateway, [model], verifier=verifier)
    gw = Gateway()
    gw.install(monkeypatch)
    monkeypatch.setattr(golden, '_check', Mock())
    async with gw.client(golden_measurements=verifier) as client:
        await client.verify(MODEL)
        latest.assert_awaited_once()

        # Neither operation can finish until both refreshes have started.
        barrier = asyncio.Barrier(2)
        attest = client._attestation

        async def refresh_attestation(*args, **kwargs):
            await barrier.wait()
            return await attest(*args, **kwargs)

        async def refresh_catalog(*args):
            await barrier.wait()
            return latest.return_value

        monkeypatch.setattr(client, '_attestation', refresh_attestation)
        latest.side_effect = refresh_catalog
        async with asyncio.timeout(5):
            await client.verify(MODEL, force_refresh=True)
        assert gw.gateway_requests == latest.await_count == 2


async def test_refresh_both_and_retry_cached_mismatch_once(
    monkeypatch, catalog, latest
):
    from .support.gateway import MODEL, Gateway

    fixtures = Path(__file__).resolve().parents[2] / 'test-fixtures'
    check = Mock()
    monkeypatch.setattr(golden, '_check', check)
    gw = Gateway()
    gw.install(monkeypatch)
    online = create_default_golden_measurements_verifier()
    async with gw.client(golden_measurements=online) as client:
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
    fixed = create_default_golden_measurements_verifier(catalog=catalog)
    async with gw.client(golden_measurements=fixed) as client:
        await client.verify(MODEL)
        before = gw.gateway_requests
        result = await client.verify(MODEL, force_refresh=True)
        assert gw.gateway_requests == before + 1
        assert result.golden_measurements['digest'] == catalog.digest
        latest.assert_not_called()
