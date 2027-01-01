import asyncio
import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime
from unittest.mock import AsyncMock, Mock

import httpx
import openai
import pytest

from nearai_inference_sdk import (
    GatewayTlsBinding,
    InferenceClient,
    MeasuredDeployment,
    RuntimeMeasurements,
    VerificationError,
    VerifiedComposeManagerAttestation,
    VerifiedGatewayAttestation,
    VerifiedModelAttestation,
)
from nearai_inference_sdk.core import golden_measurements as golden
from nearai_inference_sdk.core import inference_client
from nearai_inference_sdk.core.golden_measurements import (
    GoldenMeasurementsCatalog,
    GoldenMeasurementsVerifier,
    _check,
    _compose,
    _compose_url,
    _parse,
    create_default_golden_measurements_verifier,
    verify_golden_measurements,
)
from nearai_inference_sdk.types.golden_measurements import (
    GoldenMeasurementsReport,
    GoldenMeasurementsResult,
)

from .support.attestation import (
    BOOT_MEASUREMENTS,
    create_gateway_attestation,
    create_model_attestation,
)
from .support.gateway import MESSAGES, MODEL, Gateway
from .support.paths import SHARED_FIXTURES

DOCUMENT = (SHARED_FIXTURES / 'golden-boot.json').read_bytes()
SNAPSHOT = _parse(DOCUMENT)
FIRST = (SHARED_FIXTURES / 'golden-managed-build.yaml').read_bytes()
SECOND = b'services: {}\r\n'
MIXED = (SHARED_FIXTURES / 'golden-mixed-images.yaml').read_bytes()
COMPOSE_DIGESTS = sorted(hashlib.sha256(raw).hexdigest() for raw in (FIRST, SECOND))
INSTANCE_ID = '44' * 20
VM = '{"cpu_count":4,"memory_size":8589934592,"qemu_version":"9","num_gpus":1}'
MEASURED = RuntimeMeasurements(
    app_id='11' * 20, mr_kms='33' * 32, os_image_hash='55' * 32
)
GATEWAY_MEASURED = replace(MEASURED, app_id='22' * 20, os_image_hash='66' * 32)
SNP_VM = (SHARED_FIXTURES / 'golden-snp-vm.json').read_text()
SNP_MEASURED = RuntimeMeasurements(
    app_id=MEASURED.app_id, snp_launch_measurement='01' * 48
)


def check(
    *,
    digest='ab',
    text=None,
    vm=VM,
    boot=BOOT_MEASUREMENTS,
    measurements=MEASURED,
    when='2025-02-01T00:00:00Z',
):
    if text is None:
        text = 'image: ${IMAGE:-docker.io/library/Demo:tag@sha256:' + digest * 32 + '}'
    deployment = MeasuredDeployment(
        app_compose=json.dumps({'docker_compose_file': text}),
        runtime_measurements=measurements,
    )
    _check(
        SNAPSHOT,
        'inference',
        boot,
        deployment,
        vm,
        golden._Decision(datetime.fromisoformat(when).astimezone(UTC)),
    )


APPS = json.loads((SHARED_FIXTURES / 'golden-apps.json').read_bytes())
APPS_SNAPSHOT = _parse(
    json.dumps(
        json.loads(DOCUMENT) | {k: APPS[k] for k in ('apps', 'kms_roots')}
    ).encode()
)


def app_compose(digest='ab'):
    return json.dumps({'docker_compose_file': 'image: demo@sha256:' + digest * 32})


def with_app_compose(attestation, compose):
    return replace(
        attestation,
        report=replace(attestation.report, app_compose=compose),
        deployment=replace(attestation.deployment, app_compose=compose),
    )


@pytest.fixture
def verified_attestations():
    compose = app_compose()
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
            deployment=replace(deployment, runtime_measurements=GATEWAY_MEASURED),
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


def snp_model(model):
    return replace(
        model,
        boot_measurements=None,
        report=replace(model.report, vm_config=SNP_VM),
        deployment=replace(model.deployment, runtime_measurements=SNP_MEASURED),
    )


def compose_up(path, raw):
    return {
        'action': 'compose_up',
        'file': path,
        'file_sha256': hashlib.sha256(raw).hexdigest(),
        'timestamp': '2025-01-31T00:00:00Z',
    }


def managed_model(model, *actions, manager_instance_id=INSTANCE_ID):
    if not actions:
        actions = compose_up('prod/0.yaml', FIRST), compose_up('prod/1.yaml', SECOND)
    manager = VerifiedComposeManagerAttestation(
        actions=actions,
        runtime_measurements=replace(MEASURED, instance_id=manager_instance_id),
        tcb_status='UpToDate',
        advisory_ids=(),
    )
    runtime = replace(model.deployment.runtime_measurements, instance_id=INSTANCE_ID)
    deployment = replace(
        model.deployment, runtime_measurements=runtime, compose_manager=manager
    )
    return replace(model, deployment=deployment)


@pytest.fixture
def make_catalog(monkeypatch):
    monkeypatch.setattr(golden.Verifier, 'production', Mock())
    monkeypatch.setattr(golden.Bundle, 'from_json', Mock())

    def make(files=None, *, document=DOCUMENT):
        return GoldenMeasurementsCatalog.from_signed(
            catalog_json=document, signature_bundle=b'{}', compose_files=files
        )

    return make


@pytest.fixture
def catalog(make_catalog):
    return make_catalog()


@pytest.fixture
def latest(monkeypatch, catalog):
    fetch = AsyncMock(return_value=catalog)
    monkeypatch.setattr(golden, '_latest', fetch)
    return fetch


@pytest.fixture
def download(monkeypatch):
    fetch = AsyncMock()
    monkeypatch.setattr(golden, '_download', fetch)
    return fetch


@pytest.fixture
def offline_catalog(make_catalog, latest, download):
    yield make_catalog
    download.assert_not_awaited()
    latest.assert_not_awaited()


@pytest.fixture
def clock(monkeypatch):
    clock = Mock(wraps=datetime)
    clock.now.return_value = datetime.fromisoformat('2025-01-31T23:59:59Z')
    monkeypatch.setattr(golden, 'datetime', clock)
    monkeypatch.setattr(inference_client, 'time', lambda: clock.now().timestamp())
    return clock


def install_gateway(monkeypatch, *, kind='provider_tee', digest='ab'):
    gw = Gateway(kind=kind)
    gw.install(monkeypatch)
    compose = app_compose(digest)

    # Add the fixture measurements after ordinary quote verification.
    def measured(verify, runtime):
        async def verify_with_measurements(*args, **kwargs):
            result = await verify(*args, **kwargs)
            return replace(
                result,
                report=replace(result.report, vm_config=VM, app_compose=compose),
                deployment=MeasuredDeployment(
                    app_compose=compose, runtime_measurements=runtime
                ),
                boot_measurements=BOOT_MEASUREMENTS,
            )

        return verify_with_measurements

    for name, runtime in [
        ('verify_gateway_attestation', GATEWAY_MEASURED),
        ('verify_model_attestation', MEASURED),
    ]:
        monkeypatch.setattr(
            inference_client, name, measured(getattr(inference_client, name), runtime)
        )
    return gw


def test_rejects_invalid_signatures_before_reading_the_schema_version():
    with pytest.raises(VerificationError) as exc:
        GoldenMeasurementsCatalog.from_signed(b'{"schema_version":2}', b'{}')
    assert exc.value.failure.details['reason'] == 'signature'


def test_checks_the_signed_schema_before_decoding_v1_fields():
    newer = b'{"schema_version":2,"published_at":{}}'
    with pytest.raises(VerificationError) as exc:
        _parse(newer)
    assert exc.value.failure.code == 'policy.golden_measurements'
    assert exc.value.failure.details == {
        'reason': 'unsupported_schema_version',
        'actual': 2,
        'supported': [1],
    }


@pytest.mark.parametrize(
    'document',
    [
        b'{}',
        b'{"schema_version":"2"}',
        b'{"schema_version":0}',
        b'{"schema_version":1}',
    ],
)
def test_rejects_incomplete_or_invalid_snapshot(document):
    with pytest.raises(VerificationError, match='snapshot'):
        _parse(document)


@pytest.mark.parametrize(
    'options',
    [
        {'url': 'https://example.org/catalog.json'},
        {'certificate_identity': 'custom'},
        {'catalog_cache_time_to_live_ms': 0},
    ],
)
def test_fixed_catalog_rejects_online_options(catalog, options):
    with pytest.raises(ValueError, match='catalog or online'):
        create_default_golden_measurements_verifier(catalog=catalog, **options)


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
    base = 'http://127.0.0.1:8080/a%2Fb/catalog.json'
    query = '?channel=one%2Btwo&revision=42'
    identity = 'https://example.org/publish'
    document = DOCUMENT.replace(
        golden._PRODUCTION_CERTIFICATE_IDENTITY.encode(), identity.encode()
    )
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
    gw = install_gateway(monkeypatch)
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


def test_fixed_catalog_requires_the_configured_signing_identity(make_catalog):
    identity = 'https://example.org/publish'
    document = DOCUMENT.replace(
        golden._PRODUCTION_CERTIFICATE_IDENTITY.encode(), identity.encode()
    )
    fixed = GoldenMeasurementsCatalog.from_signed(
        document, b'{}', certificate_identity=identity
    )
    assert fixed.digest == hashlib.sha256(document).hexdigest()
    with pytest.raises(VerificationError) as exc:
        make_catalog(document=document)
    assert exc.value.failure.details['reason'] == 'snapshot'


def test_rejects_tag_only_service_beside_approved_digest():
    with pytest.raises(VerificationError) as exc:
        check(text=MIXED.decode())
    assert exc.value.failure.details['reason'] == 'image'


@pytest.mark.parametrize(
    'case',
    json.loads((SHARED_FIXTURES / 'golden-boot-services.json').read_bytes()),
    ids=lambda case: case['name'],
)
async def test_manager_evidence_depends_on_boot_service_images(
    verified_attestations, catalog, case
):
    gateway, model = verified_attestations
    compose = json.dumps({'docker_compose_file': case['compose']})
    model = with_app_compose(model, compose)
    if case['requires_manager']:
        with pytest.raises(VerificationError) as exc:
            await verify_golden_measurements(gateway, [model], catalog)
        assert exc.value.failure.details == {'reason': 'missing_manager'}
    else:
        result = await verify_golden_measurements(gateway, [model], catalog)
        assert result['models'] == [{'boot': 'verified', 'mr_kms': 'verified'}]


@pytest.mark.parametrize(
    ('digest', 'when'), [('ab', '2025-01-01T04:00:00Z'), ('cd', '2025-01-31T23:59:59Z')]
)
def test_golden_boot_matches_at_valid_from_and_before_revocation(digest, when):
    check(digest=digest, when=when)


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


@pytest.mark.parametrize('case', APPS['cases'], ids=lambda case: case['name'])
def test_app_table_binds_app_ids_to_role_platform_and_kms_root(case):
    snp = case['platform'] == 'snp'
    measurements = replace(
        SNP_MEASURED if snp else MEASURED,
        app_id=case['app_id'],
        mr_kms=case['mr_kms'],
        **({} if snp or case['kind'] == 'inference' else {'os_image_hash': '66' * 32}),
    )
    deployment = MeasuredDeployment(
        app_compose=app_compose(), runtime_measurements=measurements
    )
    args = (
        APPS_SNAPSHOT,
        case['kind'],
        None if snp else BOOT_MEASUREMENTS,
        deployment,
        SNP_VM if snp else VM,
        golden._Decision(datetime.fromisoformat(case['at'])),
    )
    if case['reason'] is None:
        _check(*args)
        return
    with pytest.raises(VerificationError) as err:
        _check(*args)
    assert err.value.failure.details['reason'] == case['reason']


@pytest.mark.parametrize(
    'tables',
    [{'apps': {}}, {'apps': [], 'kms_roots': {}}, {'apps': {}, 'kms_roots': []}],
    ids=['no-roots', 'apps-not-an-object', 'roots-not-an-object'],
)
def test_rejects_an_app_table_without_valid_kms_roots(tables):
    with pytest.raises(VerificationError, match='snapshot'):
        _parse(json.dumps(json.loads(DOCUMENT) | tables).encode())


def test_app_table_revocation_is_rechecked_after_the_match():
    decision = golden._Decision(datetime.fromisoformat('2025-02-14T23:59:59Z'))
    deployment = MeasuredDeployment(
        app_compose=app_compose(),
        runtime_measurements=replace(MEASURED, app_id='88' * 20),
    )
    _check(APPS_SNAPSHOT, 'inference', BOOT_MEASUREMENTS, deployment, VM, decision)
    with pytest.raises(VerificationError) as err:
        decision.finish()
    assert err.value.failure.details['reason'] == 'keys'


def test_snp_matches_one_active_launch_digest_and_vm_shape():
    check(boot=None, measurements=SNP_MEASURED, vm=SNP_VM)


@pytest.mark.parametrize(
    ('change', 'reason'),
    [
        ({'measurements': replace(SNP_MEASURED, app_id=None)}, 'keys'),
        (
            {'measurements': replace(SNP_MEASURED, snp_launch_measurement='02' * 48)},
            'shape',
        ),
        (
            {'vm': json.dumps(dict(json.loads(SNP_VM), os_image_hash='66' * 32))},
            'os_image',
        ),
        ({'boot': BOOT_MEASUREMENTS}, 'shape'),
        ({'when': '2025-01-14T23:59:59Z'}, 'shape'),
    ],
    ids=['app-id', 'launch-digest', 'os-image', 'tdx-registers', 'not-yet-active'],
)
def test_snp_rejects_invalid_measurements(change, reason):
    valid = {'boot': None, 'measurements': SNP_MEASURED, 'vm': SNP_VM}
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


@pytest.mark.parametrize('unused', [b'unused', b'\xff'], ids=['extra', 'non-utf8'])
async def test_fixed_compose_files_are_selected_by_content(
    verified_attestations, offline_catalog, unused
):
    gateway, model = verified_attestations
    catalog = offline_catalog([SECOND, unused, FIRST, SECOND])
    result = await verify_golden_measurements(gateway, [managed_model(model)], catalog)
    assert result['models'][0]['compose_manager'] == 'verified'
    assert result['models'][0]['compose_files'] == COMPOSE_DIGESTS


@pytest.mark.parametrize(
    'files',
    [None, [], [FIRST], [SECOND], [FIRST, SECOND.rstrip()], [FIRST, b'services: {}\n']],
    ids=['omitted', 'empty', 'missing-second', 'missing-first', 'trimmed', 'lf'],
)
async def test_fixed_catalog_requires_exact_compose_bytes(
    verified_attestations, offline_catalog, files
):
    gateway, model = verified_attestations
    with pytest.raises(VerificationError) as err:
        await verify_golden_measurements(
            gateway, [managed_model(model)], offline_catalog(files)
        )
    assert err.value.failure.details['reason'] == 'missing_compose_file'


@pytest.mark.parametrize(
    'instance_id', [None, '', '55' * 20], ids=['missing', 'empty', 'mismatched']
)
async def test_manager_requires_matching_instance_id(
    verified_attestations, offline_catalog, instance_id
):
    gateway, model = verified_attestations
    managed = managed_model(model, manager_instance_id=instance_id)
    with pytest.raises(VerificationError) as err:
        await verify_golden_measurements(
            gateway, [managed], offline_catalog([FIRST, SECOND])
        )
    assert err.value.failure.details['reason'] == 'instance_binding'


@pytest.mark.parametrize('reverse', [False, True], ids=['up-down', 'down-up'])
async def test_latest_compose_action_uses_nanosecond_precision(
    verified_attestations, offline_catalog, reverse
):
    gateway, model = verified_attestations
    up = dict(
        compose_up('prod/0.yaml', FIRST), timestamp='2025-01-31T00:00:00.000000900Z'
    )
    down = dict(up, action='compose_down', timestamp='2025-01-31T00:00:00.000000100Z')
    pair = (down, up) if reverse else (up, down)
    managed = managed_model(model, compose_up('prod/1.yaml', SECOND), *pair)
    result = await verify_golden_measurements(
        gateway, [managed], offline_catalog([FIRST, SECOND])
    )
    assert result['models'][0]['compose_files'] == COMPOSE_DIGESTS


async def test_only_active_compose_files_count(verified_attestations, offline_catalog):
    gateway, model = verified_attestations
    first = compose_up('prod/0.yaml', FIRST)
    second = compose_up('prod/1.yaml', SECOND)
    down = dict(first, action='compose_down', timestamp='2025-01-31T00:00:01Z')
    active = managed_model(model, first, down, second)
    result = await verify_golden_measurements(
        gateway, [active], offline_catalog([SECOND])
    )
    assert result['models'][0]['compose_files'] == [second['file_sha256']]

    stopped = managed_model(model, first, down)
    with pytest.raises(VerificationError) as err:
        await verify_golden_measurements(gateway, [stopped], offline_catalog([FIRST]))
    assert err.value.failure.details['reason'] == 'compose_file'


async def test_managed_compose_rejects_tag_only_service(
    verified_attestations, offline_catalog
):
    gateway, model = verified_attestations
    managed = managed_model(model, compose_up('prod/mixed.yaml', MIXED))
    with pytest.raises(VerificationError) as err:
        await verify_golden_measurements(gateway, [managed], offline_catalog([MIXED]))
    assert err.value.failure.details['reason'] == 'image'


@pytest.mark.parametrize(
    'case',
    json.loads((SHARED_FIXTURES / 'golden-managed-pull.json').read_bytes()),
    ids=lambda case: case['name'],
)
def test_managed_compose_image_policy(case):
    def verify():
        images, _ = golden._compose_images(case['compose'], managed=True)
        decision = golden._Decision(datetime.fromisoformat('2025-02-01T00:00:00Z'))
        golden._check_images(images, SNAPSHOT, decision)

    if case['accepted']:
        verify()
    else:
        with pytest.raises(VerificationError) as err:
            verify()
        assert err.value.failure.details['reason'] == 'image'


async def test_revoked_gateway_image_precedes_missing_model_file(
    verified_attestations, offline_catalog
):
    gateway, model = verified_attestations
    with pytest.raises(VerificationError) as err:
        await verify_golden_measurements(
            with_app_compose(gateway, app_compose('cd')),
            [managed_model(model)],
            offline_catalog(),
        )
    assert err.value.failure.details['reason'] == 'image'


async def test_snp_rejects_compose_manager(verified_attestations, offline_catalog):
    gateway, model = verified_attestations
    models = [managed_model(snp_model(model))]
    with pytest.raises(VerificationError) as err:
        await verify_golden_measurements(
            gateway, models, offline_catalog([FIRST, SECOND])
        )
    assert err.value.failure.details['reason'] == 'unsupported_snp_manager'


async def test_online_verifier_downloads_each_compose_file_once(
    verified_attestations, make_catalog, latest, download
):
    gateway, model = verified_attestations
    models = [managed_model(model), snp_model(model)]
    expected = await verify_golden_measurements(
        gateway, models, make_catalog([FIRST, SECOND])
    )
    base = 'https://raw.githubusercontent.com/Example-Org/compose_files.v2/' + 'a' * 40
    download.side_effect = {
        base + '/prod/0.yaml': FIRST,
        base + '/prod/1.yaml': SECOND,
    }.__getitem__
    verifier = create_default_golden_measurements_verifier()
    for _ in range(2):
        assert (
            await verify_golden_measurements(gateway, models, verifier=verifier)
            == expected
        )
    latest.assert_awaited_once()
    assert download.await_count == 2


async def test_online_verifier_rejects_changed_compose_bytes(
    verified_attestations, latest, download
):
    gateway, model = verified_attestations
    download.return_value = FIRST + b'\n'
    with pytest.raises(VerificationError) as err:
        await verify_golden_measurements(gateway, [managed_model(model)])
    assert err.value.failure.details['reason'] == 'compose_digest'
    download.assert_awaited_once()
    latest.assert_awaited_once()


@pytest.mark.parametrize(
    'case',
    json.loads((SHARED_FIXTURES / 'golden-compose-repos.json').read_bytes()),
    ids=lambda case: case['repo'],
)
def test_compose_url_uses_the_signed_github_repository(case):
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


async def test_downloaded_compose_uses_signed_path_and_commit(download):
    digest = hashlib.sha256(FIRST).hexdigest()
    entry = SNAPSHOT['compose_files'][digest]
    download.return_value = FIRST
    refs = await _compose(digest, entry, None)
    assert refs == {('demo', 'sha256:' + 'ab' * 32)}
    download.assert_awaited_once_with(
        f'https://raw.githubusercontent.com/Example-Org/compose_files.v2/{entry["commit"]}/prod/0.yaml'
    )


@pytest.mark.parametrize(
    'case',
    json.loads((SHARED_FIXTURES / 'golden-compose.json').read_bytes()),
    ids=lambda case: case['name'],
)
def test_compose_comments(case):
    ref = 'library/demo@sha256:' + 'ab' * 32
    text = case['prefix'] + '# ' + ref
    assert (ref not in golden._strip_compose_comments(text)) == case['comment']


def test_library_prefix_is_stripped_only_for_docker_hub():
    ref = 'library/demo@sha256:' + 'ab' * 32
    decision = golden._Decision(datetime.fromisoformat('2025-02-01T00:00:00Z'))
    golden._check_images(golden._image_refs('docker.io/' + ref), SNAPSHOT, decision)
    with pytest.raises(VerificationError, match='image'):
        golden._check_images(golden._image_refs(ref), SNAPSHOT, decision)


async def test_cached_compose_rechecks_image_policy(
    verified_attestations, offline_catalog, clock
):
    gateway, model = verified_attestations
    raw = b'image: demo@sha256:' + b'cd' * 32
    action = compose_up('prod/0.yaml', raw)
    document = json.loads(DOCUMENT)
    entries = document['compose_files']
    entries[action['file_sha256']] = entries.pop(hashlib.sha256(FIRST).hexdigest())
    catalog = offline_catalog([raw], document=json.dumps(document).encode())
    verifier = create_default_golden_measurements_verifier(catalog=catalog)
    models = [managed_model(model, action)]
    await verify_golden_measurements(gateway, models, verifier=verifier)
    clock.now.return_value = datetime.fromisoformat('2025-02-01T00:00:00Z')
    with pytest.raises(VerificationError, match='image'):
        await verify_golden_measurements(gateway, models, verifier=verifier)


async def test_standalone_online_and_fixed_reports_agree(
    latest, verified_attestations, catalog
):
    gateway, model = verified_attestations
    result = await verify_golden_measurements(gateway, [model])
    latest.assert_awaited_once_with(
        golden._PRODUCTION_CATALOG_URL,
        golden._PRODUCTION_CATALOG_URL + '.sigstore.json',
        golden._PRODUCTION_CERTIFICATE_IDENTITY,
    )
    report = {'boot': 'verified', 'mr_kms': 'verified'}
    assert catalog.digest == hashlib.sha256(DOCUMENT).hexdigest()
    assert result == {
        'schema_version': 1,
        'digest': catalog.digest,
        'published_at': SNAPSHOT['published_at'],
        'gateway': report,
        'models': [report],
    }
    assert await verify_golden_measurements(gateway, (model,), catalog) == result
    latest.assert_awaited_once()


@pytest.mark.parametrize(
    'models', [[], (model for model in ())], ids=['list', 'generator']
)
async def test_standalone_rejects_empty_models_before_download_or_custom_verification(
    verified_attestations, catalog, latest, models
):
    gateway, _ = verified_attestations
    custom = Mock()
    for verify, options in (
        (verify_golden_measurements, {'catalog': catalog}),
        (verify_golden_measurements, {}),
        (verify_golden_measurements, {'verifier': custom}),
        (create_default_golden_measurements_verifier(catalog=catalog), {}),
        (create_default_golden_measurements_verifier(), {}),
    ):
        with pytest.raises(VerificationError) as exc:
            await verify(gateway, models, **options)
        assert exc.value.failure.code == 'policy.model_attestation_required'
    custom.assert_not_called()
    latest.assert_not_called()


async def test_standalone_reports_mr_kms_by_platform(
    verified_attestations, offline_catalog
):
    gateway, model = verified_attestations
    models = [model, snp_model(model)]
    result = await verify_golden_measurements(gateway, models, offline_catalog())
    assert result['gateway']['mr_kms'] == 'verified'
    assert [r['mr_kms'] for r in result['models']] == ['verified', 'unavailable']


async def test_standalone_checks_the_second_model_boot(
    verified_attestations, offline_catalog
):
    gateway, model = verified_attestations
    models = [model, replace(model, boot_measurements=None)]
    with pytest.raises(VerificationError) as exc:
        await verify_golden_measurements(gateway, models, offline_catalog())
    assert exc.value.failure.details['reason'] == 'shape'


@pytest.mark.parametrize('app_id', [None, '00' * 20], ids=['missing', 'mismatched'])
async def test_standalone_checks_the_second_model_app_id(
    verified_attestations, offline_catalog, app_id
):
    gateway, model = verified_attestations
    runtime = replace(MEASURED, app_id=app_id)
    invalid = replace(
        model, deployment=replace(model.deployment, runtime_measurements=runtime)
    )
    with pytest.raises(VerificationError) as exc:
        await verify_golden_measurements(gateway, [model, invalid], offline_catalog())
    assert exc.value.failure.details['reason'] == 'keys'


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
    with pytest.raises(VerificationError, match='shape'):
        await verify_golden_measurements(
            replace(gateway, boot_measurements=None), [model], verifier=verifier
        )
    assert latest.await_count == 2


async def test_zero_ttl_fetches_a_catalog_per_call(latest, verified_attestations):
    gateway, model = verified_attestations
    uncached = create_default_golden_measurements_verifier(
        catalog_cache_time_to_live_ms=0
    )
    for _ in range(2):
        await verify_golden_measurements(gateway, [model], verifier=uncached)
    assert latest.await_count == 2


async def test_cached_catalog_rechecks_same_evidence_at_revocation(
    clock, latest, verified_attestations
):
    gateway, model = verified_attestations
    model = with_app_compose(model, app_compose('cd'))
    verifier = create_default_golden_measurements_verifier()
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
    latest.assert_not_called()


async def test_standalone_rejects_catalog_with_verifier(
    latest, verified_attestations, catalog
):
    gateway, model = verified_attestations
    with pytest.raises(ValueError, match='catalog or verifier'):
        await verify_golden_measurements(gateway, [model], catalog, verifier=Mock())
    latest.assert_not_called()


@pytest.mark.parametrize('rejected', [None, False])
async def test_standalone_rejects_invalid_verifier_result(
    latest, verified_attestations, rejected
):
    gateway, model = verified_attestations
    with pytest.raises(VerificationError, match='invalid_result'):
        await verify_golden_measurements(
            gateway, [model], verifier=AsyncMock(return_value=rejected)
        )
    latest.assert_not_called()


async def test_standalone_propagates_verifier_error(latest, verified_attestations):
    gateway, model = verified_attestations
    failure = RuntimeError('rejected')
    with pytest.raises(RuntimeError) as exc:
        await verify_golden_measurements(
            gateway, [model], verifier=AsyncMock(side_effect=failure)
        )
    assert exc.value is failure
    latest.assert_not_called()


async def test_golden_disabled_without_catalog_requests(monkeypatch, latest):
    gw = install_gateway(monkeypatch)
    async with gw.client() as client:
        result = await client.verify(MODEL)
        assert not hasattr(result, 'golden_measurements')
        assert result.models
    latest.assert_not_called()


async def test_default_golden_verifiers_cache_catalogs_independently(
    monkeypatch, latest
):
    gw = install_gateway(monkeypatch)
    async with gw.client(
        golden_measurements=create_default_golden_measurements_verifier()
    ) as first:
        await first.verify(MODEL)
        await first.verify('another-model')
        latest.assert_awaited_once()

    async with gw.client(
        golden_measurements=create_default_golden_measurements_verifier()
    ) as second:
        await second.verify(MODEL)
        assert latest.await_count == 2


def test_client_does_not_expose_golden_measurements():
    with pytest.raises(TypeError, match='golden_measurements'):
        InferenceClient(golden_measurements=True)


@pytest.mark.parametrize('provider, supported', [('vllm', False), ('chutes', True)])
@pytest.mark.parametrize('custom', [False, True])
async def test_client_rejects_gateway_only_before_chat(
    monkeypatch, catalog, provider, supported, custom
):
    gw = Gateway(kind='gateway')
    gw.metadata = {'providerType': provider, 'attestationSupported': supported}
    gw.install(monkeypatch)
    verifier = (
        Mock()
        if custom
        else create_default_golden_measurements_verifier(catalog=catalog)
    )
    async with gw.client(e2ee=False, golden_measurements=verifier) as client:
        with pytest.raises(VerificationError) as exc:
            await client.send(
                httpx.Request(
                    'POST',
                    client.base_url + 'chat/completions',
                    json={'model': MODEL, 'messages': MESSAGES},
                )
            )
    assert exc.value.failure.code == 'policy.model_attestation_required'
    assert gw.gateway_requests == 1
    assert not gw.model_requests and not gw.completion_requests
    if custom:
        verifier.assert_not_called()


async def test_client_custom_verifier_rejects_cached_attestations_without_retry(
    monkeypatch, latest, verified_attestations, catalog
):
    gateway, model = verified_attestations
    expected = await verify_golden_measurements(gateway, [model], catalog)
    gw = Gateway()
    gw.install(monkeypatch)
    verifier = AsyncMock(return_value=expected)
    verifier.__bool__.return_value = False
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
    gw = install_gateway(monkeypatch, kind=kind)
    gw.model_report_count = 2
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


async def test_revocation_invalidates_cached_session_before_chat(
    monkeypatch, catalog, clock
):
    gateway = install_gateway(monkeypatch, digest='cd')
    verifier = create_default_golden_measurements_verifier(catalog=catalog)
    async with gateway.client(golden_measurements=verifier) as client:
        await client.verify(MODEL)
        await client.verify(MODEL)
        assert gateway.gateway_requests == 1
        clock.now.return_value = datetime.fromisoformat('2025-02-01T00:00:00Z')
        with pytest.raises(openai.APIConnectionError) as error:
            await client.chat.completions.create(model=MODEL, messages=MESSAGES)
        cause = error.value.__cause__
        assert isinstance(cause, VerificationError)
        assert cause.failure.code == 'policy.golden_measurements'
        assert cause.failure.details['reason'] == 'image'
        assert gateway.gateway_requests == 2
        assert not gateway.completion_requests


async def test_client_refreshes_shared_online_verifier_in_parallel(
    monkeypatch, latest, verified_attestations
):
    gateway, model = verified_attestations
    verifier = create_default_golden_measurements_verifier()
    await verify_golden_measurements(gateway, [model], verifier=verifier)
    gw = install_gateway(monkeypatch)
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


async def test_online_force_refresh_updates_attestations_and_catalog(
    monkeypatch, catalog, latest
):
    gw = install_gateway(monkeypatch)
    online = create_default_golden_measurements_verifier()
    async with gw.client(golden_measurements=online) as client:
        for step in json.loads((SHARED_FIXTURES / 'golden-refresh.json').read_text()):
            result = await client.verify(MODEL, force_refresh=step['force'])
            assert result.golden_measurements is not None
            summary: GoldenMeasurementsResult = result.golden_measurements
            report: GoldenMeasurementsReport = summary['gateway']
            assert summary['digest'] == catalog.digest
            assert report['boot'] == 'verified'
            latest.assert_awaited_with(
                golden._PRODUCTION_CATALOG_URL,
                golden._PRODUCTION_CATALOG_URL + '.sigstore.json',
                golden._PRODUCTION_CERTIFICATE_IDENTITY,
            )
            assert latest.await_count == step['catalogs']
            assert gw.gateway_requests == step['attestations']


async def test_cached_mismatch_refreshes_both_inputs_once(monkeypatch, latest, clock):
    gw = install_gateway(monkeypatch, digest='cd')
    online = create_default_golden_measurements_verifier()
    async with gw.client(golden_measurements=online) as client:
        await client.verify(MODEL)
        assert latest.await_count == gw.gateway_requests == 1
        clock.now.return_value = datetime.fromisoformat('2025-02-01T00:00:00Z')
        with pytest.raises(VerificationError, match='image'):
            await client.verify(MODEL)
        assert latest.await_count == gw.gateway_requests == 2


async def test_fixed_force_refresh_updates_only_attestations(
    monkeypatch, catalog, latest
):
    gw = install_gateway(monkeypatch)
    fixed = create_default_golden_measurements_verifier(catalog=catalog)
    async with gw.client(golden_measurements=fixed) as client:
        await client.verify(MODEL)
        before = gw.gateway_requests
        result = await client.verify(MODEL, force_refresh=True)
        assert gw.gateway_requests == before + 1
        assert result.golden_measurements['digest'] == catalog.digest
        latest.assert_not_called()
