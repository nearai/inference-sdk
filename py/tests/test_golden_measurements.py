import asyncio
import hashlib
import json
from dataclasses import replace
from datetime import UTC, datetime
from unittest.mock import AsyncMock, Mock

import pytest

from nearai_inference_sdk import (
    ChatCompletionOptions,
    GatewayTlsBinding,
    GoldenMeasurementsCatalog,
    GoldenMeasurementsReport,
    GoldenMeasurementsResult,
    GoldenMeasurementsVerifier,
    InferenceClient,
    MeasuredDeployment,
    RuntimeMeasurements,
    VerificationError,
    VerifiedComposeManagerAttestation,
    VerifiedGatewayAttestation,
    VerifiedModelAttestation,
    create_chat_completion,
    create_default_golden_measurements_verifier,
    fetch_golden_measurements_catalog,
    verify_deployment,
    verify_golden_measurements,
)
from nearai_inference_sdk.deployment import models as candidates
from nearai_inference_sdk.deployment import session
from nearai_inference_sdk.golden import compose, match, policy, signed_catalog, source
from nearai_inference_sdk.golden import verifier as golden
from nearai_inference_sdk.golden.source import _compose_url
from nearai_inference_sdk.transport.verification import FetchResponse

from .support.attestation import (
    BOOT_MEASUREMENTS,
    boot_log,
    create_gateway_attestation,
    create_model_attestation,
)
from .support.gateway import MESSAGES, MODEL, Gateway
from .support.paths import SHARED_FIXTURES

DOCUMENT = (SHARED_FIXTURES / 'golden-boot.json').read_bytes()
SNAPSHOT = json.loads(DOCUMENT)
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
    match.check_boot(
        SNAPSHOT,
        'inference',
        boot,
        deployment,
        vm,
        policy.Decision(datetime.fromisoformat(when).astimezone(UTC)),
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
    monkeypatch.setattr(signed_catalog.Verifier, 'production', Mock())
    monkeypatch.setattr(signed_catalog.Bundle, 'from_json', Mock())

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
    monkeypatch.setattr(source, '_download', fetch)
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
    monkeypatch.setattr(match, 'datetime', clock)
    monkeypatch.setattr(session, 'time', lambda: clock.now().timestamp())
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

    for module, name, runtime in [
        (session, 'verify_gateway_attestation', GATEWAY_MEASURED),
        (candidates, 'verify_model_attestation', MEASURED),
    ]:
        monkeypatch.setattr(module, name, measured(getattr(module, name), runtime))
    return gw


def test_rejects_invalid_signatures_before_reading_the_schema_version():
    with pytest.raises(VerificationError) as exc:
        GoldenMeasurementsCatalog.from_signed(b'{"schema_version":2}', b'{}')
    assert exc.value.failure.details['reason'] == 'signature'


@pytest.mark.parametrize('version', [b'2', b'2.0'])
def test_checks_the_signed_schema_before_decoding_v1_fields(make_catalog, version):
    newer = b'{"schema_version":' + version + b',"published_at":{}}'
    with pytest.raises(VerificationError) as exc:
        make_catalog(document=newer)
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
        b'{"schema_version":1.5}',
        b'{"schema_version":9007199254740992}',
        b'{"schema_version":1}',
    ],
)
def test_rejects_incomplete_or_invalid_snapshot(make_catalog, document):
    with pytest.raises(VerificationError, match='snapshot'):
        make_catalog(document=document)


@pytest.mark.parametrize(
    'case',
    json.loads((SHARED_FIXTURES / 'golden-invalid-snapshots.json').read_bytes()),
    ids=lambda case: case['field'],
)
def test_invalid_signed_v1_field_is_a_snapshot_error(make_catalog, case):
    def replace_field(fields):
        if case['field'] in fields:
            fields[case['field']] = case['replace']
        return fields

    document = json.loads(DOCUMENT, object_hook=replace_field)
    with pytest.raises(VerificationError) as exc:
        make_catalog(document=json.dumps(document).encode())
    assert exc.value.failure.details['reason'] == 'snapshot'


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
    [''] + json.loads((SHARED_FIXTURES / 'golden-invalid-urls.json').read_bytes()),
)
def test_rejects_invalid_golden_url(url):
    with pytest.raises(ValueError, match='Golden Measurements URL'):
        create_default_golden_measurements_verifier(url=url)


@pytest.mark.parametrize('ttl', [-1, float('nan'), float('inf')])
def test_rejects_invalid_catalog_ttl(ttl):
    with pytest.raises(ValueError, match='cache lifetime'):
        create_default_golden_measurements_verifier(catalog_cache_time_to_live_ms=ttl)


def test_rejects_boolean_catalog_ttl():
    with pytest.raises(TypeError, match='cache lifetime'):
        create_default_golden_measurements_verifier(catalog_cache_time_to_live_ms=True)


async def test_partial_download_stops_before_signature_verification(
    monkeypatch, verified_attestations
):
    material = AsyncMock(return_value=FetchResponse(status=206, body=b'{}'))
    monkeypatch.setattr(source, 'fetch_material', material)
    signature = Mock()
    monkeypatch.setattr(signed_catalog.Verifier, 'production', signature)
    gateway, model = verified_attestations
    verifier = create_default_golden_measurements_verifier(
        url='https://example.org/catalog.json'
    )
    with pytest.raises(VerificationError) as exc:
        await verifier(gateway, [model])
    assert exc.value.failure.details == {'reason': 'unavailable'}
    assert material.await_count == 2
    signature.assert_not_called()


async def test_default_source_downloads_only_the_catalog_and_bundle(
    monkeypatch, verified_attestations, make_catalog
):
    gateway, model = verified_attestations
    material = AsyncMock(
        side_effect=[
            FetchResponse(status=200, body=DOCUMENT),
            FetchResponse(status=200, body=b'{}'),
        ]
    )
    monkeypatch.setattr(source, 'fetch_material', material)
    catalog = await fetch_golden_measurements_catalog(gateway, [model])
    assert catalog.export_materials().compose_files == []
    document = source._PRODUCTION_CATALOG_URL
    assert [call.args[0] for call in material.await_args_list] == [
        document,
        document + '.sigstore.json',
    ]


async def test_custom_catalog_url_uses_same_query_and_verification_on_refresh(
    monkeypatch,
):
    base = 'http://127.0.0.1:8080/a%2Fb/catalog.json'
    query = '?channel=one%2Btwo&revision=42'
    identity = 'https://example.org/publish'
    document = DOCUMENT.replace(
        signed_catalog._PRODUCTION_CERTIFICATE_IDENTITY.encode(), identity.encode()
    )
    requests = []

    async def send(url, **kwargs):
        requests.append(url)
        assert kwargs.get('headers') is None
        body = document if url == base + query else b'{}'
        return FetchResponse(status=200, body=body)

    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', send)
    verifier = Mock()
    monkeypatch.setattr(
        signed_catalog.Verifier, 'production', Mock(return_value=verifier)
    )
    monkeypatch.setattr(signed_catalog.Bundle, 'from_json', Mock())
    gw = install_gateway(monkeypatch)
    policy = Mock(wraps=signed_catalog.Identity)
    monkeypatch.setattr(signed_catalog, 'Identity', policy)
    online = create_default_golden_measurements_verifier(
        url=base + query, certificate_identity=identity
    )
    async with gw.client(
        headers={'x-client-header': 'test'}, golden_measurements=online
    ) as client:
        for _ in range(2):
            result = await client.verify_deployment(MODEL)
            assert (
                result.golden_measurements['digest']
                == hashlib.sha256(document).hexdigest()
            )
        expected = [base + query, base + '.sigstore.json' + query]
        assert sorted(requests) == sorted(expected)
        verifier.verify_artifact.side_effect = ValueError
        with pytest.raises(VerificationError) as exc:
            await client.verify_deployment(MODEL, force_refresh=True)
        assert exc.value.failure.details['reason'] == 'signature'
        assert sorted(requests) == sorted(expected * 2)
        assert policy.call_count == 2
        for call in policy.call_args_list:
            assert call.kwargs == {
                'identity': identity,
                'issuer': signed_catalog._ISSUER,
            }


def test_fixed_catalog_requires_the_configured_signing_identity(make_catalog):
    identity = 'https://example.org/publish'
    document = DOCUMENT.replace(
        signed_catalog._PRODUCTION_CERTIFICATE_IDENTITY.encode(), identity.encode()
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


def test_equivalent_json_numbers_match_the_same_vm():
    check(vm=VM.replace('"cpu_count":4', '"cpu_count":4.0'))


@pytest.mark.parametrize(
    ('change', 'reason'),
    [
        ({'digest': 'cd'}, 'image'),
        ({'digest': 'ef'}, 'image'),
        ({'vm': '{}'}, 'shape'),
        ({'boot': None}, 'shape'),
        ({'boot': replace(BOOT_MEASUREMENTS, rt_mr1=bytes(47))}, 'shape'),
        (
            {
                'boot': replace(BOOT_MEASUREMENTS, rt_mr1=bytes(47)),
                'measurements': replace(MEASURED, os_image_hash=''),
            },
            'os_image',
        ),
        ({'vm': '{}', 'measurements': replace(MEASURED, mr_kms='00' * 32)}, 'keys'),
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


async def test_fixed_compose_files_are_selected_by_content(
    verified_attestations, offline_catalog
):
    gateway, model = verified_attestations
    catalog = offline_catalog([SECOND, b'\xff', FIRST, SECOND])
    result = await verify_golden_measurements(gateway, [managed_model(model)], catalog)
    assert result['models'] == [
        {
            'boot': 'verified',
            'mr_kms': 'verified',
            'compose_manager': 'verified',
            'compose_files': COMPOSE_DIGESTS,
        }
    ]


@pytest.mark.parametrize(
    'files',
    [[SECOND], [FIRST, b'services: {}\n']],
    ids=['missing', 'changed'],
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
    'instance_id',
    [None, '', '55' * 20, '0x' + INSTANCE_ID],
    ids=['missing', 'empty', 'mismatched', 'prefixed'],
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


@pytest.mark.parametrize(
    ('model_id', 'manager_id'),
    [
        ('0x' + INSTANCE_ID, INSTANCE_ID),
        ('0x' + INSTANCE_ID, '0x' + INSTANCE_ID),
        ('0x' + INSTANCE_ID[2:], '0x' + INSTANCE_ID[2:]),
    ],
)
async def test_prefixed_model_instance_id_is_invalid(
    verified_attestations, offline_catalog, model_id, manager_id
):
    gateway, model = verified_attestations
    managed = managed_model(model, manager_instance_id=manager_id)
    runtime = replace(MEASURED, instance_id=model_id)
    managed = replace(
        managed, deployment=replace(managed.deployment, runtime_measurements=runtime)
    )
    with pytest.raises(VerificationError) as err:
        await verify_golden_measurements(
            gateway, [managed], offline_catalog([FIRST, SECOND])
        )
    assert err.value.failure.details == {'reason': 'instance_binding'}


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


@pytest.mark.parametrize(
    'case',
    json.loads((SHARED_FIXTURES / 'golden-action-times.json').read_bytes()),
    ids=lambda case: case['timestamp'],
)
async def test_action_time_controls_downloads(
    verified_attestations, latest, download, case
):
    gateway, model = verified_attestations
    first, second = compose_up('prod/0.yaml', FIRST), compose_up('prod/1.yaml', SECOND)
    down = dict(first, action='compose_down', timestamp=case['timestamp'])
    managed = managed_model(model, first, second, down)
    download.side_effect = lambda url: FIRST if url.endswith(first['file']) else SECOND
    if case.get('invalid'):
        with pytest.raises(VerificationError) as err:
            await verify_golden_measurements(gateway, [managed])
        assert err.value.failure.details == {'reason': 'invalid_evidence'}
        download.assert_not_awaited()
    else:
        result = await verify_golden_measurements(gateway, [managed])
        expected = COMPOSE_DIGESTS if case['active'] else [second['file_sha256']]
        assert result['models'][0]['compose_files'] == expected
        assert download.await_count == len(expected)
    latest.assert_awaited_once()


async def test_selected_file_must_be_utf8_even_inside_comments(
    verified_attestations, offline_catalog
):
    gateway, model = verified_attestations
    raw = SECOND + b'#\xff'
    action = compose_up('prod/0.yaml', raw)
    document = json.loads(DOCUMENT)
    files = document['compose_files']
    files[action['file_sha256']] = files[hashlib.sha256(FIRST).hexdigest()]
    catalog = offline_catalog([raw], document=json.dumps(document).encode())
    with pytest.raises(VerificationError) as exc:
        await verify_golden_measurements(
            gateway, [managed_model(model, action)], catalog
        )
    assert exc.value.failure.details == {'reason': 'image'}


async def test_managed_compose_rejects_tag_only_service_during_verification(
    verified_attestations, latest, download
):
    gateway, model = verified_attestations
    managed = managed_model(model, compose_up('prod/mixed.yaml', MIXED))
    download.return_value = MIXED
    catalog = await fetch_golden_measurements_catalog(gateway, [managed])
    with pytest.raises(VerificationError) as err:
        await verify_golden_measurements(gateway, [managed], catalog)
    assert err.value.failure.details['reason'] == 'image'


@pytest.mark.parametrize(
    'case',
    json.loads((SHARED_FIXTURES / 'golden-managed-pull.json').read_bytes()),
    ids=lambda case: case['name'],
)
def test_managed_compose_image_policy(case):
    def verify():
        images, _ = compose.compose_images(case['compose'], managed=True)
        decision = policy.Decision(datetime.fromisoformat('2025-02-01T00:00:00Z'))
        compose.check_images(images, SNAPSHOT, decision)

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


@pytest.fixture
def managed_evidence(verified_attestations):
    gateway, model = verified_attestations
    return gateway, [managed_model(model, compose_up('prod/0.yaml', FIRST))]


async def test_unknown_active_file_blocks_all_compose_downloads(
    verified_attestations, latest, download
):
    gateway, model = verified_attestations
    valid = managed_model(model, compose_up('prod/0.yaml', FIRST))
    invalid = managed_model(
        model, compose_up('prod/0.yaml', FIRST), compose_up('prod/unknown.yaml', SECOND)
    )
    with pytest.raises(VerificationError) as exc:
        await verify_golden_measurements(gateway, [invalid])
    assert exc.value.failure.details['reason'] == 'compose_file'
    with pytest.raises(VerificationError) as exc:
        await fetch_golden_measurements_catalog(gateway, [valid, invalid])
    assert exc.value.failure.details['reason'] == 'compose_file'
    download.assert_not_awaited()


async def test_first_file_revoked_while_second_downloads(
    verified_attestations, latest, download, make_catalog, clock
):
    gateway, model = verified_attestations
    document = json.loads(DOCUMENT)
    entry = document['compose_files'][hashlib.sha256(FIRST).hexdigest()]
    entry['revoked_at'] = '2025-02-01T00:00:00Z'
    latest.return_value = make_catalog(document=json.dumps(document).encode())

    def fetch(url):
        if url.endswith('/prod/0.yaml'):
            return FIRST
        assert url.endswith('/prod/1.yaml')
        clock.now.return_value = datetime.fromisoformat(entry['revoked_at'])
        return SECOND

    download.side_effect = fetch
    with pytest.raises(VerificationError) as exc:
        await verify_golden_measurements(gateway, [managed_model(model)])
    assert exc.value.failure.details['reason'] == 'compose_file'
    assert download.await_count == 2
    latest.assert_awaited_once()


async def test_compose_retry_keeps_the_verified_catalog(
    monkeypatch, managed_evidence, latest
):
    fetch = AsyncMock(
        side_effect=[
            FetchResponse(status=503, headers={'retry-after': '0'}, body=b''),
            FetchResponse(status=200, body=FIRST),
        ]
    )
    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', fetch)
    await verify_golden_measurements(*managed_evidence)
    latest.assert_awaited_once()
    assert fetch.await_count == 2
    assert fetch.await_args_list[0] == fetch.await_args_list[1]


async def test_concurrent_and_later_calls_share_files_only_within_a_verifier(
    managed_evidence, latest, download
):
    download.return_value = FIRST
    verify = create_default_golden_measurements_verifier()
    other = create_default_golden_measurements_verifier()
    results = await asyncio.gather(
        verify(*managed_evidence), verify(*managed_evidence), other(*managed_evidence)
    )
    assert results[0] == results[1] == results[2]
    assert await verify(*managed_evidence) == await other(*managed_evidence)
    assert latest.await_count == download.await_count == 2


async def test_failed_refresh_preserves_cached_files_until_original_expiry(
    managed_evidence, latest, catalog, download, monkeypatch
):
    now = 0
    monkeypatch.setattr(golden, 'monotonic', lambda: now)
    verify = create_default_golden_measurements_verifier(
        catalog_cache_time_to_live_ms=60_000
    )
    latest.side_effect = [
        catalog,
        policy.golden_error('signature'),
        policy.golden_error('signature'),
        catalog,
    ]
    download.return_value = FIRST
    await verify(*managed_evidence)
    now = 30
    with pytest.raises(VerificationError, match='signature'):
        await verify(*managed_evidence, force_refresh=True)
    await verify(*managed_evidence)
    assert (latest.await_count, download.await_count) == (2, 1)
    now = 60
    with pytest.raises(VerificationError, match='signature'):
        await verify(*managed_evidence)
    assert (latest.await_count, download.await_count) == (3, 1)
    await verify(*managed_evidence)
    await verify(*managed_evidence)
    assert (latest.await_count, download.await_count) == (4, 2)


@pytest.mark.parametrize('reason', ['unavailable', 'compose_digest'])
async def test_failed_file_after_refresh_retries_without_reloading_catalog(
    managed_evidence, latest, download, reason
):
    failure = policy.golden_error(reason) if reason == 'unavailable' else b'changed'
    download.side_effect = [FIRST, failure, FIRST]
    verify = create_default_golden_measurements_verifier()
    await verify(*managed_evidence)
    with pytest.raises(VerificationError) as exc:
        await verify(*managed_evidence, force_refresh=True)
    assert exc.value.failure.details['reason'] == reason
    await verify(*managed_evidence)
    assert (latest.await_count, download.await_count) == (2, 3)


@pytest.mark.parametrize('failure', ['neither', 'old', 'new'])
async def test_late_compose_cannot_change_the_refreshed_catalog(
    managed_evidence, latest, download, catalog, make_catalog, failure
):
    fresh = make_catalog(document=DOCUMENT + b'\n')
    latest.side_effect = [catalog, fresh]
    started, release = asyncio.Event(), asyncio.Event()

    async def fetch(_):
        if download.await_count == 1:
            started.set()
            await release.wait()
            if failure == 'old':
                raise policy.golden_error('unavailable')
        elif download.await_count == 2 and failure == 'new':
            return b'changed'
        return FIRST

    download.side_effect = fetch
    verify = create_default_golden_measurements_verifier()
    async with asyncio.timeout(5):
        previous = asyncio.create_task(verify(*managed_evidence))
        try:
            await started.wait()
            if failure == 'new':
                with pytest.raises(VerificationError, match='compose_digest'):
                    await verify(*managed_evidence, force_refresh=True)
            else:
                result = await verify(*managed_evidence, force_refresh=True)
                assert result['digest'] == fresh.digest
        finally:
            release.set()
        if failure == 'old':
            with pytest.raises(VerificationError, match='unavailable'):
                await previous
        else:
            assert (await previous)['digest'] == catalog.digest
    assert (await verify(*managed_evidence))['digest'] == fresh.digest
    assert latest.await_count == 2
    assert download.await_count == (3 if failure == 'new' else 2)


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


@pytest.mark.parametrize('cancel_first', [True, False])
async def test_cancelled_caller_does_not_interrupt_another_compose_check(
    managed_evidence, latest, download, cancel_first
):
    started, release = asyncio.Event(), asyncio.Event()

    async def fetch(_):
        started.set()
        await release.wait()
        return FIRST

    download.side_effect = fetch
    verify = create_default_golden_measurements_verifier()
    async with asyncio.timeout(5):
        first = asyncio.create_task(verify(*managed_evidence))
        await started.wait()
        second = asyncio.create_task(verify(*managed_evidence))
        await asyncio.sleep(0)
        cancelled, remaining = (first, second) if cancel_first else (second, first)
        cancelled.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled
        release.set()
        assert (await remaining)['models'][0]['compose_manager'] == 'verified'
    latest.assert_awaited_once()
    download.assert_awaited_once()


async def test_failed_compose_download_after_waiter_cancellation_is_not_cached(
    verified_attestations, latest, download
):
    gateway, model = verified_attestations
    models = [managed_model(model, compose_up('prod/0.yaml', FIRST))]
    verifier = create_default_golden_measurements_verifier()
    started = asyncio.Event()
    release = asyncio.Event()
    finished = asyncio.Event()

    async def interrupted(_):
        started.set()
        await release.wait()
        finished.set()
        raise policy.golden_error('unavailable')

    download.side_effect = interrupted
    waiting = asyncio.create_task(verifier(gateway, models))
    await started.wait()
    waiting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await waiting
    release.set()
    await finished.wait()
    download.side_effect = [FIRST]
    await verifier(gateway, models)
    latest.assert_awaited_once()
    assert download.await_count == 2


@pytest.mark.parametrize(
    'operation', [verify_golden_measurements, fetch_golden_measurements_catalog]
)
async def test_rejects_changed_compose_bytes(
    verified_attestations, latest, download, operation
):
    gateway, model = verified_attestations
    download.return_value = FIRST + b'\n'
    with pytest.raises(VerificationError) as err:
        await operation(gateway, [managed_model(model)])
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


@pytest.mark.parametrize(
    'case',
    json.loads((SHARED_FIXTURES / 'golden-compose.json').read_bytes()),
    ids=lambda case: case['name'],
)
def test_compose_comments(case):
    ref = 'library/demo@sha256:' + 'ab' * 32
    text = case['prefix'] + '# ' + ref
    assert (ref not in compose._strip_compose_comments(text)) == case['comment']


def test_library_prefix_is_stripped_only_for_docker_hub():
    ref = 'library/demo@sha256:' + 'ab' * 32
    decision = policy.Decision(datetime.fromisoformat('2025-02-01T00:00:00Z'))
    compose.check_images(compose._image_refs('docker.io/' + ref), SNAPSHOT, decision)
    with pytest.raises(VerificationError, match='image'):
        compose.check_images(compose._image_refs(ref), SNAPSHOT, decision)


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
        source._PRODUCTION_CATALOG_URL,
        source._PRODUCTION_CATALOG_URL + '.sigstore.json',
        signed_catalog._PRODUCTION_CERTIFICATE_IDENTITY,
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
    verified_attestations, offline_catalog, models
):
    gateway, _ = verified_attestations
    catalog = offline_catalog()
    custom = AsyncMock()
    for verify, options in (
        (verify_golden_measurements, {'catalog': catalog}),
        (verify_golden_measurements, {}),
        (verify_golden_measurements, {'verifier': custom}),
        (create_default_golden_measurements_verifier(catalog=catalog), {}),
        (create_default_golden_measurements_verifier(), {}),
        (fetch_golden_measurements_catalog, {}),
    ):
        with pytest.raises(VerificationError) as exc:
            await verify(gateway, models, **options)
        assert exc.value.failure.code == 'policy.model_attestation_required'
    custom.assert_not_called()


async def test_gateway_signer_required_before_network_or_custom_policy(
    verified_attestations, offline_catalog
):
    gateway, model = verified_attestations
    gateway = replace(gateway, signer=replace(gateway.signer, signing_address=''))
    custom = AsyncMock()
    for verify in [
        fetch_golden_measurements_catalog,
        create_default_golden_measurements_verifier(),
    ]:
        with pytest.raises(VerificationError) as err:
            await verify(gateway, [model])
        assert err.value.failure.details == {'reason': 'invalid_evidence'}
    with pytest.raises(VerificationError) as err:
        await verify_golden_measurements(gateway, [model], verifier=custom)
    assert err.value.failure.details == {'reason': 'invalid_evidence'}
    custom.assert_not_called()


async def test_fetch_catalog_leaves_deployment_matching_to_verification(
    verified_attestations, latest, download
):
    gateway, model = verified_attestations
    runtime = replace(MEASURED, app_id='00' * 20)
    model = replace(
        model, deployment=replace(model.deployment, runtime_measurements=runtime)
    )
    models = [managed_model(model, compose_up('prod/0.yaml', FIRST))]
    download.return_value = FIRST
    catalog = await fetch_golden_measurements_catalog(gateway, models)
    assert catalog.export_materials().compose_files == [FIRST]
    with pytest.raises(VerificationError) as exc:
        await verify_golden_measurements(gateway, models, catalog)
    assert exc.value.failure.details == {'reason': 'keys'}
    download.assert_awaited_once()
    latest.assert_awaited_once()


async def test_fetched_catalog_and_exported_materials_replay_offline(
    verified_attestations, make_catalog, download
):
    gateway, model = verified_attestations
    unused = compose_up('prod/mixed.yaml', MIXED)
    managed = managed_model(
        model,
        dict(compose_up('prod/0.yaml', FIRST), timestamp='2025-01-31T01:00:00Z'),
        unused,
        compose_up('prod/1.yaml', SECOND),
        dict(unused, action='compose_down'),
    )
    models = [managed, managed]
    bundle = b'{}\n'
    download.side_effect = [DOCUMENT, bundle, FIRST, SECOND]
    catalog = await fetch_golden_measurements_catalog(gateway, models)
    result = await verify_golden_measurements(gateway, models, catalog)
    assert result['models'][1]['compose_files'] == COMPOSE_DIGESTS
    signed_catalog.Verifier.production.return_value.verify_artifact.assert_called_once()
    archived = catalog.export_materials()
    assert archived.catalog_json == DOCUMENT
    assert archived.signature_bundle == bundle
    assert archived.compose_files == [FIRST, SECOND]
    restored = GoldenMeasurementsCatalog.from_signed(
        archived.catalog_json,
        archived.signature_bundle,
        compose_files=archived.compose_files[::-1],
    )
    assert (
        await verify_golden_measurements(gateway, models, restored, force_refresh=True)
        == result
    )
    assert download.await_count == 4


async def test_force_refresh_reloads_catalog_and_compose_files(
    verified_attestations, latest, download
):
    gateway, model = verified_attestations
    verifier = create_default_golden_measurements_verifier()
    download.side_effect = [FIRST, SECOND, FIRST, SECOND]
    for force in (False, False, True):
        await verify_golden_measurements(
            gateway, [managed_model(model)], verifier=verifier, force_refresh=force
        )
    assert latest.await_count == 2
    assert download.await_count == 4


async def test_standalone_reports_mr_kms_by_platform(
    verified_attestations, offline_catalog
):
    gateway, model = verified_attestations
    models = [model, snp_model(model)]
    result = await verify_golden_measurements(gateway, models, offline_catalog())
    assert result['gateway']['mr_kms'] == 'verified'
    assert [r['mr_kms'] for r in result['models']] == ['verified', 'unavailable']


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


async def test_zero_ttl_shares_each_file_within_one_check_only(
    managed_evidence, latest, download
):
    gateway, models = managed_evidence
    download.return_value = FIRST
    uncached = create_default_golden_measurements_verifier(
        catalog_cache_time_to_live_ms=0
    )
    for calls in (1, 2):
        await verify_golden_measurements(gateway, 2 * models, verifier=uncached)
        assert latest.await_count == download.await_count == calls


async def test_cached_mismatch_refreshes_the_catalog_and_its_files_once(
    managed_evidence, latest, download
):
    gateway, models = managed_evidence
    download.return_value = FIRST
    verify = create_default_golden_measurements_verifier()
    await verify(gateway, models)
    runtime = replace(models[0].deployment.runtime_measurements, app_id='00' * 20)
    invalid = replace(
        models[0],
        deployment=replace(models[0].deployment, runtime_measurements=runtime),
    )
    with pytest.raises(VerificationError) as exc:
        await verify(gateway, [*models, invalid])
    assert exc.value.failure.details['reason'] == 'keys'
    assert latest.await_count == download.await_count == 2
    await verify(gateway, models)
    assert latest.await_count == download.await_count == 2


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
    assert result == expected
    verifier.assert_called_once_with(
        gateway, [model], force_refresh=False, is_retry=False
    )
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
    with pytest.raises(RuntimeError, match='rejected'):
        await verify_golden_measurements(
            gateway, [model], verifier=AsyncMock(side_effect=failure)
        )
    latest.assert_not_called()


def test_client_requires_a_boolean_or_verifier(catalog):
    for value in (None, 0, 1, 'https://example.org/catalog.json', catalog):
        with pytest.raises(TypeError, match='GoldenMeasurementsVerifier'):
            InferenceClient(golden_measurements=value)


async def test_default_catalog_is_cached_and_refreshed_per_client(monkeypatch, latest):
    gw = install_gateway(monkeypatch)
    async with gw.client(golden_measurements=True) as first:
        await first.verify_deployment(MODEL)
        await first.verify_deployment('another-model')
        latest.assert_awaited_once_with(
            source._PRODUCTION_CATALOG_URL,
            source._PRODUCTION_CATALOG_URL + '.sigstore.json',
            signed_catalog._PRODUCTION_CERTIFICATE_IDENTITY,
        )

        result = await first.verify_deployment(MODEL, force_refresh=True)
        assert result.golden_measurements is not None
        summary: GoldenMeasurementsResult = result.golden_measurements
        report: GoldenMeasurementsReport = summary['gateway']
        assert summary['digest'] == latest.return_value.digest
        assert report['boot'] == 'verified'
        assert latest.await_count == 2
        assert gw.gateway_requests == 3

    async with gw.client(golden_measurements=True) as second:
        await second.verify_deployment(MODEL)
        assert latest.await_count == 3


async def test_standalone_golden_owns_a_fresh_verifier_per_call(monkeypatch, latest):
    gw = install_gateway(monkeypatch)
    preflight = gw.deployment_options(golden_measurements=True)
    gw.install_direct(monkeypatch)
    inference = ChatCompletionOptions(api_key='test-key')
    for _ in range(2):
        result = await verify_deployment(MODEL, options=preflight)
        assert result.golden_measurements['digest'] == latest.return_value.digest
        await create_chat_completion(model=MODEL, messages=MESSAGES, options=inference)
    assert latest.await_count == 2
    assert gw.gateway_requests == 2


async def test_disabled_golden_allows_gateway_only(monkeypatch, latest):
    gw = Gateway(kind='gateway')
    gw.metadata = {'providerType': 'openai', 'attestationSupported': False}
    gw.install(monkeypatch)
    async with gw.client(e2ee=False, golden_measurements=False) as client:
        result = await client.verify_deployment(MODEL)
        assert not result.models
        assert result.golden_measurements is None
    latest.assert_not_called()


@pytest.mark.parametrize(
    'case',
    json.loads((SHARED_FIXTURES / 'golden-retries.json').read_bytes()),
    ids=lambda case: case['reason'],
)
async def test_refreshes_only_inputs_that_can_fix_a_cached_mismatch(
    case, monkeypatch, latest
):
    gateway = install_gateway(monkeypatch)
    async with gateway.client(golden_measurements=True) as client:
        await client.verify_deployment(MODEL)
        error = policy.golden_error(case['reason'])
        monkeypatch.setattr(golden._CatalogMatch, 'match', AsyncMock(side_effect=error))
        if not case['catalog']:
            latest.side_effect = policy.golden_error('unavailable')
        with pytest.raises(VerificationError) as rejected:
            await client.verify_deployment(MODEL)
        assert rejected.value.failure == error.failure
        assert latest.await_count == 1 + case['catalog']
        assert (
            gateway.gateway_requests
            == len(gateway.model_requests)
            == 1 + case['attestations']
        )


@pytest.mark.parametrize(('reason', 'retry'), [('keys', True), ('signature', False)])
async def test_client_retries_only_mismatching_cached_evidence(
    monkeypatch, latest, verified_attestations, catalog, reason, retry
):
    gateway, model = verified_attestations
    expected = await verify_golden_measurements(gateway, [model], catalog)
    gw = Gateway()
    gw.install(monkeypatch)
    verifier = AsyncMock(return_value=expected)
    async with gw.client(golden_measurements=verifier) as client:
        result = await client.verify_deployment(MODEL)
        assert result.golden_measurements == expected
        verifier.assert_awaited_once_with(
            result.gateway, result.models, force_refresh=False, is_retry=False
        )
        gateway_arg, models_arg = verifier.await_args.args
        gateway_arg.report.event_log.clear()
        models_arg[0].report.event_log.clear()
        verifier.side_effect = policy.golden_error(reason)
        with pytest.raises(VerificationError) as exc:
            await client.chat.completions.create(model=MODEL, messages=MESSAGES)
        assert exc.value.failure == verifier.side_effect.failure
        cached, models = verifier.await_args_list[1].args
        assert cached.report.event_log and models[0].report.event_log
        partial = exc.value.partial_result
        assert (partial.gateway, partial.models) == verifier.await_args.args
        assert (partial.gateway.report.nonce != result.gateway.report.nonce) is retry
        assert not hasattr(partial, 'golden_measurements')
        assert [call.kwargs for call in verifier.await_args_list] == [
            {'force_refresh': False, 'is_retry': flag}
            for flag in ([False, False, True] if retry else [False, False])
        ]
        assert gw.gateway_requests == (2 if retry else 1)
        assert gw.model_requests == [MODEL] * (2 if retry else 1)
        assert not gw.completion_requests
        assert gw.signature_requests == 0
    latest.assert_not_called()


@pytest.mark.parametrize('kind', ['provider_tee', 'gateway'])
async def test_preflight_and_receipt_cannot_change_cached_golden_evidence(
    monkeypatch, catalog, kind
):
    gw = install_gateway(monkeypatch, kind=kind)
    gw.model_report_count = 2
    verifier = create_default_golden_measurements_verifier(catalog=catalog)
    async with gw.client(golden_measurements=verifier) as client:
        preflight = await client.verify_deployment(MODEL)
        preflight.gateway.report.event_log.clear()
        preflight.models[0].report.event_log.clear()
        completion = await client.chat.completions.create(
            model=MODEL, messages=MESSAGES
        )
        receipt = await client.verify_response(completion.id)
        assert receipt.signature_kind == kind
        if kind == 'provider_tee':
            assert len(receipt.attestations) == 2
            for proof in receipt.attestations:
                proof.report.event_log.clear()
        else:
            receipt.attestation.report.event_log.clear()

        result = await client.verify_deployment(MODEL)
        assert result.gateway.report.event_log
        assert all(model.report.event_log for model in result.models)
        assert gw.gateway_requests == 1
        assert gw.model_requests == [MODEL]


async def test_golden_rejects_the_second_verified_model_before_chat(
    monkeypatch, catalog
):
    other_rt_mr1 = b'\x09' * 48

    class MeasuredGateway(Gateway):
        def attestation(self, nonce):
            report = super().attestation(nonce)
            runtime = MEASURED if self.model_requests else GATEWAY_MEASURED
            compose = app_compose()
            events, rt_mr3 = boot_log(
                ('app-id', runtime.app_id),
                ('mr-kms', runtime.mr_kms),
                ('os-image-hash', runtime.os_image_hash),
            )
            boot = BOOT_MEASUREMENTS
            if len(self.quotes) == 3:
                boot = replace(boot, rt_mr1=other_rt_mr1)
            quote = report['intel_quote']
            self.quotes[quote] = replace(
                self.quotes[quote],
                boot_measurements=boot,
                rt_mr3=rt_mr3,
                mr_config_id=b'\x01'
                + hashlib.sha256(compose.encode()).digest()
                + bytes(15),
            )
            return {
                **report,
                'event_log': events,
                'info': {'vm_config': VM, 'tcb_info': {'app_compose': compose}},
            }

    gw = MeasuredGateway()
    gw.model_report_count = 2
    gw.install(monkeypatch)
    verify = create_default_golden_measurements_verifier(catalog=catalog)
    async with gw.client(golden_measurements=verify) as client:
        with pytest.raises(VerificationError) as rejected:
            await client.chat.completions.create(model=MODEL, messages=MESSAGES)
    error = rejected.value
    assert error.failure.code == 'policy.golden_measurements'
    assert error.failure.details['reason'] == 'shape'
    partial = error.partial_result
    assert partial.gateway is not None
    assert not hasattr(partial, 'golden_measurements')
    first, second = partial.models
    assert second.boot_measurements.rt_mr1 == other_rt_mr1
    await verify_golden_measurements(partial.gateway, [first], catalog)
    assert gw.gateway_requests == 1
    assert gw.model_requests == [MODEL]
    assert not gw.completion_requests
    assert gw.signature_requests == 0


async def test_revocation_invalidates_cached_session_before_chat(
    monkeypatch, catalog, clock
):
    gateway = install_gateway(monkeypatch, digest='cd')
    verifier = create_default_golden_measurements_verifier(catalog=catalog)
    async with gateway.client(golden_measurements=verifier) as client:
        await client.verify_deployment(MODEL)
        await client.verify_deployment(MODEL)
        assert gateway.gateway_requests == 1
        clock.now.return_value = datetime.fromisoformat('2025-02-01T00:00:00Z')
        with pytest.raises(VerificationError) as error:
            await client.chat.completions.create(model=MODEL, messages=MESSAGES)
        assert error.value.failure.code == 'policy.golden_measurements'
        assert error.value.failure.details['reason'] == 'image'
        assert gateway.gateway_requests == 2
        assert not gateway.completion_requests


async def test_client_refreshes_attestations_before_shared_catalog(
    monkeypatch, latest, verified_attestations
):
    gateway, model = verified_attestations
    verifier = create_default_golden_measurements_verifier()
    await verify_golden_measurements(gateway, [model], verifier=verifier)
    gw = install_gateway(monkeypatch)
    async with gw.client(golden_measurements=verifier) as client:
        await client.verify_deployment(MODEL)
        latest.assert_awaited_once()

        async def refresh_catalog(*args):
            assert gw.gateway_requests == 2
            return latest.return_value

        latest.side_effect = refresh_catalog
        await client.verify_deployment(MODEL, force_refresh=True)
        assert gw.gateway_requests == latest.await_count == 2


async def test_two_clients_and_standalone_share_only_the_catalog_and_files(
    monkeypatch, latest, download, managed_evidence
):
    gw = install_gateway(monkeypatch)
    download.return_value = FIRST
    verify = create_default_golden_measurements_verifier()

    async def managed(gateway, models, **options):
        return await verify(*managed_evidence, **options)

    check = AsyncMock(side_effect=managed)
    other_model = 'another-model'
    async with gw.client(golden_measurements=check) as client:
        initial = await client.verify_deployment(MODEL)
        summary = initial.golden_measurements
        assert summary['models'][0]['compose_files'] == [
            hashlib.sha256(FIRST).hexdigest()
        ]
        for name in (other_model, MODEL):
            assert (await client.verify_deployment(name)).golden_measurements == summary
        assert check.await_count == 3
        assert gw.gateway_requests == 2
        assert gw.model_requests == [MODEL, other_model]
    assert (
        await verify_golden_measurements(*managed_evidence, verifier=verify) == summary
    )
    async with gw.client(golden_measurements=check) as second:
        assert (await second.verify_deployment(MODEL)).golden_measurements == summary
        assert check.await_count == 4
        assert gw.gateway_requests == 3
        assert gw.model_requests == [MODEL, other_model, MODEL]
        assert latest.await_count == download.await_count == 1
        await second.verify_deployment(MODEL, force_refresh=True)
        assert latest.await_count == download.await_count == 2
    fresh = create_default_golden_measurements_verifier()
    assert (
        await verify_golden_measurements(*managed_evidence, verifier=fresh) == summary
    )
    assert latest.await_count == download.await_count == 3
    assert not gw.completion_requests


@pytest.mark.parametrize('fixed', [False, True], ids=['online', 'fixed'])
async def test_client_refresh_reloads_the_same_managed_file_only_online(
    monkeypatch, latest, download, make_catalog, fixed
):
    gw = install_gateway(monkeypatch)
    catalog = make_catalog([FIRST]) if fixed else None
    verify = create_default_golden_measurements_verifier(catalog=catalog)
    download.return_value = FIRST
    action = compose_up('prod/0.yaml', FIRST)

    async def managed(gateway, models, **options):
        return await verify(gateway, [managed_model(models[0], action)], **options)

    async with gw.client(golden_measurements=managed) as client:
        for step in json.loads((SHARED_FIXTURES / 'golden-refresh.json').read_bytes()):
            result = await client.verify_deployment(MODEL, force_refresh=step['force'])
            summary = result.golden_measurements
            assert summary['digest'] == hashlib.sha256(DOCUMENT).hexdigest()
            assert summary['models'][0]['compose_files'] == [action['file_sha256']]
            assert (
                latest.await_count
                == download.await_count
                == (0 if fixed else step['catalogs'])
            )
            assert gw.gateway_requests == len(gw.model_requests) == step['attestations']


async def test_cached_mismatch_refreshes_both_inputs_once(monkeypatch, latest, clock):
    gw = install_gateway(monkeypatch, digest='cd')
    async with gw.client(golden_measurements=True) as client:
        await client.verify_deployment(MODEL)
        assert latest.await_count == gw.gateway_requests == 1
        clock.now.return_value = datetime.fromisoformat('2025-02-01T00:00:00Z')
        with pytest.raises(VerificationError, match='image'):
            await client.verify_deployment(MODEL)
        assert latest.await_count == gw.gateway_requests == 2


async def test_failed_attestation_refresh_omits_cached_golden_evidence(
    monkeypatch, latest, clock
):
    gw = install_gateway(monkeypatch, digest='cd')
    async with gw.client(golden_measurements=True) as client:
        await client.verify_deployment(MODEL)
        clock.now.return_value = datetime.fromisoformat('2025-02-01T00:00:00Z')
        gw.bad_quote = True
        with pytest.raises(VerificationError) as error:
            await client.verify_deployment(MODEL)
        assert error.value.failure.code == 'policy.debug_enabled'
        assert error.value.partial_result is None
        assert latest.await_count == gw.gateway_requests == 2
        assert gw.model_requests == [MODEL]


@pytest.mark.parametrize(
    'case',
    json.loads((SHARED_FIXTURES / 'golden-invalid-shapes.json').read_bytes()),
    ids=lambda case: case['name'],
)
def test_signed_catalog_rejects_incomplete_or_mixed_measurements(make_catalog, case):
    data = json.loads(DOCUMENT)
    data['os_images'][MEASURED.os_image_hash]['shapes'].append(case['shape'])
    with pytest.raises(VerificationError) as err:
        make_catalog(document=json.dumps(data).encode())
    assert err.value.failure.code == 'policy.golden_measurements'
    assert err.value.failure.details == {'reason': 'snapshot'}


async def test_new_shape_metadata_is_ignored_but_vm_constraints_apply(
    make_catalog, verified_attestations
):
    gateway, model = verified_attestations
    models = [model, snp_model(model)]
    data = json.loads(DOCUMENT)
    shapes = data['os_images'][MEASURED.os_image_hash]['shapes']
    for shape in shapes:
        shape['metadata'] = {'revision': 2}
    catalog = make_catalog(document=json.dumps(data).encode())
    result = await verify_golden_measurements(gateway, models, catalog)
    assert [report['mr_kms'] for report in result['models']] == [
        'verified',
        'unavailable',
    ]
    for shape in shapes:
        shape['vm_config']['revision'] = 2
    catalog = make_catalog(document=json.dumps(data).encode())
    for index, current in enumerate(models):
        with pytest.raises(VerificationError) as err:
            await verify_golden_measurements(gateway, [current], catalog)
        assert err.value.failure.details == {'reason': 'shape'}
        vm = json.loads(current.report.vm_config)
        vm['revision'] = 2
        models[index] = replace(
            current, report=replace(current.report, vm_config=json.dumps(vm))
        )
    assert (await verify_golden_measurements(gateway, models, catalog))[
        'models'
    ] == result['models']


async def test_shared_catalog_failure_preserves_each_callers_evidence(
    monkeypatch, latest
):
    gw = install_gateway(monkeypatch)
    both_ready = asyncio.Barrier(2)
    shared = create_default_golden_measurements_verifier()
    latest.side_effect = policy.golden_error('signature')

    async def check(gateway, models, **options):
        await both_ready.wait()
        return await shared(gateway, models, **options)

    async with (
        gw.client(golden_measurements=check) as first,
        gw.client(golden_measurements=check) as second,
    ):
        async with asyncio.timeout(5):
            left, right = await asyncio.gather(
                first.verify_deployment(MODEL),
                second.verify_deployment(MODEL),
                return_exceptions=True,
            )
        latest.assert_awaited_once()
        for error in (left, right):
            assert isinstance(error, VerificationError)
            assert error.failure.details['reason'] == 'signature'
            assert error.partial_result.gateway.report.event_log
            error.partial_result.gateway.report.event_log.clear()

        latest.side_effect = None
        async with asyncio.timeout(5):
            results = await asyncio.gather(
                first.verify_deployment(MODEL), second.verify_deployment(MODEL)
            )
        for error, result in zip((left, right), results, strict=True):
            assert result.gateway.report.event_log
            assert (
                result.gateway.report.nonce == error.partial_result.gateway.report.nonce
            )
            assert result.models == error.partial_result.models
            assert result.verified_at == error.partial_result.verified_at
        assert gw.gateway_requests == 2
        assert gw.model_requests == [MODEL, MODEL]


async def test_cache_reuse_example(monkeypatch, latest):
    from .support.gateway import BASE_URL

    monkeypatch.setenv('NEARAI_BASE_URL', BASE_URL)
    monkeypatch.setenv('NEARAI_MODEL', MODEL)
    import cache_reuse

    gw = install_gateway(monkeypatch)
    monkeypatch.setattr(
        cache_reuse, 'create_default_intel_cpu_verifier', lambda: gw.quotes.__getitem__
    )
    await cache_reuse.main()
    assert gw.gateway_requests == 4
    assert gw.model_requests == [MODEL] * 4
    latest.assert_awaited_once()


async def test_offline_example_verifies_each_report_once(
    monkeypatch, latest, download, verified_attestations, capsys
):
    import verify_offline

    from nearai_inference_sdk import (
        FetchedGatewayAttestation,
        FetchedModelAttestations,
        GatewayClientBinding,
    )

    from .support.attestation import MODEL_CLIENT_BINDING, NONCE
    from .test_fetch_collateral import QUOTE, pcs_response

    gateway, model = verified_attestations
    report = FetchedGatewayAttestation(
        attestation=replace(gateway.report, intel_quote=QUOTE),
        client_binding=GatewayClientBinding(nonce=NONCE),
    )
    reports = FetchedModelAttestations(
        attestations=(replace(model.report, intel_quote=QUOTE),),
        client_binding=MODEL_CLIENT_BINDING,
    )
    monkeypatch.setattr(
        verify_offline, 'fetch_gateway_attestation', AsyncMock(return_value=report)
    )
    monkeypatch.setattr(
        verify_offline, 'fetch_model_attestations', AsyncMock(return_value=reports)
    )
    monkeypatch.setattr(
        verify_offline, 'verify_gateway_attestation', AsyncMock(return_value=gateway)
    )
    monkeypatch.setattr(
        verify_offline, 'verify_model_attestation', AsyncMock(return_value=model)
    )
    send = AsyncMock(side_effect=lambda url, **kwargs: pcs_response(url))
    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', send)

    await verify_offline.main()

    for verify in (
        verify_offline.verify_gateway_attestation,
        verify_offline.verify_model_attestation,
    ):
        verify.assert_awaited_once()
        assert verify.await_args.kwargs['collateral'] is not None
    latest.assert_awaited_once()
    download.assert_not_awaited()
    assert latest.return_value.digest in capsys.readouterr().out
