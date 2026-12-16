import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import openai
import pytest

from nearai_inference_sdk import (
    MeasuredDeployment,
    RuntimeMeasurements,
    TdxQuoteVerificationResult,
    VerificationError,
)
from nearai_inference_sdk.core.golden import _check, _compose, _images, _parse

SNAPSHOT = _parse(
    (
        Path(__file__).resolve().parents[2] / 'test-fixtures/golden-boot.json'
    ).read_bytes()
)
VM = '{"cpu_count":4,"memory_size":8589934592,"qemu_version":"9","num_gpus":1}'
QUOTE = TdxQuoteVerificationResult(
    tcb_status='UpToDate',
    advisory_ids=(),
    debug_enabled=False,
    report_data=b'',
    mr_config_id=b'',
    rt_mr3=b'',
    mr_td=b'\x01' * 48,
    rt_mr0=b'\x02' * 48,
    rt_mr1=b'\x03' * 48,
    rt_mr2=b'\x04' * 48,
)
MEASURED = RuntimeMeasurements(
    app_id='11' * 20, mr_kms='33' * 32, os_image_hash='55' * 32
)


def check(
    *,
    digest='ab',
    vm=VM,
    quote=QUOTE,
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
        quote,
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
        ({'quote': replace(QUOTE, rt_mr1=b'\x01' * 48)}, 'shape'),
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
    from nearai_inference_sdk import GoldenMeasurements

    with pytest.raises(VerificationError) as exc:
        GoldenMeasurements(b'{}', b'{}')
    assert exc.value.failure.code == 'policy.golden_measurements'
    assert exc.value.failure.details['reason'] == 'signature'


async def test_catalog_compose_comments_and_image_names():
    import hashlib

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
    import hashlib
    from unittest.mock import Mock

    from nearai_inference_sdk import (
        GoldenMeasurements,
    )
    from nearai_inference_sdk.core import golden, inference_client

    from .support.gateway import MESSAGES, MODEL, Gateway

    document = (
        Path(__file__).resolve().parents[2] / 'test-fixtures/golden-boot.json'
    ).read_bytes()
    monkeypatch.setattr(golden.Verifier, 'production', Mock())
    monkeypatch.setattr(golden.Bundle, 'from_json', Mock())
    g = GoldenMeasurements(document, b'{}')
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


async def test_independent_refresh_and_one_retry(monkeypatch):
    from unittest.mock import AsyncMock, Mock

    from nearai_inference_sdk.core import golden

    from .support.gateway import MODEL, Gateway

    fixtures = Path(__file__).resolve().parents[2] / 'test-fixtures'
    monkeypatch.setattr(golden.Verifier, 'production', Mock())
    monkeypatch.setattr(golden.Bundle, 'from_json', Mock())
    catalog = golden.GoldenMeasurements(
        (fixtures / 'golden-boot.json').read_bytes(), b'{}'
    )
    latest = AsyncMock(return_value=catalog)
    monkeypatch.setattr(golden, '_latest', latest)
    check = Mock()
    monkeypatch.setattr(catalog, 'check', check)
    gw = Gateway()
    gw.install(monkeypatch)
    async with gw.client(golden_measurements=True) as client:
        for step in json.loads((fixtures / 'golden-refresh.json').read_text()):
            result = await client.verify(
                MODEL,
                force_refresh=step['force'],
                force_refresh_golden=step['forceGolden'],
            )
            assert result.golden_measurements['digest'] == catalog.digest
            assert latest.await_count == step['catalogs']
            assert gw.gateway_requests == step['attestations']
        check.side_effect = golden._error('image')
        with pytest.raises(VerificationError):
            await client.verify(MODEL)
        assert latest.await_count == gw.gateway_requests == 4

    latest.reset_mock()
    check.side_effect = None
    async with gw.client(golden_measurements=catalog) as client:
        result = await client.verify(MODEL, force_refresh_golden=True)
        assert result.golden_measurements['digest'] == catalog.digest
        latest.assert_not_called()
