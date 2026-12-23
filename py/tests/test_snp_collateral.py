import asyncio
import json
from dataclasses import replace
from hashlib import sha256
from unittest.mock import AsyncMock, Mock

import pytest

from nearai_inference_sdk import (
    AmdSnpCollateral,
    ComposeManagerAttestation,
    CpuCollateral,
    CpuVerifiers,
    ModelAttestationPolicy,
    ModelAttestationVerifiers,
    ModelCollateral,
    SnpReportEvidence,
    SnpReportVerificationResult,
    VerificationError,
    create_default_amd_cpu_verifier,
    parse_model_cpu_collateral_params,
    verify_model_attestation,
)
from nearai_inference_sdk.attestation import cpu as model_hardware
from nearai_inference_sdk.hardware import amd, snp_collateral, verified_cache
from nearai_inference_sdk.hardware.snp_collateral import fetch_snp_collateral
from nearai_inference_sdk.transport.verification import FetchResponse

from .support.attestation import (
    BOOT_MEASUREMENTS,
    MODEL_CLIENT_BINDING,
    NONCE,
    create_model_attestation,
    create_model_quote,
)
from .support.paths import SHARED_FIXTURES

MEASUREMENTS = json.loads((SHARED_FIXTURES / 'snp-measurements.json').read_text())
PATH = '/vcek/v1/Turin/chip?fmcSPL=1'


def response(status, body=b'', delay='0'):
    return FetchResponse(
        status=status,
        headers={'retry-after': delay} if delay is not None else {},
        body=body,
    )


@pytest.fixture
def cache():
    return verified_cache.VerifiedCache()


@pytest.mark.parametrize('delay', ['10', None])
async def test_shared_retry_and_verified_cache_expiry(monkeypatch, delay, cache):
    now = 0
    monkeypatch.setattr(verified_cache, 'monotonic', lambda: now)
    get = AsyncMock(
        side_effect=[
            response(429, delay=delay),
            response(200, b'ok'),
            response(200, b'new'),
        ]
    )
    wait = AsyncMock()
    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', get)
    monkeypatch.setattr(asyncio, 'sleep', wait)
    results = await asyncio.gather(
        *(fetch_snp_collateral(cache, PATH) for _ in range(3))
    )
    assert [item.value for item in results] == [b'ok'] * 3
    assert get.await_count == 2
    wait.assert_awaited_once_with(10)
    cache.remember(results[0])
    now = 29.99
    cached = await fetch_snp_collateral(cache, PATH)
    assert cached.value == b'ok'
    cache.remember(cached)
    now = 30
    assert (await fetch_snp_collateral(cache, PATH)).value == b'new'
    assert get.await_count == 3


async def test_late_verification_replaces_expired_entry_without_evicting_another(
    monkeypatch, cache
):
    now = 0
    monkeypatch.setattr(verified_cache, 'monotonic', lambda: now)
    load = AsyncMock(side_effect=[b'first', b'second', b'third'])
    first = await cache.get(PATH, load)
    now = 10
    second = await cache.get(PATH, load)
    now = 12
    crl = await cache.get('/crl', AsyncMock(return_value=b'crl'))
    cache.remember(crl)
    for i in range(62):
        cache.remember(cache.entry(str(i), b'other'))
    cache.remember(first)
    now = 30
    cache.remember(second)
    cache.evict(first)  # A late failure must not discard the replacement.
    assert (await cache.get(PATH, load)).value == b'second'
    assert load.await_count == 2
    assert cache.peek('/crl').value == b'crl'
    now = 39.999
    cache.remember(await cache.get(PATH, load))
    assert load.await_count == 2
    now = 40
    assert cache.peek(PATH) is None
    assert (await cache.get(PATH, load)).value == b'third'
    assert load.await_count == 3


def test_at_capacity_evicts_earliest_expiry_even_if_verified_last(monkeypatch, cache):
    now = 0
    monkeypatch.setattr(verified_cache, 'monotonic', lambda: now)
    oldest = cache.entry('old', b'old')
    now = 0.001
    for i in range(63):
        cache.remember(cache.entry(str(i), b'other'))
    cache.remember(oldest)
    cache.remember(cache.entry('new', b'new'))
    assert cache.peek('old') is None
    assert cache.peek('new').value == b'new'
    assert all(cache.peek(str(i)).value == b'other' for i in range(63))


async def test_kds_reuses_collateral_verified_during_backoff(monkeypatch, cache):
    now = 0
    monkeypatch.setattr(verified_cache, 'monotonic', lambda: now)
    get = AsyncMock(side_effect=[response(200, b'ok'), response(429, delay='10')])
    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', get)
    entry = await fetch_snp_collateral(cache, PATH)

    async def during_backoff(delay):
        nonlocal now
        assert delay == 10
        now = 1
        cache.remember(entry)
        now = 10

    monkeypatch.setattr(asyncio, 'sleep', during_backoff)
    assert (await fetch_snp_collateral(cache, PATH)).value == b'ok'
    assert get.await_count == 2
    assert all(call.kwargs['allow_redirects'] is False for call in get.await_args_list)
    now = 30
    assert cache.peek(entry.key) is None


@pytest.mark.parametrize(('delay', 'count'), [('0', 3), ('60', 1), ('invalid', 3)])
async def test_bounded_retry(monkeypatch, delay, count, cache):
    monkeypatch.setattr(asyncio, 'sleep', AsyncMock())
    get = AsyncMock(return_value=response(429, delay=delay))
    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', get)
    with pytest.raises(VerificationError) as error:
        await fetch_snp_collateral(cache, PATH)
    assert error.value.failure.code == 'quote.collateral_unavailable'
    assert error.value.failure.retryable
    assert get.await_count == count


async def test_supplied_snp_collateral_verifies_both_certificate_sources_without_kds(
    monkeypatch,
):
    now = 1797292800
    monkeypatch.setattr(amd.time, 'time', lambda: now)
    get = AsyncMock(side_effect=AssertionError('unexpected KDS request'))
    monkeypatch.setattr(amd, 'fetch_snp_collateral', get)
    crl = (SHARED_FIXTURES / 'turin.crl').read_bytes()
    chain = (SHARED_FIXTURES / 'turin-ask.der').read_bytes()
    vcek = (SHARED_FIXTURES / 'turin-vcek.pem').read_bytes()
    detached = (SHARED_FIXTURES / 'turin.scale').read_bytes().hex()
    embedded = (SHARED_FIXTURES / 'turin-with-chain.scale').read_bytes().hex()

    async def verify(raw, **kwargs):
        cpu = CpuCollateral(kind='amd', collateral=AmdSnpCollateral(**kwargs))
        return await model_hardware._verify_snp_report(
            model_hardware._prepare(raw), amd.local_amd_cpu_verifier(cpu)
        )

    supplied = {'crl': crl, 'chain': chain, 'vcek': vcek}
    for raw, data in [(detached, supplied), (embedded, {'crl': crl})]:
        claims = await verify(raw, **data)
        assert claims.report_data.hex() == MEASUREMENTS['turin']['report_data']
        assert claims.measurement.hex() == MEASUREMENTS['turin']['measurement']
        assert claims.host_data.hex() == MEASUREMENTS['turin']['host_data']
        # This signed hardware fixture lacks a KMS deployment.
        with pytest.raises(VerificationError) as error:
            await verify_model_attestation(
                create_model_attestation(dstack_attestation=raw),
                MODEL_CLIENT_BINDING,
                collateral=ModelCollateral(
                    cpu=CpuCollateral(kind='amd', collateral=AmdSnpCollateral(**data))
                ),
            )
        assert (
            'expected dstack KMS key provider' in error.value.failure.details['reason']
        )

    for raw, data in [
        (detached, {**supplied, 'crl': b''}),
        (detached, {'crl': crl, 'chain': chain}),
        (detached, {'crl': crl, 'vcek': vcek}),
        (embedded, supplied),
    ]:
        with pytest.raises(VerificationError) as error:
            await verify(raw, **data)
        assert error.value.failure.code == 'input.invalid'
    with pytest.raises(VerificationError) as error:
        await verify(detached, crl=crl, vcek=chain, chain=chain)
    assert error.value.failure.code == 'quote.verification_failed'
    now = 1799456400
    with pytest.raises(VerificationError) as error:
        await verify(embedded, crl=crl)
    assert error.value.failure.code == 'quote.verification_failed'
    get.assert_not_called()


def collateral_response(url):
    if url.endswith('/crl'):
        file = 'turin.crl'
    elif url.endswith('/cert_chain'):
        file = 'turin-ask.der'
    else:
        file = 'turin-vcek.pem'
    return response(200, (SHARED_FIXTURES / file).read_bytes())


async def test_kds_factory_preserves_path_and_shares_only_matching_urls(monkeypatch):
    calls = []

    async def get(url, **kwargs):
        calls.append(url)
        return collateral_response(url)

    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', get)
    monkeypatch.setattr(amd.time, 'time', lambda: 1797292800)
    raw = (SHARED_FIXTURES / 'turin.scale').read_bytes()
    model = create_model_attestation(dstack_attestation=raw.hex())
    paths = parse_model_cpu_collateral_params(model)
    assert '?' in paths.vcek_path
    proxy = 'https://proxy.example/amd/%3F%23/kds'
    default = create_default_amd_cpu_verifier()

    async def check_detached(evidence):
        assert evidence.cert_chain == []
        result = await default(evidence)
        assert result.report_data == raw[0x54:0x94]
        return result

    for verifier in (
        check_detached,
        None,
        create_default_amd_cpu_verifier(kds_url=proxy + '/'),
        create_default_amd_cpu_verifier(kds_url=proxy),
    ):
        with pytest.raises(VerificationError, match='expected dstack KMS key provider'):
            await verify_model_attestation(
                model,
                MODEL_CLIENT_BINDING,
                verifiers=ModelAttestationVerifiers(cpu=CpuVerifiers(amd=verifier)),
            )
    assert sorted(calls) == sorted(
        base + path
        for base in ('https://kdsintf.amd.com', proxy)
        for path in paths
        for _ in range(2)
    )


@pytest.fixture
def custom_snp():
    model = create_model_attestation(
        dstack_attestation=(SHARED_FIXTURES / 'custom-snp.scale').read_bytes().hex(),
        app_compose='{}',
    )
    result = SnpReportVerificationResult(
        report_data=create_model_quote().report_data,
        host_data=bytes.fromhex(
            '6d00cf01d35d97b0f842f5332daa76e58b4ecb353b85be06935ed204db5d9ad6'
        ),
        measurement=b'\x42' * 48,
    )
    return model, result


async def test_custom_snp_bypasses_builtin_and_preserves_intel_manager(
    monkeypatch, custom_snp
):
    model, result = custom_snp
    # This synthetic report is opaque to the built-in Turin verifier.
    with pytest.raises(VerificationError, match='quote.verification_failed'):
        await verify_model_attestation(model, MODEL_CLIENT_BINDING)
    monkeypatch.setattr(
        snp_collateral,
        'fetch_material',
        AsyncMock(side_effect=AssertionError('unexpected KDS request')),
    )
    actions_hash = sha256(b'[]').digest()
    manager = ComposeManagerAttestation(
        actions=(),
        actions_hash=actions_hash.hex(),
        nonce=NONCE,
        intel_quote='bb',
        event_log=model.event_log,
    )
    intel = Mock(
        return_value=create_model_quote(
            report_data=actions_hash + bytes.fromhex(NONCE),
            mr_config_id=b'\x01' + sha256(b'{}').digest() + bytes(15),
            boot_measurements=BOOT_MEASUREMENTS,
        )
    )
    snp = AsyncMock(return_value=result)
    deployment = Mock(return_value=None)
    verifiers = ModelAttestationVerifiers(
        cpu=CpuVerifiers(amd=snp, intel=intel),
        deployment=deployment,
    )
    verified = await verify_model_attestation(
        replace(model, compose_manager_attestation=manager),
        MODEL_CLIENT_BINDING,
        verifiers=verifiers,
    )
    snp.assert_awaited_once_with(
        SnpReportEvidence(report=b'\x01\x02\x03', cert_chain=[b'\xaa\xbb', b'\xcc'])
    )
    intel.assert_called_once_with('bb')
    deployment.assert_called_once_with(verified.deployment)
    assert verified.deployment.compose_manager is not None
    plain = await verify_model_attestation(
        model, MODEL_CLIENT_BINDING, verifiers=verifiers
    )
    assert plain.deployment.compose_manager is None
    expected = MEASUREMENTS['custom_snp']
    for item in (verified, plain):
        assert item.tcb_status == 'UpToDate'
        measured = item.deployment.runtime_measurements
        assert measured.snp_launch_measurement == expected['snp_launch_measurement']
        assert measured.compose_hash == expected['compose_hash']
    assert snp.await_count == 2
    assert intel.call_count == 1


async def test_custom_snp_preserves_policy_and_deployment_bindings(custom_snp):
    model, result = custom_snp
    snp = Mock(return_value=result)
    verifiers = ModelAttestationVerifiers(cpu=CpuVerifiers(amd=snp))
    with pytest.raises(
        VerificationError, match='policy.tcb_status_not_allowed'
    ) as error:
        await verify_model_attestation(
            model,
            MODEL_CLIENT_BINDING,
            verifiers=verifiers,
            policy=ModelAttestationPolicy(accepted_tcb_statuses=('OutOfDate',)),
        )
    assert error.value.failure.details == {
        'actual': 'UpToDate',
        'accepted': ['OutOfDate'],
        'advisoryIds': [],
    }
    snp.assert_not_called()
    for invalid, code in (
        (replace(result, report_data=bytes(64)), 'binding.report_data_mismatch'),
        (replace(result, host_data=bytes(32)), 'SNP HOST_DATA mismatch'),
        (replace(result, measurement=bytes(47)), 'quote.invalid_result'),
        (None, 'quote.invalid_result'),
    ):
        snp.return_value = invalid
        with pytest.raises(VerificationError, match=code):
            await verify_model_attestation(
                model, MODEL_CLIENT_BINDING, verifiers=verifiers
            )
    snp.side_effect = ValueError('rejected')
    with pytest.raises(VerificationError) as error:
        await verify_model_attestation(model, MODEL_CLIENT_BINDING, verifiers=verifiers)
    assert error.value.failure.code == 'quote.verification_failed'
    assert error.value.failure.details['reason'] == 'verifier_error'
    assert isinstance(error.value.cause, ValueError)


async def test_reports_sharing_downloads_still_authenticate_each_signature(monkeypatch):
    report = (SHARED_FIXTURES / 'turin.scale').read_bytes()
    damaged = bytearray(report)
    damaged[4 + 0x2A0] ^= 1
    calls = []

    async def get(url, **kwargs):
        calls.append(url)
        if url.endswith('/crl') and calls.count(url) == 1:
            return response(200, b'invalid CRL')
        return collateral_response(url)

    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', get)
    monkeypatch.setattr(amd.time, 'time', lambda: 1797292800)

    verifiers = ModelAttestationVerifiers(
        cpu=CpuVerifiers(amd=create_default_amd_cpu_verifier())
    )

    async def verify(raw):
        model = create_model_attestation(dstack_attestation=raw.hex())
        with pytest.raises(VerificationError) as error:
            await verify_model_attestation(
                model, MODEL_CLIENT_BINDING, verifiers=verifiers
            )
        return error.value.failure.details['reason']

    assert 'expected dstack KMS key provider' not in await verify(report)
    assert len(calls) == 3
    calls_before_retry = len(calls)
    good, bad = await asyncio.gather(verify(report), verify(damaged))
    assert 'expected dstack KMS key provider' in good
    assert 'invalid SNP report signature' in bad
    assert len(calls) == calls_before_retry + 3
    assert 'invalid SNP report signature' in await verify(damaged)
    assert len(calls) == calls_before_retry + 3


async def test_changed_microcode_fetches_only_a_new_vcek(monkeypatch):
    raw = (SHARED_FIXTURES / 'turin.scale').read_bytes()
    proof = model_hardware._prepare(raw.hex())
    report = bytearray.fromhex(proof['report'])
    calls = []

    async def get(url, **kwargs):
        calls.append(url)
        return collateral_response(url)

    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', get)
    monkeypatch.setattr(amd.time, 'time', lambda: 1797292800)
    verify = create_default_amd_cpu_verifier()
    await verify(SnpReportEvidence(report=bytes(report), cert_chain=[]))
    assert len(calls) == 3
    previous = next(url for url in calls if 'ucodeSPL=118' in url)
    report[0x187] += 1
    with pytest.raises(VerificationError, match='VCEK TCB mismatch'):
        await verify(SnpReportEvidence(report=bytes(report), cert_chain=[]))
    assert calls[3:] == [previous.replace('ucodeSPL=118', 'ucodeSPL=119')]


async def test_refetches_only_the_crl_after_next_update(monkeypatch):
    model = create_model_attestation(
        dstack_attestation=(SHARED_FIXTURES / 'turin.scale').read_bytes().hex()
    )
    calls = []

    async def get(url, **kwargs):
        calls.append(url)
        return collateral_response(url)

    verifiers = ModelAttestationVerifiers(
        cpu=CpuVerifiers(amd=create_default_amd_cpu_verifier())
    )

    async def verify(now):
        monkeypatch.setattr(amd.time, 'time', lambda: now)
        with pytest.raises(VerificationError) as error:
            await verify_model_attestation(
                model, MODEL_CLIENT_BINDING, verifiers=verifiers
            )
        return error.value.failure.details['reason']

    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', get)
    next_update = 1_799_456_400  # turin.crl
    assert await verify(next_update - 1) == 'expected dstack KMS key provider'
    assert await verify(next_update) == 'AMD CRL outside validity period'
    assert len(calls) == 3
    assert await verify(next_update) == 'AMD CRL outside validity period'
    assert len(calls) == 4
    assert calls[-1].endswith('/crl')


def test_verified_kds_entries_survive_event_loop_changes(monkeypatch, cache):
    get = AsyncMock(return_value=response(200, b'ok'))
    monkeypatch.setattr('nearai_inference_sdk.transport.verification.fetch', get)
    entry = asyncio.run(fetch_snp_collateral(cache, PATH))
    cache.remember(entry)
    assert asyncio.run(fetch_snp_collateral(cache, PATH)).value == b'ok'
    assert get.await_count == 1
