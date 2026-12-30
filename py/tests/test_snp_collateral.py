import asyncio
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import httpx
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
from nearai_inference_sdk.core import amd, model_hardware, snp_collateral
from nearai_inference_sdk.core.snp_collateral import fetch_snp_collateral
from nearai_inference_sdk.utils import verified_cache

from .support.attestation import (
    MODEL_CLIENT_BINDING,
    NONCE,
    create_model_attestation,
    create_model_quote,
)
from .support.paths import SHARED_FIXTURES

PATH = '/vcek/v1/Turin/chip?fmcSPL=1'
FIXTURES = Path(__file__).resolve().parents[2] / 'rs/src/dstack/fixtures'


def response(status, body=b'', delay='0'):
    return httpx.Response(
        status,
        headers={'Retry-After': delay} if delay is not None else {},
        content=body,
        request=httpx.Request('GET', 'https://example.test'),
    )


@pytest.fixture(autouse=True)
def empty_cache(monkeypatch):
    monkeypatch.setattr(
        snp_collateral,
        '_cache',
        verified_cache.VerifiedCache(share_verified_across_loops=True),
    )


@pytest.mark.parametrize('delay', ['10', None])
async def test_shared_retry_and_verified_cache_expiry(monkeypatch, delay):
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
    monkeypatch.setattr(httpx.AsyncClient, 'get', get)
    monkeypatch.setattr(asyncio, 'sleep', wait)
    results = await asyncio.gather(*(fetch_snp_collateral(PATH) for _ in range(3)))
    assert [item.value for item in results] == ['6f6b'] * 3
    assert get.await_count == 2
    wait.assert_awaited_once_with(10)
    snp_collateral.cache_verified_snp_collateral(*results)
    now = 29.99
    cached = await fetch_snp_collateral(PATH)
    assert cached.value == '6f6b'
    snp_collateral.cache_verified_snp_collateral(cached)
    now = 30
    assert (await fetch_snp_collateral(PATH)).value == '6e6577'
    assert get.await_count == 3


async def test_reuses_collateral_verified_during_backoff(monkeypatch):
    get = AsyncMock(
        side_effect=[
            response(200, b'ok'),
            response(429, delay='10'),
            response(200, b'new'),
        ]
    )
    monkeypatch.setattr(httpx.AsyncClient, 'get', get)
    entry = await fetch_snp_collateral(PATH)

    async def wait(delay):
        assert delay == 10
        snp_collateral.cache_verified_snp_collateral(entry)

    monkeypatch.setattr(asyncio, 'sleep', wait)
    assert await fetch_snp_collateral(PATH) is entry
    assert get.await_count == 2


@pytest.mark.parametrize(('delay', 'count'), [('0', 2), ('60', 1), ('invalid', 1)])
async def test_bounded_retry_and_recovery(monkeypatch, delay, count):
    get = AsyncMock(return_value=response(429, delay=delay))
    monkeypatch.setattr(httpx.AsyncClient, 'get', get)
    with pytest.raises(VerificationError) as error:
        await fetch_snp_collateral(PATH)
    assert error.value.failure.code == 'quote.collateral_unavailable'
    assert error.value.failure.retryable
    assert get.await_count == count

    get.return_value = response(200, b'ok')
    entry = await fetch_snp_collateral(PATH)
    assert entry.value == '6f6b'
    assert get.await_count == count + 1


async def test_supplied_snp_collateral_verifies_both_certificate_sources_without_kds(
    monkeypatch,
):
    now = 1797292800
    monkeypatch.setattr(amd.time, 'time', lambda: now)
    get = AsyncMock(side_effect=AssertionError('unexpected KDS request'))
    monkeypatch.setattr(amd, 'fetch_snp_collateral', get)
    crl = (FIXTURES / 'turin.crl').read_bytes()
    chain = (FIXTURES / '../../snp/turin-ask.der').read_bytes()
    vcek = (FIXTURES / 'turin-vcek.pem').read_bytes()
    detached = (FIXTURES / 'turin.scale').read_bytes().hex()
    embedded = (SHARED_FIXTURES / 'turin-with-chain.scale').read_bytes().hex()

    async def verify(raw, **kwargs):
        cpu = CpuCollateral(kind='amd', collateral=AmdSnpCollateral(**kwargs))
        return await model_hardware._verify_snp_report(
            model_hardware._prepare(raw), amd.local_amd_cpu_verifier(cpu)
        )

    supplied = {'crl': crl, 'chain': chain, 'vcek': vcek}
    for raw, data in [(detached, supplied), (embedded, {'crl': crl})]:
        claims = await verify(raw, **data)
        assert claims.report_data.hex() == detached[2 * 0x54 : 2 * 0x94]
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
        file = '../../snp/turin-ask.der'
    else:
        file = 'turin-vcek.pem'
    return response(200, (FIXTURES / file).read_bytes())


async def test_kds_factory_preserves_path_and_shares_only_matching_urls(monkeypatch):
    calls = []

    async def get(self, url):
        calls.append(url)
        return collateral_response(url)

    monkeypatch.setattr(httpx.AsyncClient, 'get', get)
    monkeypatch.setattr(amd.time, 'time', lambda: 1797292800)
    raw = (FIXTURES / 'turin.scale').read_bytes()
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
        base + path for base in ('https://kdsintf.amd.com', proxy) for path in paths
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
    monkeypatch.setattr(snp_collateral, '_cache', object())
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
        )
    )
    snp = AsyncMock(return_value=result)
    deployment = Mock(return_value=None)
    verified = await verify_model_attestation(
        replace(model, compose_manager_attestation=manager),
        MODEL_CLIENT_BINDING,
        verifiers=ModelAttestationVerifiers(
            cpu=CpuVerifiers(amd=snp, intel=intel),
            deployment=deployment,
        ),
    )
    snp.assert_awaited_once_with(
        SnpReportEvidence(report=b'\x01\x02\x03', cert_chain=[b'\xaa\xbb', b'\xcc'])
    )
    intel.assert_called_once_with('bb')
    deployment.assert_called_once_with(verified.deployment)
    assert verified.deployment.compose_manager is not None
    assert verified.deployment.runtime_measurements.snp_launch_measurement == '42' * 48
    assert verified.tcb_status == 'UpToDate'


async def test_custom_snp_preserves_policy_and_deployment_bindings(custom_snp):
    model, result = custom_snp
    snp = Mock(return_value=result)
    verifiers = ModelAttestationVerifiers(cpu=CpuVerifiers(amd=snp))
    with pytest.raises(VerificationError, match='policy.tcb_status_not_allowed'):
        await verify_model_attestation(
            model,
            MODEL_CLIENT_BINDING,
            verifiers=verifiers,
            policy=ModelAttestationPolicy(accepted_tcb_statuses=('OutOfDate',)),
        )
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
    with pytest.raises(VerificationError, match='verifier_error') as error:
        await verify_model_attestation(model, MODEL_CLIENT_BINDING, verifiers=verifiers)
    assert error.value.__cause__ is snp.side_effect


async def test_reports_sharing_downloads_still_authenticate_each_signature(monkeypatch):
    report = (FIXTURES / 'turin.scale').read_bytes()
    damaged = bytearray(report)
    damaged[4 + 0x2A0] ^= 1
    calls = []

    async def get(self, url):
        calls.append(url)
        if url.endswith('/crl') and calls.count(url) == 1:
            return response(200, b'invalid CRL')
        return collateral_response(url)

    monkeypatch.setattr(httpx.AsyncClient, 'get', get)
    monkeypatch.setattr(amd.time, 'time', lambda: 1797292800)

    async def verify(raw):
        model = create_model_attestation(dstack_attestation=raw.hex())
        with pytest.raises(VerificationError) as error:
            await verify_model_attestation(model, MODEL_CLIENT_BINDING)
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


async def test_refetches_only_the_crl_after_next_update(monkeypatch):
    model = create_model_attestation(
        dstack_attestation=(FIXTURES / 'turin.scale').read_bytes().hex()
    )
    calls = []

    async def get(self, url):
        calls.append(url)
        return collateral_response(url)

    async def verify(now):
        monkeypatch.setattr(amd.time, 'time', lambda: now)
        with pytest.raises(VerificationError) as error:
            await verify_model_attestation(model, MODEL_CLIENT_BINDING)
        return error.value.failure.details['reason']

    monkeypatch.setattr(httpx.AsyncClient, 'get', get)
    next_update = 1_799_456_400  # turin.crl
    assert await verify(next_update - 1) == 'expected dstack KMS key provider'
    assert await verify(next_update) == 'AMD CRL outside validity period'
    assert len(calls) == 3
    assert await verify(next_update) == 'AMD CRL outside validity period'
    assert len(calls) == 4
    assert calls[-1].endswith('/crl')


def test_verified_kds_entries_survive_event_loop_changes(monkeypatch):
    get = AsyncMock(return_value=response(200, b'ok'))
    monkeypatch.setattr(httpx.AsyncClient, 'get', get)
    entry = asyncio.run(fetch_snp_collateral(PATH))
    snp_collateral.cache_verified_snp_collateral(entry)
    assert asyncio.run(fetch_snp_collateral(PATH)) is entry
    assert get.await_count == 1
