import asyncio
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest

from nearai_inference_sdk import (
    AmdSnpCollateral,
    CpuCollateral,
    ModelCollateral,
    VerificationError,
    verify_model_attestation,
)
from nearai_inference_sdk.core import model_hardware, snp_collateral
from nearai_inference_sdk.core.snp_collateral import fetch_snp_collateral
from nearai_inference_sdk.utils import verified_cache

from .support.attestation import MODEL_CLIENT_BINDING, create_model_attestation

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
    async def broken_body():
        yield b'partial'
        raise httpx.ReadError('truncated rate limit response')

    now = 0
    monkeypatch.setattr(verified_cache, 'monotonic', lambda: now)
    get = AsyncMock(
        side_effect=[
            httpx.Response(
                429,
                headers={'Retry-After': delay} if delay is not None else {},
                content=broken_body(),
            ),
            response(200, b'ok'),
            response(200, b'new'),
        ]
    )
    wait = AsyncMock()
    monkeypatch.setattr(httpx.AsyncHTTPTransport, 'handle_async_request', get)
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
    monkeypatch.setattr(httpx.AsyncHTTPTransport, 'handle_async_request', get)
    entry = await fetch_snp_collateral(PATH)

    async def wait(delay):
        assert delay == 10
        snp_collateral.cache_verified_snp_collateral(entry)

    monkeypatch.setattr(asyncio, 'sleep', wait)
    assert await fetch_snp_collateral(PATH) is entry
    assert get.await_count == 2


@pytest.mark.parametrize(('elapsed', 'attempts'), [(6, 2), (20, 1)])
async def test_fallback_uses_remaining_time(monkeypatch, elapsed, attempts):
    loop = asyncio.get_running_loop()
    now = 0.0
    monkeypatch.setattr(loop, 'time', lambda: now)
    calls = 0

    async def get(self, request):
        nonlocal now, calls
        calls += 1
        if calls == 1:
            now += elapsed
        return response(429, delay=None)

    wait = AsyncMock()
    monkeypatch.setattr(httpx.AsyncHTTPTransport, 'handle_async_request', get)
    monkeypatch.setattr(asyncio, 'sleep', wait)
    with pytest.raises(VerificationError):
        await fetch_snp_collateral(PATH)
    assert calls == attempts
    if attempts == 2:
        wait.assert_awaited_once_with(10)
    else:
        wait.assert_not_awaited()


@pytest.mark.parametrize(('delay', 'count'), [('0', 2), ('30', 1), ('invalid', 1)])
async def test_bounded_retry(monkeypatch, delay, count):
    get = AsyncMock(return_value=response(429, delay=delay))
    monkeypatch.setattr(httpx.AsyncHTTPTransport, 'handle_async_request', get)
    with pytest.raises(VerificationError) as error:
        await fetch_snp_collateral(PATH)
    assert error.value.failure.code == 'quote.collateral_unavailable'
    assert error.value.failure.retryable
    assert get.await_count == count


async def test_supplied_snp_collateral_verifies_both_certificate_sources_without_kds(
    monkeypatch,
):
    now = 1797292800
    monkeypatch.setattr(model_hardware.time, 'time', lambda: now)
    get = AsyncMock(side_effect=AssertionError('unexpected KDS request'))
    monkeypatch.setattr(model_hardware, 'fetch_snp_collateral', get)
    crl = (FIXTURES / 'turin.crl').read_bytes()
    chain = (FIXTURES / '../../snp/turin-ask.der').read_bytes()
    vcek = (FIXTURES / 'turin-vcek.pem').read_bytes()
    detached = (FIXTURES / 'turin.scale').read_bytes().hex()
    embedded = (
        (Path(__file__).resolve().parents[2] / 'test-fixtures/turin-with-chain.scale')
        .read_bytes()
        .hex()
    )

    async def verify(raw, **kwargs):
        cpu = CpuCollateral(kind='amd', collateral=AmdSnpCollateral(**kwargs))
        return await model_hardware._verify_snp_report(
            raw, model_hardware._prepare(raw), cpu
        )

    supplied = {'crl': crl, 'chain': chain, 'vcek': vcek}
    for raw, data in [(detached, supplied), (embedded, {'crl': crl})]:
        claims = await verify(raw, **data)
        assert claims['report_data'] == detached[2 * 0x54 : 2 * 0x94]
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


async def test_reports_sharing_downloads_still_authenticate_each_signature(monkeypatch):
    report = (FIXTURES / 'turin.scale').read_bytes()
    damaged = bytearray(report)
    damaged[4 + 0x2A0] ^= 1
    calls = []

    async def get(self, request):
        url = str(request.url)
        calls.append(url)
        if url.endswith('/crl') and calls.count(url) == 1:
            return response(200, b'invalid CRL')
        return collateral_response(url)

    monkeypatch.setattr(httpx.AsyncHTTPTransport, 'handle_async_request', get)
    monkeypatch.setattr(model_hardware.time, 'time', lambda: 1797292800)

    async def verify(raw):
        model = create_model_attestation(dstack_attestation=raw.hex())
        with pytest.raises(VerificationError) as error:
            await model_hardware.verify_model_hardware(model, None, None)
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

    async def get(self, request):
        url = str(request.url)
        calls.append(url)
        return collateral_response(url)

    async def verify(now):
        monkeypatch.setattr(model_hardware.time, 'time', lambda: now)
        with pytest.raises(VerificationError) as error:
            await model_hardware.verify_model_hardware(model, None, None)
        return error.value.failure.details['reason']

    monkeypatch.setattr(httpx.AsyncHTTPTransport, 'handle_async_request', get)
    next_update = 1_799_456_400  # turin.crl
    assert await verify(next_update - 1) == 'expected dstack KMS key provider'
    assert await verify(next_update) == 'AMD CRL outside validity period'
    assert len(calls) == 3
    assert await verify(next_update) == 'AMD CRL outside validity period'
    assert len(calls) == 4
    assert calls[-1].endswith('/crl')


def test_verified_kds_entries_survive_event_loop_changes(monkeypatch):
    get = AsyncMock(return_value=response(200, b'ok'))
    monkeypatch.setattr(httpx.AsyncHTTPTransport, 'handle_async_request', get)
    entry = asyncio.run(fetch_snp_collateral(PATH))
    snp_collateral.cache_verified_snp_collateral(entry)
    assert asyncio.run(fetch_snp_collateral(PATH)) is entry
    assert get.await_count == 1
