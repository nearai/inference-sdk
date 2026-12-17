import asyncio
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest

from nearai_inference_sdk import VerificationError
from nearai_inference_sdk.core import model_hardware
from nearai_inference_sdk.core.snp_collateral import fetch_snp_collateral

from .support.attestation import create_model_attestation

PATH = '/vcek/v1/Turin/chip?fmcSPL=1'


def response(status, body=b'', delay='0'):
    return httpx.Response(
        status,
        headers={'Retry-After': delay},
        content=body,
        request=httpx.Request('GET', 'https://example.test'),
    )


async def test_overlapping_downloads_share_only_one_retry(monkeypatch):
    get = AsyncMock(
        side_effect=[
            response(429, delay='10'),
            response(200, b'ok'),
            response(200, b'new'),
        ]
    )
    wait = AsyncMock()
    monkeypatch.setattr(httpx.AsyncClient, 'get', get)
    monkeypatch.setattr(asyncio, 'sleep', wait)
    results = await asyncio.gather(*(fetch_snp_collateral(PATH) for _ in range(3)))
    assert results == ['6f6b'] * 3
    assert get.await_count == 2
    wait.assert_awaited_once_with(10)
    assert await fetch_snp_collateral(PATH) == '6e6577'
    assert get.await_count == 3


@pytest.mark.parametrize(('delay', 'count'), [('0', 2), ('60', 1), ('invalid', 1)])
async def test_bounded_retry(monkeypatch, delay, count):
    get = AsyncMock(return_value=response(429, delay=delay))
    monkeypatch.setattr(httpx.AsyncClient, 'get', get)
    with pytest.raises(VerificationError) as error:
        await fetch_snp_collateral(PATH)
    assert error.value.failure.code == 'quote.collateral_unavailable'
    assert error.value.failure.retryable
    assert get.await_count == count


async def test_reports_sharing_downloads_still_authenticate_each_signature(monkeypatch):
    fixtures = Path(__file__).resolve().parents[2] / 'rs/src/dstack/fixtures'
    report = (fixtures / 'turin.scale').read_bytes()
    damaged = bytearray(report)
    damaged[4 + 0x2A0] ^= 1
    calls = []

    async def get(self, url):
        calls.append(url)
        if url.endswith('/crl'):
            file = 'turin.crl'
        elif url.endswith('/cert_chain'):
            file = '../../snp/turin-ask.der'
        else:
            file = 'turin-vcek.pem'
        return response(200, (fixtures / file).read_bytes())

    monkeypatch.setattr(httpx.AsyncClient, 'get', get)
    monkeypatch.setattr(model_hardware.time, 'time', lambda: 1797292800)

    async def verify(raw):
        model = create_model_attestation(dstack_attestation=raw.hex())
        with pytest.raises(VerificationError) as error:
            await model_hardware.verify_model_hardware(model, None, None)
        return error.value.failure.details['reason']

    good, bad = await asyncio.gather(verify(report), verify(damaged))
    assert 'expected dstack KMS key provider' in good
    assert 'invalid SNP report signature' in bad
    assert len(calls) == 3
