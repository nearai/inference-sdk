from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from nearai_inference_sdk import (
    GatewayVerificationOptions,
    ModelVerificationOptions,
    VerificationError,
    create_default_intel_cpu_verifier,
)
from nearai_inference_sdk.attestation.dstack import verify_tdx_quote
from nearai_inference_sdk.hardware import intel
from nearai_inference_sdk.types.attestation_common import TcbStatus
from nearai_inference_sdk.types.verification import (
    GatewayAttestationPolicy,
    TdxQuoteVerificationResult,
)

from .support.attestation import BOOT_MEASUREMENTS, create_model_quote
from .support.gateway import MODEL, Gateway


def _td10(quote: TdxQuoteVerificationResult) -> dict[str, str]:
    return {
        'report_data': quote.report_data.hex(),
        'mr_config_id': quote.mr_config_id.hex(),
        'mr_td': BOOT_MEASUREMENTS.mr_td.hex(),
        'rt_mr0': BOOT_MEASUREMENTS.rt_mr0.hex(),
        'rt_mr1': BOOT_MEASUREMENTS.rt_mr1.hex(),
        'rt_mr2': BOOT_MEASUREMENTS.rt_mr2.hex(),
        'rt_mr3': quote.rt_mr3.hex(),
        'td_attributes': '00' * 8,
    }


async def test_client_shares_intel_collateral_only_across_its_own_roles(monkeypatch):
    gateway = Gateway()
    gateway.install(monkeypatch)
    parsed = SimpleNamespace(
        cert_chain_pem_bytes=lambda: b'common PCK chain',
        header=SimpleNamespace(tee_type=129),
    )
    download = AsyncMock(return_value=(None, object()))
    verify = Mock(side_effect=lambda raw, _: gateway.quotes[raw.hex()])
    monkeypatch.setattr(intel, 'Quote', SimpleNamespace(parse=lambda _: parsed))
    monkeypatch.setattr(intel, 'download_intel_collateral', download)
    monkeypatch.setattr(intel, '_verify_with_collateral', verify)
    options = {
        'gateway_verification': GatewayVerificationOptions(
            include_spki_fingerprint=False
        ),
        'model_verification': ModelVerificationOptions(),
        'attestation_cache_time_to_live_ms': 0,
    }
    async with gateway.client(**options) as first, gateway.client(**options) as second:
        await first.verify_deployment(MODEL)
        await first.verify_deployment(MODEL)
        assert download.await_count == 1
        await second.verify_deployment(MODEL)
        assert download.await_count == 2
        assert verify.call_count == len(gateway.quotes) == 6


async def test_quote_factories_route_collateral_and_keep_configuration_isolated(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    quote = create_model_quote(boot_measurements=BOOT_MEASUREMENTS)
    collateral = object()
    requests: list[tuple[str, bytes]] = []
    verified_quotes: list[tuple[bytes, object, int]] = []
    parsed_quotes: list[bytes] = []
    report = {'report': {'TD10': _td10(quote)}}

    async def get_collateral(url: str, raw: bytes, parsed) -> object:
        requests.append((url, raw))
        return None, collateral

    def verify(raw: bytes, supplied_collateral: object, now: int) -> object:
        verified_quotes.append((raw, supplied_collateral, now))
        return SimpleNamespace(
            status=quote.tcb_status,
            advisory_ids=quote.advisory_ids,
            to_json=lambda: json.dumps(report),
        )

    def parse(raw):
        parsed_quotes.append(raw)
        return SimpleNamespace(
            cert_chain_pem_bytes=lambda: raw[:1], header=SimpleNamespace(tee_type=129)
        )

    monkeypatch.setattr(intel, 'Quote', SimpleNamespace(parse=parse))
    monkeypatch.setattr(intel, 'download_intel_collateral', get_collateral)
    monkeypatch.setattr(intel, 'verify', verify)
    monkeypatch.setattr(intel, '_unix_time', lambda: 1800000000)
    first = create_default_intel_cpu_verifier(pccs_url='https://first.example/pccs')
    second = create_default_intel_cpu_verifier(pccs_url='https://second.example/pccs')
    default = create_default_intel_cpu_verifier()
    now = 0
    monkeypatch.setattr(
        'nearai_inference_sdk.hardware.verified_cache.monotonic', lambda: now
    )
    verifiers = (first, second, first, default, None, first)
    inputs = ['aabb', 'aabb', 'aa01', 'aabb', 'aabb', 'bb01']
    for verifier, raw in zip(verifiers, inputs, strict=True):
        assert await verify_tdx_quote(raw, None, verifier) == quote

    assert requests == [
        ('https://first.example/pccs', bytes.fromhex('aabb')),
        ('https://second.example/pccs', bytes.fromhex('aabb')),
        ('https://api.trustedservices.intel.com', bytes.fromhex('aabb')),
        ('https://api.trustedservices.intel.com', bytes.fromhex('aabb')),
        ('https://first.example/pccs', bytes.fromhex('bb01')),
    ]
    assert parsed_quotes == [bytes.fromhex(raw) for raw in inputs]
    assert verified_quotes == [(raw, collateral, 1800000000) for raw in parsed_quotes]
    now = 29.99
    assert await first('aa02') == quote
    assert len(requests) == 5
    now = 30
    assert await first('aa03') == quote
    assert len(requests) == 6


@pytest.mark.parametrize(
    ('report_type', 'status', 'accepted_by_default'),
    [
        ('TD15', 'TDRelaunchAdvised', True),
        ('TD15Ex', 'TDRelaunchAdvisedConfigurationNeeded', False),
    ],
)
async def test_dcap_td15_reports_and_tcb_policy(
    monkeypatch: pytest.MonkeyPatch,
    report_type: str,
    status: TcbStatus,
    accepted_by_default: bool,
) -> None:
    quote = create_model_quote(boot_measurements=BOOT_MEASUREMENTS)
    report_body = {'base': _td10(quote)}
    if report_type == 'TD15Ex':
        report_body = {'base': report_body}
    verified = SimpleNamespace(
        status=status,
        advisory_ids=(),
        to_json=lambda: json.dumps({'report': {report_type: report_body}}),
    )

    async def get_collateral(_: str, __: bytes, parsed) -> object:
        return None, object()

    monkeypatch.setattr(
        intel,
        'Quote',
        SimpleNamespace(
            parse=lambda _: SimpleNamespace(
                cert_chain_pem_bytes=lambda: None, header=SimpleNamespace(tee_type=129)
            )
        ),
    )
    monkeypatch.setattr(intel, 'download_intel_collateral', get_collateral)
    monkeypatch.setattr(intel, 'verify', lambda *_: verified)
    result = await create_default_intel_cpu_verifier()('aabb')
    assert result.report_data == quote.report_data
    assert result.mr_config_id == quote.mr_config_id
    assert result.rt_mr3 == quote.rt_mr3
    assert result.boot_measurements == BOOT_MEASUREMENTS
    assert result.tcb_status == status
    if accepted_by_default:
        assert await verify_tdx_quote('aabb', None, None) == result
    else:
        with pytest.raises(VerificationError) as raised:
            await verify_tdx_quote('aabb', None, None)
        assert raised.value.failure.code == 'policy.tcb_status_not_allowed'
    policy = GatewayAttestationPolicy(accepted_tcb_statuses=(status,))
    assert await verify_tdx_quote('aabb', policy, None) == result


@pytest.mark.parametrize('stage', ['collateral', 'verification'])
async def test_quote_factory_propagates_collateral_and_verification_failures(
    monkeypatch: pytest.MonkeyPatch, stage: str
) -> None:
    requests: list[str] = []
    verification_calls: list[bytes] = []

    async def get_collateral(url: str, _: bytes, parsed) -> object:
        requests.append(url)
        if stage == 'collateral':
            raise OSError('unavailable')
        return None, object()

    def verify(raw: bytes, _: object, __: int) -> None:
        verification_calls.append(raw)
        raise ValueError('untrusted collateral')

    monkeypatch.setattr(
        intel,
        'Quote',
        SimpleNamespace(
            parse=lambda _: SimpleNamespace(
                cert_chain_pem_bytes=lambda: None, header=SimpleNamespace(tee_type=129)
            )
        ),
    )
    monkeypatch.setattr(intel, 'download_intel_collateral', get_collateral)
    monkeypatch.setattr(intel, 'verify', verify)
    verifier = create_default_intel_cpu_verifier(pccs_url='https://proxy.example/pccs')
    with pytest.raises(VerificationError) as raised:
        await verifier('aabb')

    with pytest.raises(VerificationError):
        await verifier('aabb')
    assert requests == ['https://proxy.example/pccs'] * 2
    if stage == 'collateral':
        assert raised.value.failure.code == 'quote.collateral_unavailable'
        assert raised.value.retryable
        assert verification_calls == []
    else:
        assert raised.value.failure.code == 'quote.verification_failed'
        assert raised.value.failure.details == {'reason': 'verifier_error'}
        assert not raised.value.retryable
        assert verification_calls == [b'\xaa\xbb'] * 2


async def test_pck_crl_expiry_evicts_cached_collateral(monkeypatch):
    fixtures = Path(__file__).resolve().parents[2] / 'test-fixtures/dcap'
    quote = (fixtures / 'tdx_quote').read_bytes().hex()
    collateral = intel.QuoteCollateralV3.from_json(
        (fixtures / 'tdx_quote_collateral.json').read_text()
    )
    calls = 0

    async def load(*_):
        nonlocal calls
        calls += 1
        return None, collateral

    next_update = 1752919235
    now = next_update - 1
    monkeypatch.setattr(intel, '_unix_time', lambda: now)
    monkeypatch.setattr(intel, 'download_intel_collateral', load)
    verify = create_default_intel_cpu_verifier('https://expiry.example')
    await verify(quote)
    now = next_update + 1
    for expected in [1, 2]:
        with pytest.raises(VerificationError) as raised:
            await verify(quote)
        assert raised.value.failure.code == 'quote.verification_failed'
        assert calls == expected
