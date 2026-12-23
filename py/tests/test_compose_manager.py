"""Check the shared Compose Manager action log through deployment preflight."""

import json
from dataclasses import replace
from hashlib import sha256
from unittest.mock import Mock

import httpx
import pytest

from nearai_inference_sdk import (
    ApiError,
    CpuVerifiers,
    ModelAttestationVerifiers,
    ModelVerificationOptions,
    ModelVerificationPolicy,
    VerificationError,
)

from .support.attestation import (
    APP_COMPOSE,
    BOOT_MEASUREMENTS,
    boot_log,
    create_model_quote,
)
from .support.gateway import MODEL, Gateway
from .support.paths import SHARED_FIXTURES

LOG = json.loads((SHARED_FIXTURES / 'compose-manager/deployment.json').read_bytes())


@pytest.fixture
def manager():
    return {
        'actions': [dict(reversed(entry.items())) for entry in LOG['actions']],
        'actions_hash': LOG['actions_hash'],
        'quote': 'bb',
    }


async def verify(
    monkeypatch,
    manager,
    policy,
    *,
    digest=LOG['actions_hash'],
    model_boot=None,
    model_events=(),
    manager_events=(),
    **quote,
):
    gateway = Gateway()
    handle = gateway.handle

    async def with_manager(request):
        response = await handle(request)
        if (
            request.url.path != '/v1/attestation/report'
            or 'model' not in request.url.params
        ):
            return response
        body = response.json()
        model = body['model_attestations'][0]
        nonce = model['request_nonce']
        model['event_log'], rtmr3 = boot_log(*model_events)
        model_id = model['intel_quote']
        gateway.quotes[model_id] = replace(
            gateway.quotes[model_id], boot_measurements=model_boot, rt_mr3=rtmr3
        )
        events, manager_rtmr3 = boot_log(*manager_events)
        model['compose_manager_attestation'] = {
            'nonce': nonce,
            'event_log': events,
            **manager,
        }
        quote.setdefault('rt_mr3', manager_rtmr3)
        gateway.quotes['bb'] = create_model_quote(
            report_data=bytes.fromhex(digest + nonce), **quote
        )
        return httpx.Response(200, json=body)

    monkeypatch.setattr(gateway, 'handle', with_manager)
    gateway.install(monkeypatch)
    checks = ModelVerificationOptions(
        verifiers=ModelAttestationVerifiers(
            cpu=CpuVerifiers(intel=gateway.quotes.__getitem__)
        ),
        policy=ModelVerificationPolicy(deployment=policy),
    )
    async with gateway.client(model_verification=checks) as client:
        return await client.verify_deployment(MODEL)


async def test_manager_authenticates_actions_regardless_of_wire_key_order(
    monkeypatch, manager
):
    policy = Mock(return_value=None)
    result = await verify(monkeypatch, manager, policy)
    deployment = result.models[0].deployment
    assert deployment.compose_manager.actions == tuple(LOG['actions'])
    policy.assert_called_once_with(MODEL, deployment)
    raw = result.models[0].report.compose_manager_attestation
    raw.actions[0]['services'][0] = 'changed'
    assert deployment.compose_manager.actions[0]['services'] == ['model']


async def test_manager_matches_boot_measurements_by_value(monkeypatch, manager):
    events = (
        ('app-id', 'ab' * 20),
        ('mr-kms', 'bc' * 32),
        ('os-image-hash', 'cd' * 32),
        ('compose-hash', sha256(APP_COMPOSE.encode()).hexdigest()),
    )
    policy = Mock(return_value=None)
    await verify(
        monkeypatch,
        manager,
        policy,
        model_boot=BOOT_MEASUREMENTS,
        boot_measurements=BOOT_MEASUREMENTS,
        model_events=events,
        manager_events=[(name, '0x' + value.upper()) for name, value in events],
    )
    policy.assert_called_once()


async def assert_boot_mismatch(monkeypatch, manager, **options):
    policy = Mock(return_value=None)
    with pytest.raises(VerificationError) as raised:
        await verify(monkeypatch, manager, policy, **options)
    assert raised.value.failure.code == 'binding.compose_manager_boot_mismatch'
    policy.assert_not_called()


@pytest.mark.parametrize(
    'model_boot,manager_boot',
    [
        (BOOT_MEASUREMENTS, None),
        (None, BOOT_MEASUREMENTS),
        *[
            (BOOT_MEASUREMENTS, replace(BOOT_MEASUREMENTS, **{field: bytes(48)}))
            for field in ('mr_td', 'rt_mr0', 'rt_mr1', 'rt_mr2')
        ],
        (replace(BOOT_MEASUREMENTS, mr_td=b''),) * 2,
    ],
)
async def test_manager_requires_matching_tdx_registers(
    monkeypatch, manager, model_boot, manager_boot
):
    await assert_boot_mismatch(
        monkeypatch, manager, model_boot=model_boot, boot_measurements=manager_boot
    )


@pytest.mark.parametrize('field', ['app-id', 'mr-kms', 'os-image-hash'])
@pytest.mark.parametrize(
    'model_value,manager_value', [('ab', 'cd'), ('', None), (None, '')]
)
async def test_manager_requires_matching_boot_events(
    monkeypatch, manager, field, model_value, manager_value
):
    await assert_boot_mismatch(
        monkeypatch,
        manager,
        model_events=[] if model_value is None else [(field, model_value)],
        manager_events=[] if manager_value is None else [(field, manager_value)],
    )


@pytest.mark.parametrize(
    'evidence,quote,code',
    [
        (
            {
                'actions': [
                    {**LOG['actions'][0], 'file': 'other.yaml'},
                    *LOG['actions'][1:],
                ]
            },
            {},
            'binding.compose_manager_actions_mismatch',
        ),
        ({'actions_hash': '00' * 32}, {}, 'binding.compose_manager_actions_mismatch'),
        ({'actions_hash': 'aa'}, {}, 'input.invalid'),
        ({'nonce': 'aa'}, {}, 'input.invalid'),
        ({'nonce': 'ff' * 32}, {}, 'binding.nonce_mismatch'),
        ({'report_data': 'zz'}, {}, 'binding.report_data_invalid'),
        ({'report_data': '00' * 64}, {}, 'binding.report_data_mismatch'),
        ({}, {'digest': '00' * 32}, 'binding.compose_manager_actions_mismatch'),
        (
            {},
            {'mr_config_id': b'\x02' + create_model_quote().mr_config_id[1:]},
            'measurement.mrconfigid_invalid',
        ),
        (
            {},
            {'mr_config_id': b'\x01' + bytes(47)},
            'measurement.app_compose_mrconfigid_mismatch',
        ),
        (
            {},
            {'mr_config_id': b'\x01' + bytes(47), 'rt_mr3': bytes(48)},
            'measurement.rtmr3_mismatch',
        ),
        (
            {},
            {'manager_events': [('compose-hash', '00' * 32)]},
            'measurement.app_compose_mrconfigid_mismatch',
        ),
        (
            {},
            {'model_events': [('compose-hash', '00' * 32)]},
            'measurement.app_compose_mrconfigid_mismatch',
        ),
        ({}, {'rt_mr3': bytes(48)}, 'measurement.rtmr3_mismatch'),
        ({}, {'debug_enabled': True}, 'policy.debug_enabled'),
    ],
)
async def test_invalid_manager_blocks_policy(
    monkeypatch, manager, evidence, quote, code
):
    policy = Mock(return_value=None)
    with pytest.raises(VerificationError) as raised:
        await verify(monkeypatch, manager | evidence, policy, **quote)
    assert raised.value.failure.code == code
    policy.assert_not_called()


@pytest.mark.parametrize(
    'field,value',
    [
        ('actions', 'not an array'),
        ('actions', None),
        ('actions_hash', None),
        ('quote', None),
    ],
)
async def test_invalid_manager_fields_are_rejected_at_decode(
    monkeypatch, manager, field, value
):
    if value is None:
        del manager[field]
    else:
        manager[field] = value
    policy = Mock(return_value=None)
    with pytest.raises(ApiError) as raised:
        await verify(monkeypatch, manager, policy)
    assert raised.value.failure.code == 'api.invalid_response'
    assert (
        raised.value.failure.details['path']
        == f'model_attestations[0].compose_manager_attestation.{field}'
    )
    policy.assert_not_called()
