"""Exercise one-shot entry points and compare their behavior with the client."""

import asyncio
from dataclasses import replace
from typing import get_type_hints
from unittest.mock import AsyncMock

import pytest

from nearai_inference_sdk import (
    ApiError,
    CpuVerifiers,
    GatewayAttestationVerifiers,
    GatewayVerificationOptions,
    GatewayVerificationPolicy,
    InferenceClient,
    InferenceOptions,
    ModelAttestationVerifiers,
    ModelVerificationOptions,
    ModelVerificationPolicy,
    PreflightOptions,
    ResponseReceipt,
    VerificationError,
    create_chat_completion,
    create_message,
    create_response,
    create_response_receipt,
    system_one,
    verify_deployment,
    verify_response,
)
from nearai_inference_sdk.cloud_api import connection as cloud_api

from .support.attestation import TLS_FINGERPRINT
from .support.gateway import BASE_URL, MESSAGES, MODEL, Gateway
from .support.systemone import REQUEST, DecisionGateway
from .test_messages import MessagesGateway
from .test_responses import ResponsesGateway


def test_inference_options_expose_receipt_type():
    assert get_type_hints(InferenceOptions)['receipt'] == ResponseReceipt | None


def connection(gateway):
    cpu = CpuVerifiers(intel=gateway.quotes.__getitem__)
    return {
        'api_key': 'test-key',
        'base_url': BASE_URL,
        'gateway_verification': GatewayVerificationOptions(
            verifiers=GatewayAttestationVerifiers(cpu=cpu)
        ),
        'model_verification': ModelVerificationOptions(
            verifiers=ModelAttestationVerifiers(cpu=cpu)
        ),
    }


@pytest.mark.parametrize('streaming', [False, True])
async def test_chat_closes_connections_and_retains_pin(monkeypatch, streaming):
    gateway = Gateway()
    gateway.install(monkeypatch)
    receipt = create_response_receipt()
    options = InferenceOptions(
        **connection(gateway), receipt=receipt, e2ee=True, e2ee_version=3
    )
    result = await create_chat_completion(
        model=MODEL, messages=MESSAGES, options=options, stream=streaming
    )
    if streaming:
        assert not gateway.transports[0].is_closed
        chunks = [chunk async for chunk in result]
        assert chunks[0].id == 'chatcmpl-1'
    else:
        assert result.id == 'chatcmpl-1'
    assert gateway.transports[0].is_closed
    assert gateway.signature_requests == 0

    first, second = await asyncio.gather(
        verify_response(receipt), verify_response(receipt)
    )
    assert first.id == second.id == 'chatcmpl-1'
    assert first.signature_kind == 'provider_tee'
    first.attestation.report.event_log.clear()
    assert second.attestation.report.event_log
    assert await verify_response(receipt) == second
    assert gateway.signature_requests == 1
    assert gateway.pins == [TLS_FINGERPRINT, TLS_FINGERPRINT]
    assert gateway.transports[1].is_closed
    with pytest.raises(ApiError, match='api.invalid_input'):
        await create_chat_completion(model=MODEL, messages=MESSAGES, options=options)
    assert gateway.gateway_requests == 1
    assert len(gateway.completion_requests) == 1


async def test_stopped_chat_stream_has_no_verifiable_response(monkeypatch):
    gateway = Gateway()
    gateway.tail_gate = asyncio.Event()
    gateway.install(monkeypatch)
    receipt = create_response_receipt()
    options = InferenceOptions(**connection(gateway), receipt=receipt)
    stream = await create_chat_completion(
        model=MODEL, messages=MESSAGES, stream=True, options=options
    )
    async with stream:
        assert (await anext(stream)).id == 'chatcmpl-1'
    assert stream.response.is_closed
    with pytest.raises(ApiError, match='api.transport_failed'):
        await verify_response(receipt)
    assert gateway.signature_requests == 0


@pytest.mark.parametrize(
    'gateway_type,create,kwargs',
    [
        (ResponsesGateway, create_response, {'input': 'Hello'}),
        (MessagesGateway, create_message, {'messages': MESSAGES, 'max_tokens': 128}),
    ],
)
@pytest.mark.parametrize('streaming', [False, True])
async def test_native_gateway_receipts(
    monkeypatch, gateway_type, create, kwargs, streaming
):
    gateway = gateway_type(streaming=streaming)
    gateway.install(monkeypatch)
    receipt = create_response_receipt()
    options = InferenceOptions(**connection(gateway), receipt=receipt)
    result = await create(model=MODEL, options=options, stream=streaming, **kwargs)
    if streaming:
        async with result:
            assert [event async for event in result]
        assert result.response.is_closed
    verified = await verify_response(receipt)
    if not streaming:
        assert verified.id == result.id
    assert verified.signature_kind == 'gateway'
    assert gateway.signature_requests == 1


async def test_system_one_receipt(monkeypatch):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    receipt = create_response_receipt()
    result = await system_one(
        **REQUEST, options=InferenceOptions(**connection(gateway), receipt=receipt)
    )
    assert (await verify_response(receipt)).id == result.decision_id


async def test_standalone_sessions_do_not_share_evidence(monkeypatch):
    gateway = Gateway()
    gateway.install(monkeypatch)
    options = PreflightOptions(**connection(gateway))
    assert len((await verify_deployment(MODEL, options=options)).models) == 1
    assert len((await verify_deployment(MODEL, options=options)).models) == 1
    assert gateway.gateway_requests == 2
    assert gateway.model_requests == [MODEL, MODEL]
    assert not gateway.completion_requests


@pytest.mark.parametrize(
    'options,field',
    [
        ({'ohttp': True, 'signing_algo': 'ecdsa'}, 'signing_algo'),
        ({'signing_algo': 'unsupported'}, 'signing_algo'),
        (
            {'e2ee': True, 'e2ee_version': 3, 'model_key_mode': 'ephemeral'},
            'model_key_mode',
        ),
        ({'model_key_mode': 'ephemeral'}, 'model_key_mode'),
    ],
)
async def test_invalid_options_fail_before_client_or_standalone_preflight(
    monkeypatch, options, field
):
    send = AsyncMock()
    monkeypatch.setattr(cloud_api, 'default_fetch', send)
    with pytest.raises(ApiError) as client:
        InferenceClient(**options)
    with pytest.raises(ApiError) as standalone:
        await verify_deployment(MODEL, options=PreflightOptions(**options))
    for error in (client.value, standalone.value):
        assert error.failure.code == 'api.invalid_input'
        assert error.failure.details['field'] == field
        assert error.failure.details['reason'] == 'unsupported_value'
    send.assert_not_awaited()


@pytest.mark.parametrize('use_default', [True, False])
async def test_golden_rejects_gateway_only_before_inference(monkeypatch, use_default):
    gateway = Gateway(kind='gateway')
    gateway.metadata = {'providerType': 'typesafe', 'attestationSupported': False}
    gateway.install(monkeypatch)
    verifier = AsyncMock()
    golden = True if use_default else verifier
    options = PreflightOptions(**connection(gateway), golden_measurements=golden)
    with pytest.raises(
        VerificationError, match='policy.model_attestation_required'
    ) as exc:
        await verify_deployment(MODEL, options=options)
    error = exc.value
    assert error.partial_result.gateway is not None
    assert not error.partial_result.models
    async with gateway.client(e2ee=False, golden_measurements=golden) as client:
        with pytest.raises(
            VerificationError, match='policy.model_attestation_required'
        ):
            await client.verify_deployment(MODEL)
    assert not gateway.model_requests
    assert not gateway.completion_requests
    verifier.assert_not_awaited()


@pytest.mark.parametrize(
    'gateway_type,create,kwargs',
    [
        (Gateway, create_chat_completion, {}),
        (MessagesGateway, create_message, {'max_tokens': 128}),
    ],
)
async def test_provider_environment_is_not_forwarded_to_gateway(
    monkeypatch, gateway_type, create, kwargs
):
    monkeypatch.setenv('OPENAI_CUSTOM_HEADERS', 'X-Provider-Header: test-openai')
    monkeypatch.setenv('ANTHROPIC_CUSTOM_HEADERS', 'X-Provider-Header: test-anthropic')
    monkeypatch.setenv('OPENAI_ORG_ID', 'test-org')
    monkeypatch.setenv('OPENAI_PROJECT_ID', 'test-project')
    gateway = gateway_type()
    gateway.install(monkeypatch)
    await create(
        model=MODEL,
        messages=MESSAGES,
        options=InferenceOptions(
            **connection(gateway), headers={'X-User-Header': 'explicit'}
        ),
        extra_headers={'X-Request': 'request'},
        **kwargs,
    )
    request = gateway.completion_requests[0]
    assert request.extensions['timeout']['connect'] is not None
    assert request.extensions['timeout']['read'] is not None
    headers = request.headers
    assert 'x-provider-header' not in headers
    assert 'openai-organization' not in headers
    assert 'openai-project' not in headers
    assert headers['x-user-header'] == 'explicit'
    assert headers['x-request'] == 'request'


@pytest.mark.parametrize('capture', [False, True])
async def test_encrypted_stream_validates_id_even_without_receipt(monkeypatch, capture):
    gateway = Gateway()
    gateway.chat_body = b'data: [DONE]\n\n'
    gateway.install(monkeypatch)
    options = InferenceOptions(
        **connection(gateway),
        e2ee=True,
        e2ee_version=3,
        receipt=create_response_receipt() if capture else None,
    )
    stream = await create_chat_completion(
        model=MODEL, messages=MESSAGES, stream=True, options=options
    )
    async with stream:
        with pytest.raises(ApiError, match='api.invalid_response'):
            await anext(stream)
    assert not gateway.signature_requests


async def test_standalone_deployment_policies_apply_to_preflight_and_inference(
    monkeypatch,
):
    gateway = Gateway()
    gateway.install(monkeypatch)
    config = connection(gateway)
    checked = []
    config['gateway_verification'] = replace(
        config['gateway_verification'],
        policy=GatewayVerificationPolicy(deployment=checked.append),
    )
    config['model_verification'] = replace(
        config['model_verification'],
        policy=ModelVerificationPolicy(
            deployment=lambda model, deployment: checked.append((model, deployment))
        ),
    )
    result = await verify_deployment(MODEL, options=PreflightOptions(**config))
    expected = [result.gateway.deployment, (MODEL, result.models[0].deployment)]
    assert checked == expected
    await create_chat_completion(
        model=MODEL, messages=MESSAGES, options=InferenceOptions(**config)
    )
    assert checked == expected * 2
    assert len(gateway.completion_requests) == 1
