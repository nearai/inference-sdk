"""Standalone inference, explicit deployment checks, and receipt verification."""

import asyncio
import json
from dataclasses import replace
from unittest.mock import AsyncMock

import httpx
import openai
import pytest

from nearai_inference_sdk import (
    ApiError,
    ChatCompletionOptions,
    GatewayVerificationPolicy,
    InferenceClient,
    MessageOptions,
    ModelKey,
    ModelVerificationPolicy,
    ResponseOptions,
    SystemOneOptions,
    VerificationError,
    VerifyDeploymentOptions,
    create_chat_completion,
    create_message,
    create_ohttp_client,
    create_pinned_tls_client,
    create_response,
    create_response_receipt,
    fetch_completion_signature,
    get_sdk_error,
    system_one,
    verify_deployment,
    verify_response,
)
from nearai_inference_sdk.cloud_api import connection as cloud_api
from nearai_inference_sdk.encryption.classical import (
    decrypt_e2ee_bytes_with_shared_secret,
)
from nearai_inference_sdk.encryption.v4.classical import (
    E2EE_V4_FRAME_KIND_RESPONSE,
    build_e2ee_v4_request_aad,
    encrypt_e2ee_v4_blob,
)
from nearai_inference_sdk.encryption.v4.frames import decode_e2ee_v4_request_frame

from .support.attestation import TLS_FINGERPRINT
from .support.gateway import BASE_URL, MESSAGES, MODEL, Gateway
from .support.gateway_ohttp import ObliviousGateway
from .support.systemone import REQUEST, DecisionGateway
from .test_ephemeral_model_key import model_reports
from .test_messages import MessagesGateway
from .test_responses import ResponsesGateway


@pytest.mark.parametrize('streaming', [False, True])
async def test_plain_chat_only_posts_and_closes_its_connection(monkeypatch, streaming):
    gateway = Gateway()
    gateway.install(monkeypatch)
    transport = gateway.install_direct(monkeypatch)
    result = await create_chat_completion(
        model=MODEL,
        messages=MESSAGES,
        stream=streaming,
        options=ChatCompletionOptions(api_key='test-key'),
    )
    if streaming:
        assert not transport.is_closed
        chunks = [chunk async for chunk in result]
        assert chunks[0].id == 'chatcmpl-1'
    else:
        assert result.id == 'chatcmpl-1'
    assert transport.is_closed
    assert not gateway.attestation_headers
    assert len(gateway.headers) == 1
    (request,) = gateway.completion_requests
    assert request.method == 'POST'
    assert request.headers['authorization'] == 'Bearer test-key'
    assert 'x-model-pub-key' not in request.headers
    assert b'Hello' in request.content


async def test_missing_key_never_sends_plaintext_or_fetches_evidence(monkeypatch):
    send = AsyncMock()
    monkeypatch.setattr(cloud_api, 'default_fetch', send)
    async with httpx.AsyncClient(transport=httpx.MockTransport(send)) as http:
        with pytest.raises(ApiError, match='api.invalid_input') as error:
            await create_chat_completion(
                model=MODEL,
                messages=MESSAGES,
                options=ChatCompletionOptions(http_client=http, e2ee=True),
            )
    assert error.value.failure.details['field'] == 'model_key'
    send.assert_not_awaited()


@pytest.mark.parametrize('streaming', [False, True])
async def test_explicit_encryption_transport_and_signature_lookup(
    monkeypatch, streaming
):
    gateway = ObliviousGateway()
    gateway.install(monkeypatch)
    deployment = await verify_deployment(
        MODEL, options=gateway.deployment_options(api_key='preflight-key', ohttp=True)
    )
    assert [headers['authorization'] for headers in gateway.headers] == [
        'Bearer preflight-key',
        'Bearer preflight-key',
    ]
    assert deployment.model_key == ModelKey(
        signing_algo='ed25519', public_key=gateway.public_key, key_mode='standard'
    )
    assert deployment.ohttp_key_config == gateway.ohttp_gateway.key_config
    receipt = create_response_receipt()
    pin = deployment.gateway.tls_binding.spki_fingerprint
    async with (
        create_pinned_tls_client(pin) as pinned,
        create_ohttp_client(
            deployment.ohttp_key_config, base_url=BASE_URL, http_client=pinned
        ) as encrypted,
    ):
        options = ChatCompletionOptions(
            api_key='send-key',
            base_url=BASE_URL,
            http_client=encrypted,
            model_key=deployment.model_key,
            e2ee=True,
            e2ee_version=3,
            receipt=receipt,
        )
        result = await create_chat_completion(
            model=MODEL, messages=MESSAGES, options=options, stream=streaming
        )
        if streaming:
            chunks = [chunk async for chunk in result]
            assert chunks[0].choices[0].delta.content == 'Hello back'
        else:
            assert result.choices[0].message.content == 'Hello back'
        assert not encrypted.is_closed
        assert gateway.signature_requests == 0
        assert b'Hello' not in gateway.completion_requests[0].content
        assert gateway.outer_requests[0].headers['authorization'] == 'Bearer send-key'
        verified = await verify_response(
            receipt,
            gateway=deployment.gateway,
            models=deployment.models,
            base_url=BASE_URL,
            api_key='lookup-key',
            http_client=pinned,
            headers={'X-Request': 'verification'},
        )
        assert verified.id == receipt.id == 'chatcmpl-1'
        assert verified.signature_kind == 'provider_tee'
        assert gateway.headers[-1]['authorization'] == 'Bearer lookup-key'
        assert gateway.headers[-1]['x-request'] == 'verification'
        assert not pinned.is_closed
        with pytest.raises(ApiError, match='api.invalid_input'):
            await create_chat_completion(
                model=MODEL, messages=MESSAGES, options=options
            )
    assert gateway.pins == [TLS_FINGERPRINT, TLS_FINGERPRINT]
    assert gateway.transport_paths == [
        '/v1/attestation/report',
        f'/v1/model/{MODEL}',
        '/v1/attestation/report',
        '/ohttp',
        '/v1/signature/chatcmpl-1',
    ]


@pytest.mark.parametrize('pinned', [False, True])
async def test_offline_verification_rechecks_reports_and_the_sent_key(
    monkeypatch, pinned
):
    gateway = Gateway()
    gateway.install(monkeypatch)
    deployment = await verify_deployment(MODEL, options=gateway.deployment_options())
    receipt = create_response_receipt()
    async with httpx.AsyncClient(transport=httpx.MockTransport(gateway.handle)) as http:
        options = ChatCompletionOptions(
            http_client=http,
            base_url=BASE_URL,
            receipt=receipt,
            model_key=deployment.model_key if pinned else None,
        )
        await create_chat_completion(model=MODEL, messages=MESSAGES, options=options)
    headers = gateway.completion_requests[0].headers
    assert headers.get('x-model-pub-key') == (gateway.public_key if pinned else None)
    assert 'x-client-pub-key' not in headers
    signature = await fetch_completion_signature(
        receipt.id,
        signing_algo=deployment.gateway.signer.signing_algo,
        base_url=BASE_URL,
    )

    async def verify(models):
        return await verify_response(
            receipt, gateway=deployment.gateway, models=models, signature=signature
        )

    assert (await verify(deployment.models)).signature_kind == 'provider_tee'
    with pytest.raises(VerificationError, match='signature.payload_mismatch'):
        await verify_response(
            receipt,
            gateway=deployment.gateway,
            models=deployment.models,
            signature=replace(signature, signed_text='wrong payload'),
            base_url=BASE_URL,
        )
    with pytest.raises(VerificationError, match='signature.kind_mismatch'):
        await verify([])
    report = deployment.models[0]
    if pinned:
        mismatches = (
            replace(
                report, signing_public_key=Gateway(seed=bytes([8]) * 32).public_key
            ),
            replace(report, signer=replace(report.signer, signing_algo='ecdsa')),
            replace(report, report=replace(report.report, key_mode='ephemeral')),
        )
        with pytest.raises(VerificationError, match='signature.signer_mismatch'):
            await verify(mismatches)
        verified = await verify([*mismatches, report])
        assert verified.attestations == (report,)
    else:
        other = Gateway(seed=bytes([8]) * 32)
        mismatch = replace(
            report, signer=replace(report.signer, signing_address=other.address)
        )
        with pytest.raises(ApiError, match='api.model_attestation_signer_not_found'):
            await verify([mismatch])
        verified = await verify([mismatch, report])
        assert verified.attestations == (report,)
    assert gateway.signature_requests == 1
    assert gateway.gateway_requests == 1


async def test_standalone_retries_keep_the_supplied_ephemeral_key():
    model_key = ModelKey(signing_algo='ed25519', public_key=Gateway().public_key)
    attempts = []

    def reject(request):
        attempts.append(request)
        return httpx.Response(
            409,
            json={'error': {'code': 'stale_model_key'}},
            headers={'retry-after': '0'},
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(reject)) as http:
        options = ChatCompletionOptions(
            base_url=BASE_URL,
            http_client=http,
            model_key=model_key,
            model_key_mode='ephemeral',
            e2ee=True,
            max_retries=1,
        )
        with pytest.raises(openai.APIStatusError) as error:
            await create_chat_completion(
                model=MODEL, messages=MESSAGES, options=options
            )

    assert error.value.status_code == 409
    assert len(attempts) == 2
    for request in attempts:
        assert request.url == BASE_URL + 'chat/completions'
        assert request.headers['x-model-pub-key'] == model_key.public_key
        assert request.headers['x-key-mode'] == 'ephemeral'
        assert request.headers['x-encryption-version'] == '4'


@pytest.mark.parametrize('kind', ['provider_tee', 'gateway'])
async def test_standalone_ephemeral_chat_requires_a_model_signature_after_retry(
    monkeypatch, kind
):
    gateway = Gateway(kind=kind)
    original = gateway.handle

    async def handle(request):
        if request.url.params.get('key_mode') == 'ephemeral':
            reports = model_reports(
                [gateway], request.url.params['nonce'], 'ed25519', True
            )
            return httpx.Response(200, json={'model_attestations': reports})
        if request.url.path != '/v1/chat/completions':
            return await original(request)
        gateway.completion_requests.append(request)
        if len(gateway.completion_requests) == 1:
            return httpx.Response(
                409,
                json={'error': {'code': 'stale_model_key'}},
                headers={'retry-after': '0'},
            )
        return _signed_v4_chat_response(gateway, request)

    monkeypatch.setattr(gateway, 'handle', handle)
    gateway.install(monkeypatch)
    gateway.install_direct(monkeypatch)
    deployment = await verify_deployment(
        MODEL, options=gateway.deployment_options(model_key_mode='ephemeral')
    )
    receipt = create_response_receipt()
    result = await create_chat_completion(
        model=MODEL,
        messages=MESSAGES,
        options=ChatCompletionOptions(
            model_key=deployment.model_key,
            e2ee=True,
            receipt=receipt,
            max_retries=1,
        ),
    )
    assert result.id == 'chat-1'
    assert len(gateway.completion_requests) == 2
    assert all(
        req.headers['x-key-mode'] == 'ephemeral'
        and req.headers['x-model-pub-key'] == gateway.public_key
        for req in gateway.completion_requests
    )
    assert gateway.gateway_requests == 1
    verification = verify_response(
        receipt, gateway=deployment.gateway, models=deployment.models
    )
    if kind == 'gateway':
        with pytest.raises(VerificationError, match='signature.kind_mismatch'):
            await verification
    else:
        assert (await verification).signature_kind == 'provider_tee'


def _signed_v4_chat_response(gateway, request):
    path = request.url.path
    key = ModelKey(
        signing_algo='ed25519', public_key=request.headers['x-client-pub-key']
    )
    frame, secret = decrypt_e2ee_bytes_with_shared_secret(
        json.loads(request.content)['encrypted_request'],
        gateway.encryption_key,
        'encrypted_request',
        build_e2ee_v4_request_aad(key, path, MODEL, False),
    )
    encrypted = encrypt_e2ee_v4_blob(
        {'id': 'chat-1', 'choices': []},
        key,
        secret,
        decode_e2ee_v4_request_frame(frame).request_nonce,
        bytes(16),
        path,
        False,
        E2EE_V4_FRAME_KIND_RESPONSE,
        0,
        True,
    )
    body = json.dumps({'encrypted_response': encrypted}).encode()
    return gateway.signed_chat_response(request, 'chat-1', [body], 'application/json')


async def test_offline_verification_waits_for_the_signed_stream_tail(monkeypatch):
    gateway = Gateway()
    gateway.install(monkeypatch)
    gateway.install_direct(monkeypatch)
    deployment = await verify_deployment(MODEL, options=gateway.deployment_options())
    receipt = create_response_receipt()
    stream = await create_chat_completion(
        model=MODEL,
        messages=MESSAGES,
        stream=True,
        options=ChatCompletionOptions(base_url=BASE_URL, receipt=receipt),
    )
    async with stream:
        with pytest.raises(ApiError, match='api.completion_not_found'):
            _ = receipt.id
        assert (await anext(stream)).id == receipt.id
        signature = await fetch_completion_signature(
            receipt.id,
            signing_algo=deployment.gateway.signer.signing_algo,
            base_url=BASE_URL,
        )
        verification = asyncio.create_task(
            verify_response(
                receipt,
                gateway=deployment.gateway,
                models=deployment.models,
                signature=signature,
            )
        )
        await asyncio.sleep(0)
        assert not verification.done()
        assert await anext(stream, None) is None
    assert (await verification).id == receipt.id
    assert gateway.signature_requests == 1


async def test_stopped_chat_stream_has_no_verifiable_response(monkeypatch):
    gateway = Gateway()
    gateway.tail_gate = asyncio.Event()
    gateway.install(monkeypatch)
    receipt = create_response_receipt()
    gateway.install_direct(monkeypatch)
    deployment = await verify_deployment(MODEL, options=gateway.deployment_options())
    options = ChatCompletionOptions(
        api_key='test-key',
        base_url=BASE_URL,
        receipt=receipt,
        model_key=deployment.model_key,
    )
    stream = await create_chat_completion(
        model=MODEL, messages=MESSAGES, stream=True, options=options
    )
    async with stream:
        assert (await anext(stream)).id == receipt.id == 'chatcmpl-1'
    assert stream.response.is_closed
    await asyncio.sleep(0)  # Let the receipt discard the failed stream.
    with pytest.raises(ApiError, match='api.transport_failed'):
        await verify_response(receipt, gateway=deployment.gateway)
    assert receipt.id == 'chatcmpl-1'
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
    gateway.install_direct(monkeypatch)
    deployment = await verify_deployment(MODEL, options=gateway.deployment_options())
    shared = {'api_key': 'test-key', 'base_url': BASE_URL, 'receipt': receipt}
    options = (
        ResponseOptions(**shared, model_key=deployment.model_key)
        if create is create_response
        else MessageOptions(**shared)
    )
    result = await create(model=MODEL, options=options, stream=streaming, **kwargs)
    if create is create_response:
        assert (
            gateway.completion_requests[0].headers['x-model-pub-key']
            == gateway.public_key
        )
    if streaming:
        async with result:
            assert [event async for event in result]
        assert result.response.is_closed
    verified = await verify_response(
        receipt, gateway=deployment.gateway, base_url=BASE_URL
    )
    if not streaming:
        assert verified.id == result.id
    assert verified.signature_kind == 'gateway'
    assert gateway.gateway_requests == 1
    assert (
        await verify_response(
            receipt, gateway=deployment.gateway, signature=verified.signature
        )
        == verified
    )
    assert gateway.signature_requests == 1
    gateway.signatures[verified.id]['signature_kind'] = 'provider_tee'
    with pytest.raises(VerificationError, match='signature.kind_mismatch'):
        await verify_response(
            receipt,
            gateway=deployment.gateway,
            models=deployment.models,
            base_url=BASE_URL,
        )
    assert gateway.signature_requests == 2


async def test_system_one_receipt(monkeypatch):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    receipt = create_response_receipt()
    gateway.install_direct(monkeypatch)
    result = await system_one(
        **REQUEST,
        options=SystemOneOptions(
            api_key='test-key', base_url=BASE_URL, receipt=receipt
        ),
    )
    assert gateway.gateway_requests == 0
    deployment = await verify_deployment(MODEL, options=gateway.deployment_options())
    assert deployment.model_key is None
    verified = await verify_response(
        receipt, gateway=deployment.gateway, base_url=BASE_URL
    )
    assert verified.id == result.decision_id


async def test_standalone_sessions_do_not_share_evidence(monkeypatch):
    gateway = Gateway()
    gateway.install(monkeypatch)
    options = gateway.deployment_options()
    assert len((await verify_deployment(MODEL, options=options)).models) == 1
    assert len((await verify_deployment(MODEL, options=options)).models) == 1
    assert gateway.gateway_requests == 2
    assert gateway.model_requests == [MODEL, MODEL]
    assert all('authorization' not in headers for headers in gateway.headers)
    assert not gateway.completion_requests


@pytest.mark.parametrize(
    'options,field',
    [
        ({'ohttp': True, 'signing_algo': 'ecdsa'}, 'signing_algo'),
        ({'signing_algo': 'unsupported'}, 'signing_algo'),
        ({'model_key_mode': 'unsupported'}, 'model_key_mode'),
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
        await verify_deployment(MODEL, options=VerifyDeploymentOptions(**options))
    for error in (client.value, standalone.value):
        assert error.failure.code == 'api.invalid_input'
        assert error.failure.details['field'] == field
        assert error.failure.details['reason'] == 'unsupported_value'
    send.assert_not_awaited()


@pytest.mark.parametrize('options', [{}, {'e2ee': True, 'e2ee_version': 3}])
async def test_ephemeral_inference_requires_e2ee_v4(options, monkeypatch):
    gateway = Gateway()
    gateway.install_direct(monkeypatch)
    with pytest.raises(ApiError) as client:
        InferenceClient(model_key_mode='ephemeral', **options)
    with pytest.raises(ApiError) as standalone:
        await create_chat_completion(
            model=MODEL,
            messages=MESSAGES,
            options=ChatCompletionOptions(model_key_mode='ephemeral', **options),
        )
    for error in (client.value, standalone.value):
        assert error.failure.details['field'] == 'model_key_mode'
    assert not gateway.completion_requests


async def test_gateway_only_preflight_rejects_requests_for_model_keys(monkeypatch):
    gateway = Gateway(kind='gateway')
    gateway.metadata = {'providerType': 'typesafe', 'attestationSupported': False}
    gateway.install(monkeypatch)
    options = gateway.deployment_options()
    result = await verify_deployment(MODEL, options=options)
    assert not result.models
    assert result.model_key is None
    with pytest.raises(VerificationError, match='policy.model_attestation_required'):
        await verify_deployment(
            MODEL, options=replace(options, model_key_mode='ephemeral')
        )
    async with gateway.client(e2ee=True) as client:
        with pytest.raises(
            VerificationError, match='policy.model_attestation_required'
        ):
            await client.verify_deployment(MODEL)
    assert not gateway.model_requests
    assert not gateway.completion_requests


@pytest.mark.parametrize('use_default', [True, False])
async def test_golden_rejects_gateway_only_before_inference(monkeypatch, use_default):
    gateway = Gateway(kind='gateway')
    gateway.metadata = {'providerType': 'typesafe', 'attestationSupported': False}
    gateway.install(monkeypatch)
    verifier = AsyncMock()
    golden = True if use_default else verifier
    options = gateway.deployment_options(golden_measurements=golden)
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
async def test_provider_headers_use_explicit_gateway_credentials(
    monkeypatch, gateway_type, create, kwargs
):
    monkeypatch.setenv(
        'OPENAI_CUSTOM_HEADERS',
        'X-Provider-Header: test-openai\nX-API-Key: other\nAuthorization: Bearer other',
    )
    monkeypatch.setenv(
        'ANTHROPIC_CUSTOM_HEADERS',
        'X-Provider-Header: test-anthropic\nApi-Key: other\nAuthorization: Bearer other',
    )
    monkeypatch.setenv('OPENAI_ORG_ID', 'test-org')
    monkeypatch.setenv('OPENAI_PROJECT_ID', 'test-project')
    gateway = gateway_type()
    gateway.install(monkeypatch)
    gateway.install_direct(monkeypatch)
    await verify_deployment(MODEL, options=gateway.deployment_options())
    options = MessageOptions if create is create_message else ChatCompletionOptions
    await create(
        model=MODEL,
        messages=MESSAGES,
        options=options(
            api_key='test-key', base_url=BASE_URL, headers={'X-User-Header': 'explicit'}
        ),
        extra_headers={'X-Request': 'request'},
        **kwargs,
    )
    request = gateway.completion_requests[0]
    assert request.extensions['timeout']['connect'] is not None
    assert request.extensions['timeout']['read'] is not None
    headers = request.headers
    assert headers['x-provider-header'] == (
        'test-anthropic' if create is create_message else 'test-openai'
    )
    assert headers['authorization'] == 'Bearer test-key'
    assert 'api-key' not in headers
    assert 'x-api-key' not in headers
    assert 'openai-organization' not in headers
    assert 'openai-project' not in headers
    assert headers['x-user-header'] == 'explicit'
    assert headers['x-request'] == 'request'


@pytest.mark.parametrize('capture', [False, True])
async def test_encrypted_stream_validates_id_even_without_receipt(monkeypatch, capture):
    gateway = Gateway()
    gateway.chat_body = b'data: [DONE]\n\n'
    gateway.install(monkeypatch)
    gateway.install_direct(monkeypatch)
    options = ChatCompletionOptions(
        model_key=ModelKey(signing_algo='ed25519', public_key=gateway.public_key),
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


async def test_standalone_deployment_policies_only_apply_to_preflight(
    monkeypatch,
):
    gateway = Gateway()
    gateway.install(monkeypatch)
    gateway.install_direct(monkeypatch)
    config = gateway.deployment_options()
    checked = []
    config.gateway_verification = replace(
        config.gateway_verification,
        policy=GatewayVerificationPolicy(deployment=checked.append),
    )
    config.model_verification = replace(
        config.model_verification,
        policy=ModelVerificationPolicy(
            deployment=lambda model, deployment: checked.append((model, deployment))
        ),
    )
    result = await verify_deployment(MODEL, options=config)
    expected = [result.gateway.deployment, (MODEL, result.models[0].deployment)]
    assert checked == expected
    await create_chat_completion(
        model=MODEL,
        messages=MESSAGES,
        options=ChatCompletionOptions(model_key=result.model_key),
    )
    assert checked == expected
    assert len(gateway.completion_requests) == 1


@pytest.mark.parametrize('stream', [True, False])
@pytest.mark.parametrize(
    ('create', 'settings', 'body'),
    [
        (create_chat_completion, ChatCompletionOptions, {'messages': MESSAGES}),
        (create_response, ResponseOptions, {'input': 'hello'}),
        (create_message, MessageOptions, {'messages': MESSAGES, 'max_tokens': 16}),
    ],
)
async def test_unexpected_sse_or_json_is_closed_before_capture(
    stream, create, settings, body
):
    import anthropic

    receipt = create_response_receipt()
    response = httpx.Response(
        200,
        headers={'content-type': 'application/json' if stream else 'text/event-stream'},
        stream=httpx.ByteStream(b'{"id":"unexpected"}'),
    )
    send = AsyncMock(return_value=response)
    async with httpx.AsyncClient(transport=httpx.MockTransport(send)) as http:
        with pytest.raises((ApiError, anthropic.APIConnectionError)) as error:
            await create(
                model=MODEL,
                stream=stream,
                options=settings(http_client=http, receipt=receipt, max_retries=1),
                **body,
            )
        failure = get_sdk_error(error.value)
        assert failure.failure.code == 'api.invalid_response'
    assert response.is_closed
    send.assert_awaited_once()
    with pytest.raises(ApiError, match='api.completion_not_found'):
        _ = receipt.id


async def test_key_mode_is_preserved_in_manual_preparation_and_conflicts_fail_before_send():
    from nearai_inference_sdk import prepare_e2ee_v4_request

    key = ModelKey(
        signing_algo='ed25519', public_key=Gateway().public_key, key_mode='ephemeral'
    )
    request = httpx.Request(
        'POST',
        BASE_URL + 'chat/completions',
        json={'model': MODEL, 'messages': MESSAGES},
    )
    prepared = await prepare_e2ee_v4_request(request, key)
    assert prepared.request.headers['x-key-mode'] == 'ephemeral'
    standard = replace(key, key_mode='standard')
    with pytest.raises(ApiError, match='api.invalid_input'):
        await prepare_e2ee_v4_request(request, standard, key_mode='ephemeral')
    send = AsyncMock()
    async with httpx.AsyncClient(transport=httpx.MockTransport(send)) as http:
        for options in [
            ChatCompletionOptions(model_key=key, http_client=http),
            ChatCompletionOptions(
                model_key=standard,
                model_key_mode='ephemeral',
                e2ee=True,
                http_client=http,
            ),
        ]:
            with pytest.raises(ApiError, match='api.invalid_input'):
                await create_chat_completion(
                    model=MODEL, messages=MESSAGES, options=options
                )
        send.assert_not_called()
