"""Decision requests preserve the public protocol and verify exact signed bytes."""

import asyncio
import json

import httpx
import pydantic
import pytest
import typesafe_sdk as upstream
from pydantic import BaseModel

from nearai_inference_sdk import (
    ApiError,
    AttestationVerifiers,
    CpuVerifiers,
    GatewayVerificationOptions,
    ModelAttestationVerifiers,
    ModelVerificationOptions,
    SystemOneDecision,
    VerificationError,
    typesafe,
)
from nearai_inference_sdk.schemas import SystemOneResponseSchema

from .support.gateway import MESSAGES, MODEL
from .support.systemone import (
    BOX_BOUNDS,
    IMAGE_PART,
    REQUEST,
    DecisionGateway,
    systemone_fixture,
)

RESPONSE_VECTORS = json.loads(systemone_fixture('systemone-responses.json'))


@pytest.mark.parametrize('value', RESPONSE_VECTORS['valid'])
def test_accepts_valid_system_one_response(value):
    response = SystemOneResponseSchema.model_validate(value)
    assert '__proto__' in response.answers
    assert response.usage.input_tokens == value['usage']['input_tokens']
    assert response.usage.output_tokens == value['usage']['output_tokens']


@pytest.mark.parametrize(
    'value',
    RESPONSE_VECTORS['invalid'].values(),
    ids=list(RESPONSE_VECTORS['invalid']),
)
def test_rejects_invalid_system_one_response(value):
    with pytest.raises(pydantic.ValidationError):
        SystemOneResponseSchema.model_validate(value)


@pytest.mark.parametrize('entrypoint', ['httpx', 'httpx2'])
@pytest.mark.parametrize('signing_algo', ['ed25519', 'ecdsa'])
async def test_json_assets_preserve_references_and_receipt_bytes(
    monkeypatch, entrypoint, signing_algo
):
    request = {
        'model': MODEL,
        'assets': {'<photo>': {'format': 'png', 'data_base64': 'ZmFrZS1pbWFnZQ=='}},
        'state': {'<photo>': ['<photo>', IMAGE_PART]},
        'questions': {
            'region': {'type': 'box', 'instructions': 'Locate <photo> — now'},
            'match': {
                'type': 'score',
                'instructions': 'Rate the match.',
                'criteria': ['Different', '<photo>'],
            },
        },
    }
    legend = {'0': 'Different', '1': '<photo>'}
    gateway = DecisionGateway(signing_algo)
    gateway.answers = {
        'region': {'type': 'box', 'box': BOX_BOUNDS},
        'match': {
            'type': 'score',
            'score': 1,
            'confidence': 0.9,
            'probabilities': {'0': 0.1, '1': 0.9},
            'legend': legend,
        },
    }
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        body = (json.dumps(request, ensure_ascii=False, indent=2) + '\n').encode()
        http_client = (
            client.http_client if entrypoint == 'httpx' else client.httpx2_client
        )
        response = await http_client.post(
            client.base_url + 'systemone',
            headers={'content-type': 'application/json'},
            content=body,
        )
        assert response.json()['answers']['match']['legend'] == legend
        receipt_id = response.headers['x-generation-id']
        assert gateway.requests[0].content == body
        assert (await client.verify_response(receipt_id)).signature_kind == 'gateway'
    assert len(gateway.requests) == 1


@pytest.mark.parametrize(
    'answer',
    [
        {'type': 'box'},
        {'type': 'box', 'box': None},
        {'type': 'box', 'box': {'bottom': 1, 'left': 0, 'right': 1}},
        *[
            {'type': 'box', 'box': {**BOX_BOUNDS, 'top': top}}
            for top in (None, True, '0.31', float('inf'))
        ],
        {'type': 'box', 'box': BOX_BOUNDS, 'confidence': '0.82'},
    ],
)
async def test_malformed_box_is_not_retained_or_retried(monkeypatch, answer):
    gateway = DecisionGateway()
    gateway.answers = {'region': answer}
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        with pytest.raises(ApiError, match='api.invalid_response'):
            await client.system_one(
                model=MODEL,
                state='image',
                questions={
                    'region': {'type': 'box', 'instructions': 'Locate the rectangle'}
                },
            )
        with pytest.raises(ApiError, match='api.completion_not_found'):
            await client.verify_response('systemone-1')
    assert len(gateway.requests) == 1


@pytest.mark.parametrize('signing_algo', ['ed25519', 'ecdsa'])
@pytest.mark.parametrize('kind', ['gateway', 'provider_tee'])
async def test_decisions_verify_exact_bytes_with_the_selected_signer(
    monkeypatch, signing_algo, kind
):
    gateway = DecisionGateway(signing_algo, kind)
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        result = await client.system_one(
            **REQUEST,
            extra_headers={
                'Authorization': 'Bearer ignored',
                'Content-Length': '0',
                'Content-Encoding': 'gzip',
                'Transfer-Encoding': 'chunked',
                'Trailer': 'Digest',
                'Content-MD5': 'old',
                'Digest': 'old',
                'Content-Digest': 'old',
                'Repr-Digest': 'old',
            },
        )
        assert result.decision_id == 'systemone-1'
        verified, concurrent = await asyncio.gather(
            client.verify_response(result.decision_id),
            client.verify_response(result.decision_id),
        )
        assert verified.signature_kind == kind
        assert verified.id == result.decision_id
        assert concurrent is verified
        assert await client.verify_response(result.decision_id) is verified
    assert len(gateway.requests) == 1
    assert all(
        headers['authorization'] == 'Bearer test-key' for headers in gateway.headers
    )
    assert gateway.requests[0].headers.get('x-model-pub-key') == (
        gateway.public_key if kind == 'provider_tee' else None
    )
    assert 'x-client-pub-key' not in gateway.requests[0].headers
    assert gateway.signature_requests == 1
    sent = gateway.requests[0]
    assert json.loads(sent.content) == REQUEST
    assert sent.headers['content-length'] == str(len(sent.content))
    for name in (
        'content-encoding',
        'transfer-encoding',
        'trailer',
        'content-md5',
        'digest',
        'content-digest',
        'repr-digest',
    ):
        assert name not in sent.headers


@pytest.mark.parametrize(
    'header',
    ['content-encoding', 'content-md5', 'digest', 'content-digest', 'repr-digest'],
)
async def test_native_decisions_strip_configured_body_headers(monkeypatch, header):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    value = 'gzip' if header == 'content-encoding' else 'stale'

    async with gateway.client(e2ee=False, headers={header: value}) as client:
        result = await client.system_one(**REQUEST)
        await client.verify_response(result.decision_id)

    assert header not in gateway.requests[0].headers


@pytest.mark.parametrize('fault', ['probability', 'json', 'missing-answer'])
async def test_invalid_decision_has_no_receipt(monkeypatch, fault):
    gateway = DecisionGateway()
    gateway.response_fault = fault
    if fault == 'missing-answer':
        gateway.answers = {}
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        with pytest.raises(ApiError) as failed:
            await client.system_one(
                **REQUEST, retry=typesafe.RetryPolicy(max_retries=2)
            )
        assert failed.value.failure.code == 'api.invalid_response'
        with pytest.raises(ApiError) as missing:
            await client.verify_response('systemone-1')
        assert missing.value.failure.code == 'api.completion_not_found'
    assert len(gateway.requests) == 1
    assert gateway.signature_requests == 0


@pytest.mark.parametrize(
    'extra_body',
    [
        {'state': None},
        {'questions': {}},
        {'questions': {'q': {'type': 'box', 'instructions': None}}},
        {'questions': {'q': {'type': 'choice', 'criteria': {'keep': None}}}},
    ],
)
async def test_invalid_final_request_is_rejected_before_send(monkeypatch, extra_body):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        with pytest.raises(ApiError) as failed:
            await client.system_one(**REQUEST, extra_body=extra_body)
        assert failed.value.failure.code == 'api.invalid_input'
    assert not gateway.requests


async def test_failed_custom_decision_model_has_no_receipt(monkeypatch):
    class CustomDecision(BaseModel):
        required_custom_field: str

    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        with pytest.raises(upstream.TypeSafeAPIResponseValidationError):
            await client.system_one(**REQUEST, response_model=CustomDecision)
        with pytest.raises(ApiError) as missing:
            await client.verify_response('systemone-1')
        assert missing.value.failure.code == 'api.completion_not_found'
    assert len(gateway.requests) == 1
    assert gateway.signature_requests == 0


async def test_system_one_retry_uses_transport_http_decisions(monkeypatch):
    gateway = DecisionGateway()
    gateway.response_fault = 'status'
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        with pytest.raises(upstream.TypeSafeInternalServerError) as failed:
            await client.system_one(
                **REQUEST,
                retry=typesafe.RetryPolicy(max_retries=1, http_statuses=set()),
            )
        assert failed.value.status == 503
    assert len(gateway.requests) == 2


async def test_system_one_rechecks_golden_before_retry(monkeypatch):
    gateway = DecisionGateway(kind='provider_tee')
    gateway.response_fault = 'status'
    gateway.install(monkeypatch)

    def verify(_, models):
        assert models
        if gateway.requests:
            raise RuntimeError('revoked')
        return {
            'schema_version': 1,
            'digest': 'ab' * 32,
            'published_at': '2025-02-01T00:00:00Z',
            'gateway': {'boot': 'verified', 'mr_kms': 'verified'},
            'models': [{'boot': 'verified', 'mr_kms': 'verified'} for _ in models],
        }

    async with gateway.client(
        e2ee=False, max_retries=1, golden_measurements=verify
    ) as client:
        with pytest.raises(RuntimeError, match='revoked'):
            await client.send(
                httpx.Request('POST', client.base_url + 'systemone', json=REQUEST)
            )
    assert len(gateway.requests) == 1


async def test_clear_response_cache_allows_reusing_decision_id(monkeypatch):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        first = await client.system_one(**REQUEST)
        await client.verify_response(first.decision_id)
        client.clear_response_cache()
        with pytest.raises(ApiError) as error:
            await client.verify_response(first.decision_id)
        assert error.value.failure.code == 'api.completion_not_found'
        next_response = await client.system_one(**REQUEST)
        await client.verify_response(next_response.decision_id)


async def test_requires_model_public_key_before_sending_a_decision(monkeypatch):
    gateway = DecisionGateway(kind='provider_tee')
    gateway.omit_public_key = True
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        with pytest.raises(VerificationError) as raised:
            await client.system_one(**REQUEST)
    assert raised.value.failure.code == 'e2ee.model_public_key_required'
    assert gateway.requests == []


async def test_rejects_another_preflight_verified_signer(monkeypatch):
    gateway = DecisionGateway(kind='provider_tee')
    gateway.use_alternate_signer = True
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        result = await client.system_one(**REQUEST)
        with pytest.raises(VerificationError) as raised:
            await client.verify_response(result.decision_id)
    assert raised.value.failure.code == 'signature.signer_mismatch'
    assert gateway.requests[0].headers['x-model-pub-key'] == gateway.public_key


@pytest.mark.parametrize('encoding', ['gzip', 'br'])
async def test_decoded_response_verifies_exact_json_bytes(monkeypatch, encoding):
    gateway = DecisionGateway()
    gateway.response_encoding = encoding
    gateway.install(monkeypatch)
    async with gateway.client(
        e2ee=False, headers={'Content-Encoding': 'gzip'}
    ) as client:
        result = await client.system_one(
            **REQUEST,
            extra_headers={'Accept-Encoding': 'gzip', 'Content-Digest': 'stale'},
        )
        assert result.nouls['useful'].noul == 0.9
        receipt = await client.verify_response(result.decision_id)
        assert receipt.id == result.decision_id
    assert gateway.requests[0].headers['accept-encoding'] == 'identity'
    assert 'content-encoding' not in gateway.requests[0].headers
    assert 'content-digest' not in gateway.requests[0].headers
    assert len(gateway.requests) == 1


async def test_receipt_can_retry_without_repeating_inference(monkeypatch):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        result = await client.system_one(**REQUEST)
        signature = gateway.signatures[result.decision_id]
        gateway.signatures[result.decision_id] = {
            'error_code': 'pending',
            'message': 'not ready',
        }
        with pytest.raises(ApiError):
            await client.verify_response(result.decision_id)
        gateway.signatures[result.decision_id] = signature
        verified = await client.verify_response(result.decision_id)
        assert verified.signature_kind == 'gateway'
    assert len(gateway.requests) == 1
    assert gateway.signature_requests == 2


async def test_cancelled_waiter_does_not_stick_a_retryable_receipt_failure(monkeypatch):
    gateway = DecisionGateway()
    started = asyncio.Event()
    release = asyncio.Event()
    finished = asyncio.Event()
    handle = gateway.handle

    async def hold_signature(request):
        if request.url.path.startswith('/v1/signature/'):
            started.set()
            await release.wait()
            response = await handle(request)
            finished.set()
            return response
        return await handle(request)

    monkeypatch.setattr(gateway, 'handle', hold_signature)
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        result = await client.system_one(**REQUEST)
        signature = gateway.signatures[result.decision_id]
        gateway.signatures[result.decision_id] = {
            'error_code': 'pending',
            'message': 'not ready',
        }
        waiting = asyncio.create_task(client.verify_response(result.decision_id))
        await started.wait()
        waiting.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiting
        release.set()
        await finished.wait()
        gateway.signatures[result.decision_id] = signature
        verified = await client.verify_response(result.decision_id)
        assert verified.signature_kind == 'gateway'
    assert gateway.signature_requests == 2
    assert len(gateway.requests) == 1


@pytest.mark.parametrize('reason', ['request', 'response_body'])
async def test_decision_transport_failure_is_not_retryable(monkeypatch, reason):
    gateway = DecisionGateway()
    original = gateway.handle

    class BrokenBody(httpx.AsyncByteStream):
        async def __aiter__(self):
            raise httpx.ReadError('connection lost')
            yield  # Make this an async iterator.

    async def respond(request):
        response = await original(request)
        if request.url.path == '/v1/systemone':
            if reason == 'request':
                raise httpx.ReadError('connection lost')
            return httpx.Response(200, headers=response.headers, stream=BrokenBody())
        return response

    monkeypatch.setattr(gateway, 'handle', respond)
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        with pytest.raises(ApiError) as raised:
            await client.system_one(**REQUEST)
        assert raised.value.failure.code == 'api.transport_failed'
        assert raised.value.failure.details == {
            'resource': 'systemone',
            'reason': reason,
        }
        assert not raised.value.retryable
    assert len(gateway.requests) == 1


@pytest.mark.parametrize(
    ('fault', 'code'), [('status', 'api.http_status'), ('id', 'api.invalid_response')]
)
async def test_response_cleanup_preserves_the_primary_error(monkeypatch, fault, code):
    gateway = DecisionGateway()
    gateway.response_fault = fault
    handle = gateway.handle
    closed = False

    class FailingCloseStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b''

        async def aclose(self):
            nonlocal closed
            closed = True
            raise httpx.ReadError('cleanup failed')

    async def respond(request):
        response = await handle(request)
        if request.url.path == '/v1/systemone':
            return httpx.Response(
                response.status_code,
                headers=response.headers,
                stream=FailingCloseStream(),
            )
        return response

    monkeypatch.setattr(gateway, 'handle', respond)
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        if fault == 'status':
            with pytest.raises(upstream.TypeSafeInternalServerError) as raised:
                await client.system_one(**REQUEST)
            assert raised.value.status == 503
        else:
            with pytest.raises(ApiError) as raised:
                await client.system_one(**REQUEST)
            assert raised.value.failure.code == code
    assert closed
    assert len(gateway.requests) == 1


@pytest.mark.parametrize('encoding', ['gzip', 'br'])
async def test_tampered_decision_response_fails_receipt_verification(
    monkeypatch, encoding
):
    gateway = DecisionGateway()
    gateway.response_encoding = encoding
    gateway.response_fault = 'tamper'
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        result = await client.system_one(**REQUEST)
        for _ in range(2):
            with pytest.raises(VerificationError):
                await client.verify_response(result.decision_id)
    assert gateway.signature_requests == 1


@pytest.mark.parametrize(
    'decision_id,encoded_id',
    [
        (
            'decision/run:1?variant=2#decision',
            'decision%2Frun%3A1%3Fvariant%3D2%23decision',
        ),
        ('.', '%2E'),
        ('..', '%2E%2E'),
    ],
)
async def test_generation_header_is_the_opaque_lookup_id_not_the_body_id(
    monkeypatch, decision_id, encoded_id
):
    gateway = DecisionGateway()
    gateway.decision_id = decision_id
    gateway.body_id = 'provider-body-id'
    gateway.install(monkeypatch)

    async with gateway.client(e2ee=False) as client:
        result = await client.system_one(**REQUEST)
        assert result.decision_id == gateway.decision_id
        assert result.raw_http_response.json()['id'] == 'provider-body-id'
        verified = await client.verify_response(result.decision_id)
        assert verified.id == result.decision_id

    assert gateway.signature_urls[0].raw_path == (
        f'/v1/signature/{encoded_id}?signing_algo=ed25519'.encode()
    )


@pytest.mark.parametrize('systemone_first', [False, True])
async def test_chat_and_decisions_share_cached_sessions(monkeypatch, systemone_first):
    gateway = DecisionGateway(kind='provider_tee')
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:

        async def chat():
            completion = await client.chat.completions.create(
                model=MODEL, messages=MESSAGES
            )
            await client.verify_response(completion.id)

        async def decision():
            result = await client.system_one(**REQUEST)
            await client.verify_response(result.decision_id)

        calls = [decision, chat] if systemone_first else [chat, decision]
        for call in calls * 2:
            await call()
    assert gateway.gateway_requests == 1
    assert gateway.model_requests == [MODEL]
    assert all(
        request.headers['x-model-pub-key'] == gateway.public_key
        for request in [*gateway.completion_requests, *gateway.requests]
    )
    assert len(gateway.completion_requests) == 2
    assert len(gateway.requests) == 2


async def test_decision_response_expires_without_repeating_inference(monkeypatch):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False, response_cache_time_to_live_ms=1) as client:
        result = await client.system_one(**REQUEST)
        await asyncio.sleep(0.01)
        with pytest.raises(ApiError) as raised:
            await client.verify_response(result.decision_id)
        assert raised.value.failure.code == 'api.completion_not_found'
    assert len(gateway.requests) == 1
    assert gateway.signature_requests == 0


async def test_closing_after_a_decision_does_not_leave_response_expiry_running(
    monkeypatch,
):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    client = gateway.client(e2ee=False)
    result = await client.system_one(**REQUEST)
    record = client._responses[result.decision_id]
    await client.aclose()
    # Future completion callbacks queued by create() must not retain closed data.
    await asyncio.sleep(0)
    assert client._responses == {}
    assert record.expiry is None or record.expiry.cancelled()


async def test_a_decision_body_finishing_after_close_cannot_repopulate_the_cache(
    monkeypatch,
):
    gateway = DecisionGateway()
    started = asyncio.Event()
    release = asyncio.Event()
    handle = gateway.handle

    async def respond(request):
        response = await handle(request)
        if request.url.path != '/v1/systemone':
            return response

        class PendingBody(httpx.AsyncByteStream):
            async def __aiter__(self):
                started.set()
                await release.wait()
                yield response.content

        return httpx.Response(200, headers=response.headers, stream=PendingBody())

    monkeypatch.setattr(gateway, 'handle', respond)
    gateway.install(monkeypatch)
    client = gateway.client(e2ee=False)
    pending = asyncio.create_task(client.system_one(**REQUEST))
    await started.wait()
    await client.aclose()
    release.set()
    with pytest.raises(RuntimeError, match='InferenceClient is closed'):
        await pending
    assert client._responses == {}


@pytest.mark.parametrize('kind', ['gateway', 'provider_tee'])
async def test_decision_preflight_rejects_an_incompatible_gateway_signer(
    monkeypatch,
    kind,
):
    gateway = DecisionGateway(kind=kind)
    gateway.install(monkeypatch)
    # The endpoint ignores the requested algorithm; stop before sending a decision.
    async with gateway.client(e2ee=False, signing_algo='ecdsa') as client:
        with pytest.raises(VerificationError) as raised:
            await client.system_one(**REQUEST)
        assert raised.value.failure.code == 'signature.signer_mismatch'
    assert gateway.requests == []
    assert gateway.signature_requests == 0


async def test_decision_model_requests_wait_for_gateway_verification(monkeypatch):
    gateway = DecisionGateway(kind='provider_tee')
    gateway.install(monkeypatch)
    release_gateway = asyncio.Event()
    gateway_started = asyncio.Event()
    model_verified = asyncio.Event()

    async def verify_gateway_quote(quote):
        gateway_started.set()
        await release_gateway.wait()
        return gateway.quotes[quote]

    async def verify_model_deployment(_deployment):
        model_verified.set()

    async with gateway.client(
        e2ee=False,
        gateway_verification=GatewayVerificationOptions(
            verifiers=AttestationVerifiers(cpu=CpuVerifiers(intel=verify_gateway_quote))
        ),
        model_verification=ModelVerificationOptions(
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=gateway.quotes.__getitem__),
                deployment=verify_model_deployment,
            )
        ),
    ) as client:
        decision = asyncio.create_task(client.system_one(**REQUEST))
        async with asyncio.timeout(1):
            await gateway_started.wait()
        assert gateway.model_requests == []
        assert gateway.headers == []
        assert gateway.requests == []
        assert not decision.done()
        release_gateway.set()
        result = await decision
        assert model_verified.is_set()
        await client.verify_response(result.decision_id)

    assert gateway.gateway_requests == 1
    assert gateway.model_requests == [MODEL]
    assert len(gateway.requests) == 1


async def test_cancelling_one_decision_does_not_cancel_shared_preflight(monkeypatch):
    gateway = DecisionGateway(kind='provider_tee')
    started = asyncio.Event()
    release = asyncio.Event()
    handle = gateway.handle

    async def hold_preflight(request):
        if (
            request.url.path == '/v1/attestation/report'
            and 'model' not in request.url.params
        ):
            started.set()
            await release.wait()
        return await handle(request)

    monkeypatch.setattr(gateway, 'handle', hold_preflight)
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        cancelled = asyncio.create_task(client.system_one(**REQUEST))
        await started.wait()
        continuing = asyncio.create_task(client.system_one(**REQUEST))
        await asyncio.sleep(0)
        cancelled.cancel()
        with pytest.raises(asyncio.CancelledError):
            await cancelled
        release.set()
        result = await continuing
        await client.verify_response(result.decision_id)
    assert gateway.gateway_requests == 1
    assert gateway.model_requests == [MODEL]
    assert len(gateway.requests) == 1


async def test_native_requires_a_model(monkeypatch):
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        with pytest.raises(TypeError, match='model'):
            await client.system_one(REQUEST['state'], REQUEST['questions'])
    assert not gateway.requests


async def test_system_one_preserves_null_and_zero_token_counts(monkeypatch):
    gateway = DecisionGateway()
    gateway.usage = {'input_tokens': None, 'output_tokens': 0}
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        decision = await client.system_one(**REQUEST)
        assert decision.usage.model_dump() == gateway.usage


async def test_native_custom_response_model_keeps_the_decision_id(monkeypatch):
    class Decision(SystemOneDecision):
        action: upstream.ChoiceAnswer

    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        result = await client.system_one(**REQUEST, response_model=Decision)
        assert result.action.choice == 'keep'
        assert (
            await client.verify_response(result.decision_id)
        ).id == result.decision_id


@pytest.mark.parametrize('model', ['default', 'official', 'custom'])
async def test_optional_box_confidence_preserves_original_receipt(monkeypatch, model):
    class Decision(SystemOneDecision):
        region: upstream.BoxAnswer

    gateway = DecisionGateway()
    gateway.answers = {'region': {'type': 'box', 'box': BOX_BOUNDS}}
    gateway.install(monkeypatch)
    async with gateway.client(e2ee=False) as client:
        result = await client.system_one(
            model=MODEL,
            state='photo',
            questions={'region': typesafe.Box(instructions='Locate the object')},
            response_model={
                'default': None,
                'official': upstream.SystemOneResponse,
                'custom': Decision,
            }[model],
        )
        assert result.boxes['region'].confidence is None
        assert result.raw_http_response.request.url.path == gateway.requests[0].url.path
        if model == 'custom':
            assert result.region.confidence is None
        assert result.raw_http_response.json()['answers'] == gateway.answers
        assert (
            await client.verify_response(result.decision_id)
        ).id == result.decision_id


async def test_typesafe_images_sent_as_json_and_box_receipt_verified(monkeypatch):
    gateway = DecisionGateway()
    gateway.answers = {'region': {'type': 'box', 'box': BOX_BOUNDS, 'confidence': 0.82}}
    gateway.install(monkeypatch)
    png, jpeg = 'iVBORw0KGgo=', '/9j/2Q=='
    inline = typesafe.Image.from_base64(png)
    async with gateway.client(e2ee=False) as client:
        result = await client.system_one(
            model=MODEL,
            state=[IMAGE_PART, inline, '<photo>'],
            assets={'<photo>': typesafe.Image.from_base64(jpeg)},
            questions={'region': typesafe.Box(instructions='Locate the rectangle')},
        )
        assert result.boxes['region'].box.top == BOX_BOUNDS['top']
        receipt_id = result.raw_http_response.headers['x-generation-id']
        verified = await client.verify_response(receipt_id)
        assert verified.signature_kind == 'gateway'
    assert gateway.requests[0].headers['content-type'] == 'application/json'
    sent = json.loads(gateway.requests[0].content)
    assert sent['state'] == [IMAGE_PART, str(inline), '<photo>']
    assert sent['questions']['region'] == {
        'type': 'box',
        'instructions': 'Locate the rectangle',
    }
    assert sent['assets'] == {
        str(inline): {'type': 'image', 'format': 'png', 'data_base64': png},
        '<photo>': {'type': 'image', 'format': 'jpeg', 'data_base64': jpeg},
    }
    assert len(gateway.requests) == 1


@pytest.mark.parametrize('algorithm', ['ml-dsa-65', 'ml-dsa-87'])
async def test_system_one_rejects_ml_dsa_before_inference(monkeypatch, algorithm):
    pytest.importorskip('nearai_inference_sdk.core.pq_e2ee_v4')
    gateway = DecisionGateway()
    gateway.install(monkeypatch)
    async with gateway.client(
        e2ee=False, e2ee_version=4, signing_algo=algorithm
    ) as client:
        with pytest.raises(ApiError) as failed:
            await client.system_one(**REQUEST)
        assert failed.value.failure.code == 'api.invalid_input'
        with pytest.raises(ApiError) as legacy:
            await client.systemone.create(REQUEST)
        assert legacy.value.failure.code == 'api.invalid_input'
        with pytest.raises(ApiError) as raw:
            await client.send(
                httpx.Request(
                    'POST', httpx.URL(client.base_url).join('systemone'), json=REQUEST
                )
            )
        assert raw.value.failure.code == 'api.invalid_input'
    assert not gateway.requests
