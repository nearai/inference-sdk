import asyncio
import json
from dataclasses import replace
from hashlib import sha512
from pathlib import Path

import httpx
import pytest

from nearai_inference_sdk import (
    ApiError,
    AttestationVerifiers,
    CompletionSignature,
    CpuVerifiers,
    E2eeModelKey,
    GatewayClientBinding,
    GatewayVerificationOptions,
    InferenceClient,
    ModelVerificationOptions,
    SigningIdentity,
    SnpReportVerificationResult,
    VerificationError,
    prepare_e2ee_chat_request,
    prepare_e2ee_v4_request,
    verify_gateway_attestation,
    verify_gateway_response,
    verify_model_response,
)
from nearai_inference_sdk.core.pq_e2ee_v4 import _exchange, _verify_receipt
from nearai_inference_sdk.core.pq_model import _verify_model_binding

CASES = Path(__file__).resolve().parents[2] / 'test-fixtures' / 'pq-v4.json'


@pytest.mark.parametrize('case', json.loads(CASES.read_text()))
def test_pq_model_binding(case):
    inputs = {
        'algorithm': case['algorithm'],
        'model': case['model'],
        'encryption': b'\x11' * 1216,
        'signing': b'\x22' * case['signing_size'],
        'nonce': b'\x33' * 32,
        'tls': b'\x44' * 32 if case['tls'] else None,
        'report_data': bytes.fromhex(case['report_data']),
    }
    assert _verify_model_binding(**inputs) == case['pin']
    for changed in (
        {'model': 'other'},
        {'algorithm': 'unknown'},
        {'nonce': bytes(32)},
        {'signing': inputs['signing'][1:]},
        {'encryption': bytes(1216)},
        {'tls': bytes(32)},
    ):
        with pytest.raises(ValueError):
            _verify_model_binding(**(inputs | changed))


@pytest.mark.parametrize('first', [{}, {'id': ''}, {'id': '   '}])
def test_delayed_pq_stream_id(first):
    from nearai_inference_sdk.core.pq_e2ee_v4 import _check_stream_id

    pending = _check_stream_id(None, first, {}, event=True)
    assert pending is None
    assert 'id' not in first

    current = _check_stream_id(pending, {'id': 'a'}, {'id': 'a'}, event=True)
    assert current == 'a'
    assert _check_stream_id(current, {}, {'id': 'a'}, event=False) == 'a'
    with pytest.raises(ValueError, match='Conflicting stream identifier'):
        _check_stream_id(current, {'id': 'b'}, {}, event=True)
    with pytest.raises(ValueError, match='Conflicting outer identifier'):
        _check_stream_id(current, {}, {'id': 'b'}, event=False)


def replay_pq_request(monkeypatch, case):
    from types import SimpleNamespace

    from nearai_inference_sdk.core import pq_e2ee_v4 as pq

    # Use the original encapsulation and request ID for the shared encrypted response.
    secret = bytes.fromhex(case['secret'])
    enc = bytes.fromhex(case['enc'])
    monkeypatch.setattr(pq._XWing, 'encap', lambda *args: (secret, enc))
    request_id = bytes.fromhex(case['request_frame'])[9:25]
    monkeypatch.setattr(
        pq, 'os', SimpleNamespace(urandom=lambda n: request_id if n == 16 else bytes(n))
    )


@pytest.mark.asyncio
@pytest.mark.parametrize('terminal', ['done', 'errorDone', 'errorOnly', None])
async def test_pq_stream_control_records(monkeypatch, terminal):
    from nearai_inference_sdk.core import pq_e2ee_v4 as pq

    records = json.loads(CASES.with_name('pq-sse.json').read_text())
    case = json.loads(CASES.with_name('pq-interop.json').read_text())[0]
    algorithm = case['algorithm']
    model = case['model']
    registered = []
    replay_pq_request(monkeypatch, case)

    keepalive = records['keepalive']
    stream = case['response'].removesuffix(records['done'])
    wire = keepalive + stream.replace('\n\n', '\n\n' + keepalive, 1)
    if terminal:
        wire += records[terminal]

    paths = []

    async def respond(request):
        paths.append(request.url.path)
        if request.method == 'POST':
            return httpx.Response(200, content=wire.encode())
        if '/signature/' in request.url.path:
            return httpx.Response(403)
        return httpx.Response(
            200,
            json={
                'model_attestations': [
                    {
                        'model_name': model,
                        'key_mode': 'ephemeral',
                        'signing_algo': algorithm,
                        'signing_address': case['receipt']['signing_address'],
                        'signing_public_key': case['signing_key'],
                        'encryption_public_key': case['public_key'],
                        'request_nonce': request.url.params['nonce'],
                    }
                ]
            },
        )

    async def verify(report, challenge):
        return sha512(
            f'nearai-ephemeral-xwing-{algorithm}-model-key-v1\0'.encode()
            + bytes.fromhex(case['public_key'])
            + bytes.fromhex(case['signing_key'])
            + len(model.encode()).to_bytes(4, 'big')
            + model.encode()
            + b'\0'
            + challenge
        ).digest()

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(respond),
        base_url='https://example.test/tenant/v1/',
    ) as client:
        response = await _exchange(
            client,
            case['path'],
            {'model': model, 'stream': True},
            algorithm=algorithm,
            verify_quote_with_challenge=verify,
            register=lambda record, _: registered.append(record),
        )
        if terminal != 'done':
            with pytest.raises(VerificationError, match='e2ee.decryption_failed'):
                await response.aread()
            assert not registered
            return

        assert (await response.aread()).endswith(records['done'].encode())
        (record,) = registered
        with pytest.raises(ApiError, match='api.http_status'):
            await pq._lookup(client, record)
        assert paths == [
            '/tenant/v1/attestation/report',
            '/tenant' + case['path'],
            '/tenant/v1/signature/' + record['id'],
        ]
        assert json.loads(record['text'])[5] == case['path']
        assert json.loads(record['text'])[-1] == sha512(wire.encode()).hexdigest()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ('path', 'stream'), [('embeddings', False), ('chat/completions', 'yes')]
)
async def test_invalid_stream_rejected_before_gateway(monkeypatch, path, stream):
    async def unexpected(*args, **kwargs):
        pytest.fail('Invalid input reached Gateway verification')

    monkeypatch.setattr(InferenceClient, '_pq_transport', unexpected)
    async with InferenceClient(e2ee=True, signing_algo='ml-dsa-65') as client:
        request = httpx.Request(
            'POST',
            httpx.URL(client.base_url).join(path),
            json={'model': 'm', 'stream': stream},
        )
        with pytest.raises(ApiError) as caught:
            await client.send(request)
        assert caught.value.failure.code == 'api.invalid_input'
        assert caught.value.failure.details['field'] == 'stream'


@pytest.mark.parametrize('algorithm', ['ml-dsa-65', 'ml-dsa-87'])
async def test_rejects_classical_gateway_before_model_request(monkeypatch, algorithm):
    from .support import gateway as support

    root = 'https://gateway.test/tenant/v1/'
    monkeypatch.setattr(support, 'BASE_URL', root)

    gateway = support.Gateway()
    handle = gateway.handle

    async def wrong_signer(request):
        assert request.url.path == '/tenant/v1/attestation/report'
        request.url = request.url.copy_with(path='/v1/attestation/report')
        assert request.url.params['signing_algo'] == algorithm
        request.url = request.url.copy_set_param('signing_algo', 'ed25519')
        return await handle(request)

    monkeypatch.setattr(gateway, 'handle', wrong_signer)
    gateway.install(monkeypatch)
    async with gateway.build_client(signing_algo=algorithm) as client:
        for url in (
            'https://gateway.test/v1/chat/completions',
            root + 'chat/completions?q=1',
            root + 'other/chat/completions',
        ):
            with pytest.raises(ApiError, match='api.invalid_input'):
                await client.send(httpx.Request('POST', url, json={'model': 'm'}))
        assert gateway.gateway_requests == 0
        with pytest.raises(VerificationError, match='signature.signer_mismatch'):
            await client.send(
                httpx.Request('POST', root + 'chat/completions', json={'model': 'm'})
            )
        with pytest.raises(VerificationError, match='signature.signer_mismatch'):
            await client.verify('m')
    assert gateway.gateway_requests == 2
    assert not gateway.model_requests


@pytest.mark.asyncio
async def test_pinned_gateway_reuse(monkeypatch):
    from nearai_inference_sdk.core import inference_client

    from .support.gateway import Gateway

    gateway = Gateway()
    gateway.install(monkeypatch)
    options = GatewayVerificationOptions(
        verifiers=AttestationVerifiers(
            cpu=CpuVerifiers(intel=gateway.quotes.__getitem__)
        )
    )
    async with gateway.build_client(
        signing_algo='ml-dsa-65', gateway_verification=options
    ) as client:
        first, second = await asyncio.gather(
            client._pq_transport(), client._pq_transport()
        )
        assert first[1] is second[1]
        await client._pq_transport()
        assert gateway.gateway_requests == 1

        await client._pq_transport(force_refresh=True)
        assert gateway.gateway_requests == 2

        monkeypatch.setattr(inference_client, 'pin_failures', lambda _: 1)
        await client._pq_transport()
        assert gateway.gateway_requests == 3

        assert client._gateway_session is not None
        client._gateway_session = replace(client._gateway_session, expires=0)
        await client._pq_transport()
        assert gateway.gateway_requests == 4

    assert first[1].is_closed
    async with gateway.build_client(
        signing_algo='ml-dsa-87',
        gateway_verification=options,
        attestation_cache_time_to_live_ms=0,
    ) as client:
        await client._pq_transport()
        await client._pq_transport()
    assert gateway.gateway_requests == 6


@pytest.mark.asyncio
@pytest.mark.parametrize('algorithm', ['ml-dsa-65', 'ml-dsa-87'])
@pytest.mark.parametrize('body', [b'{', bytes([255])])
async def test_invalid_model_evidence_json(algorithm, body):
    async def respond(request):
        assert request.url.path == '/v1/attestation/report'
        return httpx.Response(200, content=body)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(respond), base_url='https://example.test/v1/'
    ) as client:
        with pytest.raises(ApiError, match='api.invalid_json') as caught:
            await _exchange(
                client, '/v1/chat/completions', {'model': 'm'}, algorithm=algorithm
            )
        assert caught.value.failure.details['resource'] == 'model_attestation'


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'failures',
    [
        ('collateral', 'collateral'),
        ('collateral', 'binding'),
        ('binding', 'collateral'),
        ('binding', 'binding'),
    ],
)
async def test_pq_preserves_collateral_errors_before_inference(failures):
    from nearai_inference_sdk.utils.errors import verification_failure

    unavailable = verification_failure('quote.collateral_unavailable', retryable=True)
    outcomes = iter(failures)
    case = json.loads(CASES.read_text())[0]
    signing = bytes(case['signing_size'])
    requests = []

    async def respond(request):
        requests.append(request.method)
        return httpx.Response(
            200,
            json={
                'model_attestations': [
                    {
                        'signing_algo': case['algorithm'],
                        'model_name': case['model'],
                        'request_nonce': request.url.params['nonce'],
                        'key_mode': 'ephemeral',
                        'signing_address': sha512(signing).hexdigest(),
                        'signing_public_key': signing.hex(),
                        'encryption_public_key': bytes(1216).hex(),
                    }
                ]
                * len(failures)
            },
        )

    async def verify(_report):
        if next(outcomes) == 'collateral':
            raise unavailable
        return bytes(64)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(respond), base_url='https://example.test/v1/'
    ) as client:
        with pytest.raises(VerificationError) as caught:
            await _exchange(
                client,
                '/v1/embeddings',
                {'model': case['model']},
                algorithm=case['algorithm'],
                verify_quote=verify,
            )

    assert requests == ['GET']
    if 'binding' in failures:
        assert caught.value.failure.code == 'binding.model_public_key_mismatch'
        assert not caught.value.retryable
    else:
        assert caught.value is unavailable


@pytest.mark.parametrize(
    'case', json.loads(CASES.with_name('pq-gateway.json').read_text())
)
async def test_gateway_receipt(case):
    from nearai_inference_sdk import AttestationVerifiers, VerificationError
    from nearai_inference_sdk.core.cloud_api import (
        _decode_completion_signature,
        _decode_gateway_attestation_report,
    )

    from .support.attestation import (
        APP_COMPOSE,
        create_model_attestation,
        create_model_quote,
    )

    report = _decode_gateway_attestation_report(
        {
            'gateway_attestation': {
                **case['report'],
                'report_data': case['report_data'],
                'intel_quote': 'aa',
                'event_log': create_model_attestation().event_log,
                'info': {'tcb_info': {'app_compose': APP_COMPOSE}},
            }
        }
    )
    binding = GatewayClientBinding(nonce=case['nonce'], spki_fingerprint=case['tls'])
    verifiers = AttestationVerifiers(
        cpu=CpuVerifiers(
            intel=lambda _: create_model_quote(
                report_data=bytes.fromhex(case['report_data'])
            )
        )
    )
    verified = await verify_gateway_attestation(report, binding, verifiers=verifiers)
    with pytest.raises(VerificationError):
        await verify_gateway_attestation(
            replace(report, signing_public_key='00'), binding, verifiers=verifiers
        )
    sig = _decode_completion_signature(case['receipt'])
    verify_gateway_response(b'\1', b'\2', sig, verified, response_id='id')
    for response_id in (None, 'other'):
        with pytest.raises(VerificationError):
            verify_gateway_response(
                b'\1', b'\2', sig, verified, response_id=response_id
            )
    with pytest.raises(VerificationError):
        verify_gateway_response(b'\1', b'\3', sig, verified, response_id='id')
    with pytest.raises(VerificationError):
        verify_gateway_response(
            b'\1', b'\2', replace(sig, kind='provider_tee'), verified, response_id='id'
        )


@pytest.mark.parametrize(
    'case', json.loads(CASES.with_name('pq-interop.json').read_text())
)
def test_cross_language_transcript(case):
    from hashlib import sha3_256, shake_256

    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from nearai_inference_sdk.core.pq_e2ee_v4 import _XWing

    def raw(key):
        return bytes.fromhex(case[key])

    expanded = shake_256(raw('xwing_seed')).digest(96)
    pq = mlkem.MLKEM768PrivateKey.from_seed_bytes(expanded[:64])
    x = x25519.X25519PrivateKey.from_private_bytes(expanded[64:])
    public = pq.public_key().public_bytes_raw() + x.public_key().public_bytes_raw()
    assert public == raw('public_key')

    def decap(enc):
        peer = x25519.X25519PublicKey.from_public_bytes(enc[1088:])
        return sha3_256(
            pq.decapsulate(enc[:1088])
            + x.exchange(peer)
            + enc[1088:]
            + public[1184:]
            + b'\\.//^\\'
        ).digest()

    assert decap(raw('enc')) == raw('secret')
    secret, enc = _XWing.encap(public, None, None)
    assert secret == decap(enc)

    for frame in case['frames']:
        iv = (int.from_bytes(raw('nonce'), 'big') ^ frame['seq']).to_bytes(12, 'big')
        assert iv.hex() == frame['nonce']
        assert (
            AESGCM(raw('key'))
            .decrypt(
                iv, bytes.fromhex(frame['ciphertext']), bytes.fromhex(frame['aad'])
            )
            .hex()
            == frame['frame']
        )

    receipt = case['receipt']
    text = json.loads(receipt['text'])
    assert text[-2:] == [
        sha512(case[key].encode()).hexdigest() for key in ['request', 'response']
    ]
    record = {
        'algorithm': case['algorithm'],
        'text': receipt['text'],
        'address': receipt['signing_address'],
        'public_key': case['signing_key'],
    }
    from types import SimpleNamespace

    signer = SigningIdentity(
        signing_algo=case['algorithm'], signing_address=record['address']
    )
    params = {
        'request_body': case['request'].encode(),
        'response_body': case['response'].encode(),
        'signature': CompletionSignature(
            signer=signer,
            kind='provider_tee',
            signed_text=record['text'],
            signature=receipt['signature'],
        ),
        'attestation': SimpleNamespace(
            signer=signer,
            report=SimpleNamespace(reported_model_name=case['model']),
            model_key_id=case['pin'],
            signing_public_key=case['signing_key'],
        ),
        'endpoint_path': case['path'],
        'request_nonce': raw('request_frame')[9:25],
    }
    verify_model_response(**params)
    for changed in (
        {'request_nonce': None},
        {'request_nonce': bytes(16)},
        {'endpoint_path': '/v1/embeddings'},
        {'response_body': b''},
    ):
        with pytest.raises(VerificationError):
            verify_model_response(**(params | changed))

    _verify_receipt(record, receipt)
    with pytest.raises(VerificationError, match='signature.invalid'):
        _verify_receipt(record, {**receipt, 'signature_kind': 'gateway'})


@pytest.mark.asyncio
async def test_lookup_retries_only_transient_errors_and_preserves_record():
    from nearai_inference_sdk.core.pq_e2ee_v4 import _lookup

    case = json.loads(CASES.with_name('pq-interop.json').read_text())[0]
    receipt = dict(case['receipt'], signature_kind='provider_tee')
    record = {
        'id': 'r.1',
        'algorithm': case['algorithm'],
        'text': receipt['text'],
        'address': receipt['signing_address'],
        'public_key': case['signing_key'],
    }

    class Interrupted(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b'{'
            raise httpx.ReadError('interrupted')

    statuses = iter([None, 200, 503, 404, 200, 503, 503, 503, 403])
    calls = 0

    async def respond(request):
        assert request.method == 'GET' and request.url.path == '/v1/signature/r.1'
        nonlocal calls
        calls += 1
        status = next(statuses)
        if status is None:
            return httpx.Response(
                200, headers={'x-should-retry': 'false'}, stream=Interrupted()
            )
        if status == 503:
            return httpx.Response(
                200, json={'error_code': 'unavailable', 'message': 'pending'}
            )
        return httpx.Response(status, json=receipt)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(respond), base_url='https://example.test/v1/'
    ) as client:
        async with InferenceClient(signing_algo=case['algorithm'], e2ee=True) as sdk:
            body = asyncio.get_running_loop().create_future()
            body.set_result(b'')
            sdk._register_response(
                record['id'],
                b'',
                body,
                None,
                generation=sdk._response_generation,
                verify_receipt=lambda: _lookup(client, record),
            )
            with pytest.raises(ApiError, match='api.completion_signature_unavailable'):
                await sdk.verify_response(record['id'])
            assert calls == 1
            assert await sdk.verify_response(record['id']) == receipt
            assert calls == 2

        await _lookup(client, record)
        with pytest.raises(ApiError, match='receipt_unavailable') as caught:
            await _lookup(client, record)

        with pytest.raises(ApiError, match='api.http_status') as denied:
            await _lookup(client, record)
        assert denied.value.failure.details['status'] == 403
        assert not denied.value.retryable

    assert caught.value.failure.code == 'api.completion_signature_unavailable'
    _verify_receipt(record, receipt)


@pytest.mark.asyncio
@pytest.mark.parametrize('status', [200, 429])
async def test_receipt_retry_hint_stops_after_one_request(status):
    from nearai_inference_sdk.core.pq_e2ee_v4 import _lookup

    requests = []

    async def respond(request):
        requests.append(request.url.path)
        return httpx.Response(
            status,
            headers={'x-should-retry': 'false'},
            json={'status': 'unavailable'},
        )

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(respond),
        base_url='https://example.test/tenant/v1/',
    ) as client:
        with pytest.raises(ApiError) as caught:
            await _lookup(client, {'id': 'r.1', 'algorithm': 'ml-dsa-65'})

    assert requests == ['/tenant/v1/signature/r.1']
    if status == 429:
        assert caught.value.failure.code == 'api.http_status'
        assert caught.value.failure.details['status'] == 429
    else:
        assert caught.value.failure.code == 'api.completion_signature_unavailable'


async def _authenticate(report, nonce, policy, verifiers):
    from nearai_inference_sdk import ModelClientBinding, verify_model_attestation
    from nearai_inference_sdk.core.cloud_api import _map_model_attestation
    from nearai_inference_sdk.schemas import CloudModelAttestationSchema

    return await verify_model_attestation(
        _map_model_attestation(
            CloudModelAttestationSchema.model_validate(report), 'model'
        ),
        ModelClientBinding(
            nonce=nonce,
            ephemeral_model=report['model_name'],
            ephemeral_signing_algo=report['signing_algo'],
        ),
        policy=policy,
        verifiers=verifiers,
    )


@pytest.mark.asyncio
async def test_builtin_quote_policy_and_gateway_binding():
    from nearai_inference_sdk import (
        ModelAttestationPolicy,
        ModelAttestationVerifiers,
        VerificationError,
    )

    from .support.attestation import (
        APP_COMPOSE,
        create_model_attestation,
        create_model_quote,
    )

    case = json.loads(CASES.with_name('pq-gateway.json').read_text())[0]
    report = {
        **case['report'],
        'intel_quote': 'aa',
        'report_data': case['report_data'],
        'event_log': create_model_attestation().event_log,
        'info': {'tcb_info': {'app_compose': APP_COMPOSE}},
    }
    data = bytes.fromhex(case['report_data'])
    calls = []
    verifiers = ModelAttestationVerifiers(
        cpu=CpuVerifiers(intel=lambda _: create_model_quote(report_data=data)),
        deployment=lambda deployment: calls.append(deployment.app_compose),
    )
    from nearai_inference_sdk.core.cloud_api import _decode_gateway_attestation_report

    params = {
        'attestation': _decode_gateway_attestation_report(
            {'gateway_attestation': report}
        ),
        'client_binding': GatewayClientBinding(
            nonce=case['nonce'], spki_fingerprint=case['tls']
        ),
    }

    await verify_gateway_attestation(**params, verifiers=verifiers)
    vector = next(v for v in json.loads(CASES.read_text()) if not v['tls'])
    data = bytes.fromhex(vector['report_data'])
    signing = bytes([0x22]) * vector['signing_size']
    report.update(
        model_name=vector['model'],
        key_mode='ephemeral',
        request_nonce='33' * 32,
        signing_algo=vector['algorithm'],
        signing_address=sha512(signing).hexdigest(),
        signing_public_key=signing.hex(),
        encryption_public_key='11' * 1216,
        report_data=data.hex(),
    )
    verified = await _authenticate(report, report['request_nonce'], None, verifiers)
    assert verified.model_key_id == vector['pin']
    assert calls == [APP_COMPOSE, APP_COMPOSE]

    debug = ModelAttestationVerifiers(
        cpu=CpuVerifiers(
            intel=lambda _: create_model_quote(report_data=data, debug_enabled=True)
        )
    )
    with pytest.raises(VerificationError):
        await verify_gateway_attestation(**params, verifiers=debug)
    with pytest.raises(VerificationError):
        await _authenticate(report, report['request_nonce'], None, debug)
    with pytest.raises(VerificationError):
        await _authenticate(
            report,
            report['request_nonce'],
            ModelAttestationPolicy(gpu_evidence='required'),
            verifiers,
        )
    with pytest.raises(VerificationError):
        await _authenticate(
            {**report, 'event_log': []}, report['request_nonce'], None, verifiers
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'case', json.loads(CASES.with_name('pq-interop.json').read_text())
)
async def test_fresh_and_cached_challenge(case):

    algorithm = case['algorithm']
    challenges = []
    posts = []
    verified = []

    async def respond(request):
        if request.method == 'POST':
            posts.append(request.method)
            return httpx.Response(503)
        challenges.append(bytes.fromhex(request.url.params['nonce']))
        return httpx.Response(
            200,
            json={
                'model_attestations': [
                    {
                        'model_name': 'm',
                        'key_mode': 'ephemeral',
                        'signing_algo': algorithm,
                        'signing_address': case['receipt']['signing_address'],
                        'signing_public_key': case['signing_key'],
                        'encryption_public_key': case['public_key'],
                        'request_nonce': '00' * 32
                        if len(challenges) == 1
                        else challenges[-1].hex(),
                    }
                ]
            },
        )

    async def verify(report, challenge):
        verified.append(challenge)
        if len(verified) > 1:
            raise ValueError('GPU challenge mismatch')
        report.clear()
        return sha512(
            f'nearai-ephemeral-xwing-{algorithm}-model-key-v1\0'.encode()
            + bytes.fromhex(case['public_key'])
            + bytes.fromhex(case['signing_key'])
            + b'\0\0\0\1m\0'
            + challenge
        ).digest()

    async with (
        InferenceClient(deployment_policy=lambda model, deployment: None) as owner,
        httpx.AsyncClient(
            transport=httpx.MockTransport(respond), base_url='https://example.test/v1/'
        ) as client,
    ):
        assert owner._get_model_verifiers('m') is not owner._get_model_verifiers(
            'other'
        )

        async def request():
            await _exchange(
                client,
                '/v1/embeddings',
                {'model': 'm'},
                algorithm=algorithm,
                verify_quote_with_challenge=verify,
                verifiers=owner._get_model_verifiers('m'),
            )

        with pytest.raises(
            VerificationError, match='binding.model_public_key_mismatch'
        ):
            await request()
        assert not verified and not posts

        with pytest.raises(ApiError, match='api.http_status'):
            await request()
        with pytest.raises(VerificationError) as failure:
            await request()
        assert str(failure.value.__cause__) == 'GPU challenge mismatch'
        assert len(challenges) == 2
        assert verified == [challenges[1], challenges[1]]
        assert posts == ['POST']


@pytest.mark.asyncio
async def test_metadata_limit_stops_chunked_response():
    from nearai_inference_sdk.core.pq_e2ee_v4 import _read_metadata

    class Chunks(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b'1234'
            yield b'5'
            pytest.fail('read past limit')

    with pytest.raises(ApiError, match='api.invalid_response'):
        await _read_metadata(httpx.Response(200, stream=Chunks()), 4)
    assert await _read_metadata(httpx.Response(200, content=b'1234'), 4) == b'1234'


def pq_model_report(gateway, case, model, nonce):
    algorithm = case['algorithm']
    signing = bytes.fromhex(case['signing_key'])
    report = gateway.attestation(nonce)
    data = sha512(
        f'nearai-ephemeral-xwing-{algorithm}-model-key-v1\0'.encode()
        + bytes.fromhex(case['public_key'])
        + signing
        + len(model.encode()).to_bytes(4, 'big')
        + model.encode()
        + bytes(1)
        + bytes.fromhex(nonce)
    ).digest()
    quote_id = report['intel_quote']
    gateway.quotes[quote_id] = replace(gateway.quotes[quote_id], report_data=data)
    report.update(
        report_data=data.hex(),
        model_name=model,
        key_mode='ephemeral',
        signing_algo=algorithm,
        signing_address=sha512(signing).hexdigest(),
        signing_public_key=case['signing_key'],
        encryption_public_key=case['public_key'],
    )
    return report


def pq_response_cases():
    profiles = json.loads(CASES.with_name('pq-interop.json').read_text())
    cases = []
    for profile in profiles:
        for response in profiles:
            stream = response['stream']
            cases.append(
                pytest.param(
                    profile,
                    stream,
                    response['frames'],
                    id=f'{profile["algorithm"]}-{"stream" if stream else "json"}',
                )
            )
    return cases


def seal_pq_response(context, frames, salt):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from nearai_inference_sdk.core.e2ee_v4 import (
        E2EE_V4_FRAME_KIND_RESPONSE,
        E2EE_V4_FRAME_KIND_STREAM_END,
        E2EE_V4_FRAME_KIND_STREAM_EVENT,
    )

    suffix = b'\0' + context.bundle[:1] + context.nonce + salt
    key = context.sender.export(b'nearai-e2ee-response-key-v4' + suffix, 32)
    base = context.sender.export(b'nearai-e2ee-response-nonce-v4' + suffix, 12)

    def seal(kind, seq):
        nonce = (int.from_bytes(base, 'big') ^ seq).to_bytes(12, 'big')
        aad = b'\0'.join(
            [
                b'nearai-e2ee-response-v4' + context.bundle,
                context.nonce,
                salt,
                context.path.encode(),
                bytes([context.stream]),
                bytes([kind]),
                seq.to_bytes(8, 'big')
                + bytes([kind != E2EE_V4_FRAME_KIND_STREAM_EVENT]),
            ]
        )
        frame = bytes.fromhex(frames[seq]['frame'])
        ciphertext = (salt + AESGCM(key).encrypt(nonce, frame, aad)).hex()
        return json.dumps({frames[seq]['field']: ciphertext}, separators=(',', ':'))

    if not context.stream:
        return seal(E2EE_V4_FRAME_KIND_RESPONSE, 0)
    event = seal(E2EE_V4_FRAME_KIND_STREAM_EVENT, 0)
    end = seal(E2EE_V4_FRAME_KIND_STREAM_END, 1)
    return f'data: {event}\n\ndata: {end}\n\ndata: [DONE]\n\n'


@pytest.fixture
def pq_request_contexts(monkeypatch):
    from nearai_inference_sdk.core import pq_e2ee_v4 as pq

    # Keep the real request bytes and use its HPKE context to seal the reply.
    seal = pq._seal_request
    contexts = []

    def record(*args):
        body, headers, context = seal(*args)
        contexts.append(context)
        return body, headers, context

    monkeypatch.setattr(pq, '_seal_request', record)
    return contexts


@pytest.mark.asyncio
@pytest.mark.parametrize('profile,stream,frames', pq_response_cases())
async def test_client_registers_only_complete_pq_responses(
    monkeypatch, profile, stream, frames, pq_request_contexts
):
    from cryptography.hazmat.primitives.asymmetric import mldsa

    from nearai_inference_sdk.core.pq_e2ee_v4 import _model_receipt_text
    from nearai_inference_sdk.core.pq_model import _model_binding

    from .support.gateway import Gateway

    gateway = Gateway()
    handle = gateway.handle
    algorithm = profile['algorithm']
    model = profile['model']
    key_type = (
        mldsa.MLDSA65PrivateKey if algorithm == 'ml-dsa-65' else mldsa.MLDSA87PrivateKey
    )
    key = key_type.generate()
    public = key.public_key().public_bytes_raw()
    address = sha512(public).hexdigest()
    _, pin = _model_binding(
        algorithm, model, bytes.fromhex(profile['public_key']), public
    )
    case = dict(profile, signing_key=public.hex())
    lookups = []
    text = ''
    interrupt = stream

    async def respond(request):
        nonlocal text
        if request.method == 'POST':
            assert request.url.path == case['path']
            assert request.headers['x-model-pub-key'] == pin
            context = pq_request_contexts.pop()
            wire = seal_pq_response(context, frames, bytes.fromhex(profile['salt']))
            if interrupt:
                return httpx.Response(
                    200, content=wire.removesuffix('data: [DONE]\n\n')
                )
            text = _model_receipt_text(
                algorithm,
                address,
                pin,
                context.nonce,
                case['path'],
                model,
                stream,
                request.content,
                sha512(wire.encode()).hexdigest(),
            )
            return httpx.Response(200, content=wire)
        if request.url.path == '/v1/signature/r.1':
            lookups.append(request)
            return httpx.Response(
                200,
                json={
                    'signature_kind': 'provider_tee',
                    'signing_algo': algorithm,
                    'signing_address': address,
                    'text': text,
                    'signature': key.sign(text.encode()).hex(),
                },
            )
        if 'model' in request.url.params:
            report = pq_model_report(gateway, case, model, request.url.params['nonce'])
            return httpx.Response(200, json={'model_attestations': [report]})
        return await handle(request)

    monkeypatch.setattr(gateway, 'handle', respond)
    gateway.install(monkeypatch)
    async with gateway.build_client(signing_algo=case['algorithm']) as client:

        async def send():
            response = await client.send(
                httpx.Request(
                    'POST',
                    httpx.URL(client.base_url).join('chat/completions'),
                    json={
                        'model': model,
                        'stream': stream,
                        'messages': [{'role': 'user', 'content': 'hi'}],
                    },
                )
            )
            await response.aread()

        if stream:
            with pytest.raises(VerificationError, match='e2ee.decryption_failed'):
                await send()
            with pytest.raises(ApiError, match='api.completion_not_found'):
                await client.verify_response('r.1')
            assert not lookups
            interrupt = False

        await send()
        result = await client.verify_response('r.1')
        assert result.signature.signed_text == text
        assert result.attestations[0].model_key_id == pin
        assert len(lookups) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    'case', json.loads(CASES.with_name('pq-interop.json').read_text())
)
@pytest.mark.parametrize('snp', [False, True])
async def test_client_verifies_and_reuses_model_evidence(monkeypatch, case, snp):
    from nearai_inference_sdk import ModelAttestationVerifiers

    from .support.gateway import Gateway

    gateway = Gateway()
    handle = gateway.handle
    envelope = bytearray(CASES.with_name('custom-snp.scale').read_bytes())
    authenticated = []

    async def amd(evidence):
        assert evidence.report == bytes([1, 2, 3])
        return SnpReportVerificationResult(
            report_data=authenticated.pop(),
            host_data=bytes.fromhex(
                '6d00cf01d35d97b0f842f5332daa76e58b4ecb353b85be06935ed204db5d9ad6'
            ),
            measurement=bytes([0x42]) * 48,
        )

    challenges = []
    algorithm = case['algorithm']
    model = 'm'

    posted = []

    async def respond(request):
        if request.method == 'POST':
            posted.append(request)
            return httpx.Response(500)
        if 'model' not in request.url.params:
            return await handle(request)

        assert request.method == 'GET'
        assert request.url.params['signing_algo'] == algorithm
        assert request.url.params['key_mode'] == 'ephemeral'
        nonce = request.url.params['nonce']
        challenges.append(nonce)
        await asyncio.sleep(0)
        report = pq_model_report(gateway, case, model, nonce)
        if snp:
            data = bytes.fromhex(report['report_data'])
            report.pop('intel_quote')
            report.pop('event_log')
            # Match the synthetic envelope to the authenticated report data.
            envelope[-65:-1] = data
            report['dstack_attestation'] = envelope.hex()
            report['info']['tcb_info']['app_compose'] = '{}'
            authenticated.append(data)
        return httpx.Response(200, json={'model_attestations': [report]})

    monkeypatch.setattr(gateway, 'handle', respond)
    gateway.install(monkeypatch)
    cpu = CpuVerifiers(intel=gateway.quotes.__getitem__, amd=amd)
    options = ModelVerificationOptions(verifiers=ModelAttestationVerifiers(cpu=cpu))
    async with gateway.build_client(
        signing_algo=algorithm, model_verification=options
    ) as client:
        first, second = await asyncio.gather(client.verify(model), client.verify(model))
        assert len(challenges) == 1
        assert first.gateway.signer.signing_algo == algorithm
        assert first.models == second.models
        assert first.models[0].signer.signing_algo == algorithm
        if snp:
            assert first.models[0].report.dstack_attestation == envelope.hex()

        refreshed = await client.verify(model, force_refresh=True)
        assert refreshed.models[0].signer.signing_algo == algorithm
        if snp:
            assert refreshed.models[0].report.dstack_attestation == envelope.hex()

    assert len(set(challenges)) == len(challenges) == 2
    assert not authenticated

    from nearai_inference_sdk.core import golden_measurements as gm

    verifier = gm.create_default_golden_measurements_verifier()
    loads = []
    matches = []

    async def catalog(force):
        loads.append(force)
        return object(), not force

    async def match(gateway_report, models, catalog):
        matches.append(len(challenges))
        if len(matches) != 2:
            raise gm._error('image')
        return {'digest': 'verified'}

    monkeypatch.setattr(verifier, '_get_catalog', catalog)
    monkeypatch.setattr(verifier, '_match', match)
    async with gateway.build_client(
        signing_algo=algorithm, model_verification=options
    ) as client:
        await client.verify(model)
        warm = len(challenges)
        client._golden = verifier
        result = await client.verify(model)
        assert result.golden_measurements == {'digest': 'verified'}
        assert matches == [warm, warm + 1]
        assert loads == [False, True]

        with pytest.raises(VerificationError, match='policy.golden_measurements'):
            await client.send(
                httpx.Request(
                    'POST',
                    httpx.URL(client.base_url).join('embeddings'),
                    json={'model': model},
                )
            )
        assert matches == [warm, warm + 1, warm + 1, warm + 2]
        assert loads == [False, True, False, True]
        assert not posted

    revoked = False

    def check_policy(gateway_report, models):
        assert gateway_report is not None
        assert models[0].signer.signing_algo == algorithm
        if revoked:
            raise ValueError('Golden policy refused model')
        return {'digest': 'approved'}

    async with gateway.build_client(
        signing_algo=algorithm,
        model_verification=options,
        golden_measurements=check_policy,
    ) as client:
        result = await client.verify(model)
        assert result.golden_measurements == {'digest': 'approved'}
        warm = len(challenges)
        revoked = True
        with pytest.raises(ValueError, match='Golden policy refused model'):
            await client.verify(model)
        with pytest.raises(ValueError, match='Golden policy refused model'):
            await client.send(
                httpx.Request(
                    'POST',
                    httpx.URL(client.base_url).join('embeddings'),
                    json={'model': model},
                )
            )
    assert len(challenges) == warm
    assert not posted


@pytest.mark.parametrize(
    'case', json.loads(CASES.with_name('pq-interop.json').read_text())
)
async def test_replica_recovery(case, monkeypatch):
    from nearai_inference_sdk.core import pq_e2ee_v4

    choices = []

    def choose(count):
        choices.append(count)
        return count - 1

    monkeypatch.setattr(pq_e2ee_v4.random, 'randrange', choose)

    algorithm = case['algorithm']
    signing = bytes.fromhex(case['signing_key'])
    alternate = bytes([signing[0] ^ 1]) + signing[1:]
    rejected = bytes([signing[0] ^ 2]) + signing[1:]
    checked = []
    failures = [
        (429, 'rate_limit_exceeded'),
        (503, ''),
        (429, 'ephemeral_replica_unavailable'),
        (503, 'ephemeral_replica_unavailable'),
        (409, 'stale_model_key'),
        (503, ''),
    ]
    pins = []
    challenges = []

    transport_errors = []

    async def respond(request):
        if request.method == 'POST':
            if transport_errors:
                raise transport_errors.pop(0)('before headers', request=request)
            status, code = failures[len(pins)]
            pins.append(request.headers['X-Model-Pub-Key'])
            return httpx.Response(
                status, json={'error': {'code': code}}, headers={'retry-after-ms': '0'}
            )
        challenges.append(request.url.params['nonce'])
        reports = [
            {
                'model_name': 'm',
                'key_mode': 'ephemeral',
                'signing_algo': algorithm,
                'signing_address': sha512(key).hexdigest(),
                'signing_public_key': key.hex(),
                'encryption_public_key': case['public_key'],
                'request_nonce': challenges[-1],
            }
            for key in (signing, rejected, alternate)
        ]
        reports.insert(0, dict(reports[0], signing_address='00' * 64))
        return httpx.Response(200, json={'model_attestations': reports})

    async def verify(report, challenge):
        key = bytes.fromhex(report['signing_public_key'])
        checked.append(key)
        if key == rejected:
            raise ValueError('rejected quote')
        return sha512(
            f'nearai-ephemeral-xwing-{algorithm}-model-key-v1\0'.encode()
            + bytes.fromhex(case['public_key'])
            + bytes.fromhex(report['signing_public_key'])
            + b'\0\0\0\1m\0'
            + challenge
        ).digest()

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(respond), base_url='https://example.test/v1/'
    ) as client:
        for index, (status, _) in enumerate(failures):
            with pytest.raises(ApiError) as exc:
                await _exchange(
                    client,
                    '/v1/embeddings',
                    {'model': 'm'},
                    algorithm=algorithm,
                    verify_quote_with_challenge=verify,
                )
            assert exc.value.failure.details['status'] == status
            assert len(pins) == index + 1
            if index == 0:
                assert checked == [signing, rejected, alternate]

    assert choices == [2, 2]
    first, second = pins[0], pins[3]
    assert first != second
    assert pins == [first, first, first, second, first, second]
    assert len(set(challenges)) == 2

    from nearai_inference_sdk.core.retry import retry_inference

    pins.clear()
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(respond), base_url='https://example.test/v1/'
    ) as client:

        async def attempt():
            return await _exchange(
                client,
                '/v1/embeddings',
                {'model': 'm'},
                algorithm=algorithm,
                verify_quote_with_challenge=verify,
            )

        transport_errors.extend([httpx.ConnectError, httpx.ReadTimeout])
        with pytest.raises(ApiError) as failure:
            await retry_inference(4, attempt)
        assert not transport_errors
        assert failure.value.failure.details['status'] == 429
        assert pins == [first, first, first]

    pins.clear()
    failures[:] = [(503, ''), (409, 'stale_model_key'), (503, '')]

    async def concurrent(request):
        if request.method == 'GET':
            assert 'idempotency-key' not in request.headers
            await asyncio.sleep(0)
        else:
            assert request.headers['Idempotency-Key'] == 'per-request'
        return await respond(request)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(concurrent), base_url='https://example.test/v1/'
    ) as client:

        async def send():
            with pytest.raises(ApiError, match='api.http_status'):
                await _exchange(
                    client,
                    '/v1/embeddings',
                    {'model': 'm'},
                    algorithm=algorithm,
                    request_headers={'Idempotency-Key': 'per-request'},
                    verify_quote_with_challenge=verify,
                )

        await asyncio.gather(send(), send())
        await send()
    assert pins == [first, first, second]


def _pq_snp_report(case, nonce):
    envelope = CASES.with_name('turin-with-chain.scale').read_bytes().hex()
    return {
        'model_name': case['model'],
        'key_mode': 'ephemeral',
        'request_nonce': nonce,
        'signing_algo': case['algorithm'],
        'signing_address': case['receipt']['signing_address'],
        'signing_public_key': case['signing_key'],
        'encryption_public_key': case['public_key'],
        'info': {'tcb_info': {'app_compose': '{}'}},
        'intel_quote': '',
        'event_log': [],
        'dstack_attestation': envelope,
    }


@pytest.mark.parametrize(
    'case', json.loads(CASES.with_name('pq-interop.json').read_text())
)
@pytest.mark.parametrize('order', ['only', 'first', 'last'])
async def test_signing_address_mismatch_takes_priority(case, order, monkeypatch):
    from unittest.mock import AsyncMock

    collateral = AsyncMock(side_effect=httpx.ConnectError('offline'))
    monkeypatch.setattr(httpx.AsyncClient, 'get', collateral)
    requests = []

    async def respond(request):
        requests.append(request.method)
        report = _pq_snp_report(case, request.url.params['nonce'])
        mismatch = dict(report, signing_address='00' * 64)
        reports = [mismatch]
        if order == 'first':
            reports.append(report)
        if order == 'last':
            reports.insert(0, report)
        return httpx.Response(200, json={'model_attestations': reports})

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(respond), base_url='https://example.test/v1/'
    ) as client:
        with pytest.raises(VerificationError) as caught:
            await _exchange(
                client,
                '/v1/chat/completions',
                {'model': case['model']},
                algorithm=case['algorithm'],
            )

    assert caught.value.failure.code == 'binding.model_public_key_mismatch'
    assert not caught.value.retryable
    assert requests == ['GET']
    assert collateral.await_count == (0 if order == 'only' else 1)


@pytest.mark.parametrize(
    'case', json.loads(CASES.with_name('pq-interop.json').read_text())
)
async def test_pq_snp_model_policy(case):
    from nearai_inference_sdk import (
        ModelAttestationPolicy,
        ModelAttestationVerifiers,
        VerificationError,
    )

    def unexpected_tdx(_quote):
        pytest.fail('SNP evidence must not use the Intel verifier')

    report = _pq_snp_report(case, '11' * 32)
    policy = ModelAttestationPolicy(accepted_tcb_statuses=())
    verifiers = ModelAttestationVerifiers(cpu=CpuVerifiers(intel=unexpected_tdx))

    # Reject at the SNP policy check before fetching collateral.
    with pytest.raises(VerificationError) as exc:
        await _authenticate(report, report['request_nonce'], policy, verifiers)
    assert exc.value.failure.code == 'policy.tcb_status_not_allowed'

    report.update(dstack_attestation=report['dstack_attestation'][:8], intel_quote='aa')
    with pytest.raises(VerificationError) as exc:
        await _authenticate(report, report['request_nonce'], policy, verifiers)
    assert exc.value.failure.code == 'quote.verification_failed'


def _embedding_payload():
    return {
        'data': [{'embedding': [1, -0.5], 'index': 0, 'object': 'embedding'}],
        'object': 'list',
        'model': 'm',
        'usage': {'prompt_tokens': 1, 'total_tokens': 1},
    }


async def test_encrypted_embedding_receipt_uses_validated_inner_data(monkeypatch):
    from types import SimpleNamespace

    from nearai_inference_sdk.core import pq_e2ee_v4 as pq
    from nearai_inference_sdk.core.e2ee_v4 import encode_e2ee_v4_response_frame

    case = json.loads(CASES.with_name('pq-interop.json').read_text())[0]
    payload = {'id': 'inner', **_embedding_payload()}

    async def respond(request):
        assert request.url.path == '/v1/embeddings'
        assert 'x-stainless-raw-response' not in request.headers
        return httpx.Response(
            200,
            headers={'Inference-Id': 'outer'},
            json={'encrypted_response': '00' * 32},
        )

    # Substitute the authenticated frame to exercise the client's receipt boundary.
    def decrypt(*args):
        return encode_e2ee_v4_response_frame(json.dumps(payload).encode())

    monkeypatch.setattr(pq, 'AESGCM', lambda key: SimpleNamespace(decrypt=decrypt))
    async with (
        InferenceClient(e2ee=True, signing_algo=case['algorithm']) as client,
        httpx.AsyncClient(
            transport=httpx.MockTransport(respond), base_url=client.base_url
        ) as transport,
    ):

        async def preflight(model):
            selection = pq._Selection(
                (
                    bytes.fromhex(case['public_key']),
                    bytes.fromhex(case['signing_key']),
                    case['pin'],
                    None,
                ),
                (client.base_url, model, case['algorithm'], False),
                False,
            )
            return SimpleNamespace(client=transport, selection=selection), None

        monkeypatch.setattr(client, '_pq_preflight', preflight)
        payload['data'].append({})
        request = httpx.Request(
            'POST',
            client.base_url + 'embeddings',
            json={'model': 'm', 'input': 'hello'},
        )
        response = await client.send(request)
        with pytest.raises(ApiError, match='api.invalid_response'):
            await response.aread()
        with pytest.raises(ApiError, match='api.completion_not_found'):
            await client.verify_response('inner')

        payload['data'].pop()
        result = await client.embeddings.create(
            model='m', input='hello', encoding_format='float'
        )
        assert result.id == 'inner'
        assert client._get_response_record(result.id) is not None
        with pytest.raises(ApiError, match='api.completion_not_found'):
            await client.verify_response('outer')


def _image_payload():
    return {'created': 123, 'data': [{'url': 'https://images.test/example.png'}]}


async def test_encrypted_image_receipt_uses_validated_inner_data(monkeypatch):
    from types import SimpleNamespace

    from nearai_inference_sdk.core import pq_e2ee_v4 as pq
    from nearai_inference_sdk.core.e2ee_v4 import encode_e2ee_v4_response_frame

    case = json.loads(CASES.with_name('pq-interop.json').read_text())[0]
    payload = {'id': 'inner', **_image_payload()}

    async def respond(request):
        assert request.url.path == '/v1/images/generations'
        assert 'x-stainless-raw-response' not in request.headers
        return httpx.Response(
            200,
            headers={'Inference-Id': 'outer'},
            json={'encrypted_response': '00' * 32},
        )

    # Substitute the authenticated frame to exercise the client's receipt boundary.
    def decrypt(*args):
        return encode_e2ee_v4_response_frame(json.dumps(payload).encode())

    monkeypatch.setattr(pq, 'AESGCM', lambda key: SimpleNamespace(decrypt=decrypt))
    async with (
        InferenceClient(e2ee=True, signing_algo=case['algorithm']) as client,
        httpx.AsyncClient(
            transport=httpx.MockTransport(respond), base_url=client.base_url
        ) as transport,
    ):

        async def preflight(model):
            selection = pq._Selection(
                (
                    bytes.fromhex(case['public_key']),
                    bytes.fromhex(case['signing_key']),
                    case['pin'],
                    None,
                ),
                (client.base_url, model, case['algorithm'], False),
                False,
            )
            return SimpleNamespace(client=transport, selection=selection), None

        monkeypatch.setattr(client, '_pq_preflight', preflight)
        payload['data'].append({})
        request = httpx.Request(
            'POST',
            client.base_url + 'images/generations',
            json={'model': 'm', 'prompt': 'boat', 'stream': False},
        )
        response = await client.send(request)
        with pytest.raises(ApiError, match='api.invalid_response'):
            await response.aread()
        with pytest.raises(ApiError, match='api.completion_not_found'):
            await client.verify_response('inner')

        payload['data'].pop()
        result = await client.images.generate(model='m', prompt='boat', stream=False)
        assert result.id == 'inner'
        assert client._get_response_record(result.id) is not None
        with pytest.raises(ApiError, match='api.completion_not_found'):
            await client.verify_response('outer')


@pytest.mark.parametrize('algorithm', ['ml-dsa-65', 'ml-dsa-87'])
async def test_plaintext_gateway_receipts(monkeypatch, algorithm):
    from hashlib import sha256

    from cryptography.hazmat.primitives.asymmetric import mldsa

    from nearai_inference_sdk import ApiError, VerificationError

    from .support.gateway import BASE_URL, Gateway

    gateway = Gateway()
    gateway.peer_spki_fingerprint = None
    key_type = (
        mldsa.MLDSA65PrivateKey if algorithm == 'ml-dsa-65' else mldsa.MLDSA87PrivateKey
    )
    key = key_type.generate()
    public = key.public_key().public_bytes_raw()
    address = sha512(public).hexdigest()
    receipts = {}
    missing_header = False
    payloads = {
        'images/generations': _image_payload(),
        'embeddings': _embedding_payload(),
    }

    async def handle(request):
        if request.method == 'GET':
            assert request.url.params['signing_algo'] == algorithm
            if '/signature/' in request.url.path:
                return httpx.Response(
                    200, json=receipts[request.url.path.split('/')[-1]]
                )
            assert 'authorization' not in request.headers
            assert 'model' not in request.url.params
            nonce = request.url.params['nonce']
            report = gateway.attestation(nonce)
            gateway.bind_gateway_key(report, algorithm, public)
            return httpx.Response(200, json={'gateway_attestation': report})

        assert request.headers['x-signing-algo'] == algorithm
        assert 'x-model-pub-key' not in request.headers
        assert 'x-encryption-version' not in request.headers
        route = request.url.path.removeprefix('/v1/')
        receipt_id = f'item-{len(receipts)}'
        if route in ('embeddings', 'score', 'rerank', 'images/generations'):
            headers = {} if missing_header else {'Inference-Id': receipt_id}
            body = {'id': 'unrelated'}
            if route in payloads:
                assert 'x-stainless-raw-response' not in request.headers
                body = payloads[route].copy()
                if algorithm == 'ml-dsa-65':
                    body['id'] = 'unrelated'
            response = httpx.Response(200, json=body, headers=headers)
        else:
            response = httpx.Response(200, json={'id': receipt_id})
        text = json.dumps(
            [
                'nearai-gateway-receipt-v1',
                algorithm,
                address,
                receipt_id,
                sha256(request.content).hexdigest(),
                sha256(response.content).hexdigest(),
            ],
            separators=(',', ':'),
        )
        receipts[receipt_id] = {
            'signature_kind': 'gateway',
            'signing_algo': algorithm,
            'signing_address': address,
            'text': text,
            'signature': key.sign(text.encode()).hex(),
        }
        return response

    monkeypatch.setattr(gateway, 'handle', handle)
    gateway.install(monkeypatch)
    async with gateway.build_client(e2ee=False, signing_algo=algorithm) as client:

        async def send(path):
            response = await client.send(
                httpx.Request('POST', BASE_URL + path, json={'model': 'm'})
            )
            await response.aread()
            return response

        for route in (
            'chat/completions',
            'completions',
            'responses',
            'messages',
            'embeddings',
            'score',
            'rerank',
            'images/generations',
        ):
            response = await send(route)
            if route in payloads:
                expected_id = 'unrelated' if algorithm == 'ml-dsa-65' else None
                assert response.json().get('id') == expected_id
            receipt_id = response.headers.get('Inference-Id') or response.json()['id']
            verified = await client.verify_response(receipt_id)
            assert verified.signature_kind == 'gateway'
            assert verified.signature.signer.signing_algo == algorithm

        response = await send('responses')
        receipt_id = response.json()['id']
        receipts[receipt_id]['signature_kind'] = 'provider_tee'
        with pytest.raises(VerificationError) as error:
            await client.verify_response(receipt_id)
        assert error.value.failure.code == 'signature.kind_mismatch'

        result = await client.embeddings.create(
            model='m', input='hello', encoding_format='float'
        )
        assert result.id == f'item-{len(receipts) - 1}'
        assert (await client.verify_response(result.id)).id == result.id

        result = await client.images.generate(model='m', prompt='boat')
        assert result.id == f'item-{len(receipts) - 1}'
        assert (await client.verify_response(result.id)).id == result.id

        missing_header = True
        for route in ('images/generations', 'embeddings'):
            with pytest.raises(ApiError, match='api.invalid_response'):
                await send(route)

        missing_header = False
        for route, payload in payloads.items():
            payload['data'].append({})
            with pytest.raises(ApiError, match='api.invalid_response'):
                await send(route)
            with pytest.raises(ApiError, match='api.completion_not_found'):
                await client.verify_response(f'item-{len(receipts) - 1}')


async def test_duplicate_stream_id_reservations():
    from .support.gateway import Gateway

    async with Gateway().build_client(signing_algo='ml-dsa-65') as client:
        release = client._reserve_response_id('id', 0)
        with pytest.raises(ApiError, match='api.duplicate_completion_id'):
            client._reserve_response_id('id', 0)
        release()
        current = client._reserve_response_id('id', 0)
        release()
        with pytest.raises(ApiError, match='api.duplicate_completion_id'):
            client._reserve_response_id('id', 0)
        current()


@pytest.mark.asyncio
@pytest.mark.parametrize('case,stream,frames', pq_response_cases())
async def test_standalone_v4_keys(
    monkeypatch, pq_request_contexts, case, stream, frames
):
    key = E2eeModelKey(
        signing_algo=case['algorithm'],
        public_key=case['signing_key'],
        encryption_public_key=case['public_key'],
    )
    request = httpx.Request(
        'POST',
        'https://example.test' + case['path'],
        headers={'x-client-pub-key': 'stale'},
        json={'model': case['model'], 'stream': stream},
    )
    with monkeypatch.context() as replay:
        replay_pq_request(replay, case)
        prepared = await prepare_e2ee_chat_request(request, key)
    assert prepared.endpoint_path == case['path']
    assert len(prepared.request_nonce) == 16
    assert prepared.request.headers['x-model-pub-key'] == case['pin']
    assert prepared.request.headers['x-key-mode'] == 'ephemeral'
    assert 'x-client-pub-key' not in prepared.request.headers

    wire = seal_pq_response(
        pq_request_contexts.pop(), frames, bytes.fromhex(case['salt'])
    )
    if stream == case['stream']:
        assert wire == case['response']
    if stream:
        with pytest.raises(VerificationError, match='e2ee.decryption_failed'):
            truncated = await prepared.decrypt_response(
                httpx.Response(200, content=wire.removesuffix('data: [DONE]\n\n'))
            )
            await truncated.aread()
    response = await prepared.decrypt_response(httpx.Response(200, content=wire))
    body = await response.aread()
    if stream:
        event, done = body.decode().strip().split('\n\n')
        assert json.loads(event.removeprefix('data: ')) == {'id': 'r.1', 'delta': '金'}
        assert done == 'data: [DONE]'
    else:
        assert json.loads(body) == {'id': 'r.1', 'result': 'ok'}

    failure = httpx.Response(409)
    assert await prepared.decrypt_response(failure) is failure
    unrelated = await prepare_e2ee_chat_request(request, key)
    with pytest.raises(VerificationError):
        response = await unrelated.decrypt_response(httpx.Response(200, content=wire))
        await response.aread()

    req = httpx.Request(
        'POST', 'https://example.test/v1/embeddings', json={'model': case['model']}
    )
    other = await prepare_e2ee_v4_request(req, key, key_mode='ephemeral')
    assert other.endpoint_path == '/v1/embeddings'
    assert other.request_nonce != prepared.request_nonce
    assert 'stream' not in json.loads(other.request.content)
    with pytest.raises(ApiError):
        await prepare_e2ee_chat_request(request, key, version=3)
    for bad in (
        replace(key, encryption_public_key=None),
        replace(key, public_key=case['public_key']),
    ):
        with pytest.raises(ApiError):
            await prepare_e2ee_v4_request(req, bad)
