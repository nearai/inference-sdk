"""Cross-language PQ vectors and end-to-end tests using local HTTP transports."""

import asyncio
import json
from dataclasses import replace
from hashlib import sha512
from types import SimpleNamespace

import httpx
import pytest

from nearai_inference_sdk import (
    ApiError,
    ChatCompletionOptions,
    CpuVerifiers,
    GatewayAttestationVerifiers,
    GatewayClientBinding,
    InferenceClient,
    ModelAttestationVerifiers,
    ModelVerificationOptions,
    ModelVerificationPolicy,
    PqModelKey,
    VerificationError,
    create_chat_completion,
    create_response_receipt,
    prepare_e2ee_chat_request,
    prepare_e2ee_v4_request,
    verify_deployment,
    verify_gateway_attestation,
    verify_gateway_response,
    verify_model_response,
    verify_response,
)
from nearai_inference_sdk.attestation.pq_model import _verify_model_binding
from nearai_inference_sdk.boundaries.cloud_api import (
    decode_completion_signature,
    decode_gateway_attestation_report,
)
from nearai_inference_sdk.encryption.v4 import pq
from nearai_inference_sdk.encryption.v4.frames import decode_e2ee_v4_request_frame
from nearai_inference_sdk.utils.errors import verification_failure

from .support.gateway import BASE_URL, ChunkStream, Gateway
from .support.paths import SHARED_FIXTURES

CASES = SHARED_FIXTURES / 'pq-v4.json'
INTEROP = json.loads(CASES.with_name('pq-interop.json').read_text())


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

    pending = pq._check_stream_id(None, first, {}, event=True)
    assert pending is None
    assert 'id' not in first

    current = pq._check_stream_id(pending, {'id': 'a'}, {'id': 'a'}, event=True)
    assert current == 'a'
    assert pq._check_stream_id(current, {}, {'id': 'a'}, event=False) == 'a'
    with pytest.raises(ValueError, match='Conflicting stream identifier'):
        pq._check_stream_id(current, {'id': 'b'}, {}, event=True)
    with pytest.raises(ValueError, match='Conflicting outer identifier'):
        pq._check_stream_id(current, {}, {'id': 'b'}, event=False)


@pytest.mark.parametrize(
    'case', json.loads(CASES.with_name('pq-gateway.json').read_text())
)
async def test_gateway_receipt(case):
    from .support.attestation import (
        APP_COMPOSE,
        create_model_attestation,
        create_model_quote,
    )

    report = decode_gateway_attestation_report(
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
    verifiers = GatewayAttestationVerifiers(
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
    sig = decode_completion_signature(case['receipt'])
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


@pytest.mark.parametrize('algorithm', ['ml-dsa-65', 'ml-dsa-87'])
async def test_plaintext_gateway_receipts(monkeypatch, algorithm):
    from hashlib import sha256

    from cryptography.hazmat.primitives.asymmetric import mldsa

    gateway = Gateway()
    gateway.peer_spki_fingerprint = None
    key_type = (
        mldsa.MLDSA65PrivateKey if algorithm == 'ml-dsa-65' else mldsa.MLDSA87PrivateKey
    )
    key = key_type.generate()
    public = key.public_key().public_bytes_raw()
    address = sha512(public).hexdigest()
    receipts = {}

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
        if route in ('embeddings', 'images/generations'):
            response = httpx.Response(
                200,
                json={
                    'id': 'unrelated',
                    'data': [
                        {'embedding': [0.5]}
                        if route == 'embeddings'
                        else {'b64_json': 'YQ=='}
                    ],
                },
                headers={'Inference-Id': receipt_id},
            )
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
                httpx.Request(
                    'POST', BASE_URL + path, json={'model': 'm', 'stream': False}
                )
            )
            await response.aread()
            return response

        for route in (
            'chat/completions',
            'completions',
            'responses',
            'messages',
            'embeddings',
            'images/generations',
        ):
            response = await send(route)
            receipt_id = response.headers.get('Inference-Id', response.json()['id'])
            verified = await client.verify_response(receipt_id)
            assert verified.signature_kind == 'gateway'
            assert verified.signature.signer.signing_algo == algorithm

        for result in (
            await client.embeddings.create(
                model='m', input='hello', encoding_format='float'
            ),
            await client.images.generate(model='m', prompt='a sailboat'),
        ):
            assert result.id != 'unrelated'
            assert (await client.verify_response(result.id)).signature_kind == 'gateway'

        response = await send('chat/completions')
        receipt_id = response.json()['id']
        original = receipts[receipt_id]
        receipts[receipt_id] = {'status': 'unavailable'}
        with pytest.raises(ApiError, match='api.completion_signature_unavailable'):
            await client.verify_response(receipt_id)
        receipts[receipt_id] = original
        assert (await client.verify_response(receipt_id)).id == receipt_id

        response = await send('responses')
        receipt_id = response.json()['id']
        receipts[receipt_id]['signature_kind'] = 'provider_tee'
        with pytest.raises(VerificationError) as error:
            await client.verify_response(receipt_id)
        assert error.value.failure.code == 'signature.kind_mismatch'

        receipt = create_response_receipt()
        deployment = await client.verify_deployment('m')
        async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as http:
            result = await create_chat_completion(
                model='m',
                messages=[],
                options=ChatCompletionOptions(
                    http_client=http, receipt=receipt, signing_algo=algorithm
                ),
            )
        assert result.id == receipt.id
        verified = await verify_response(
            receipt,
            gateway=deployment.gateway,
            signature=decode_completion_signature(receipts[receipt.id]),
        )
        assert verified.signature_kind == 'gateway'


@pytest.mark.parametrize('case', INTEROP)
def test_xwing_sender_matches_shared_vector(case):
    from hashlib import sha3_256, shake_256

    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

    def raw(key):
        return bytes.fromhex(case[key])

    expanded = shake_256(raw('xwing_seed')).digest(96)
    private = mlkem.MLKEM768PrivateKey.from_seed_bytes(expanded[:64])
    x = x25519.X25519PrivateKey.from_private_bytes(expanded[64:])
    public = private.public_key().public_bytes_raw() + x.public_key().public_bytes_raw()
    assert public == raw('public_key')

    def decap(enc):
        peer = x25519.X25519PublicKey.from_public_bytes(enc[1088:])
        return sha3_256(
            private.decapsulate(enc[:1088])
            + x.exchange(peer)
            + enc[1088:]
            + public[1184:]
            + b'\\.//^\\'
        ).digest()

    assert decap(raw('enc')) == raw('secret')
    secret, enc = pq._XWing.encap(public, None, None)
    assert secret == decap(enc)


@pytest.mark.parametrize('case', INTEROP)
async def test_standalone_v4_keys(case):
    key = PqModelKey(
        model_key_id=case['pin'],
        signing_algo=case['algorithm'],
        public_key=case['signing_key'],
        encryption_public_key=case['public_key'],
    )
    request = httpx.Request(
        'POST',
        'https://example.test' + case['path'],
        headers={'x-client-pub-key': 'stale'},
        json={'model': case['model'], 'stream': case['stream']},
    )
    prepared = await prepare_e2ee_chat_request(request, key)
    assert prepared.endpoint_path == case['path']
    assert len(prepared.request_nonce) == 16
    assert prepared.request.headers['x-model-pub-key'] == case['pin']
    assert prepared.request.headers['x-key-mode'] == 'ephemeral'
    assert 'x-client-pub-key' not in prepared.request.headers

    failure = httpx.Response(409)
    assert await prepared.decrypt_response(failure) is failure
    with pytest.raises(VerificationError):
        response = await prepared.decrypt_response(
            httpx.Response(200, content=case['response'])
        )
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
    request.url = request.url.copy_with(query=b'debug=1')
    with pytest.raises(ApiError, match='api.invalid_input'):
        await prepare_e2ee_chat_request(request, key)
    for bad in (
        replace(key, encryption_public_key=None),
        replace(key, public_key=case['public_key']),
    ):
        with pytest.raises(ApiError):
            await prepare_e2ee_v4_request(req, bad)


class PqGateway(Gateway):
    def __init__(self, case):
        super().__init__()
        self.case = case
        self.signing_algo = case['algorithm']
        self.status = 200
        self.rejection = 'stale_model_key'
        self.encryption_keys = [case['public_key']]
        self.replicas = []
        self.signature_statuses = []
        self.response = case['response']

    def model_report(self, nonce, model, encryption):
        case = self.case
        report = self.attestation(nonce)
        name = model.encode()
        data = sha512(
            f'nearai-ephemeral-xwing-{self.signing_algo}-model-key-v1\0'.encode()
            + bytes.fromhex(encryption + case['signing_key'])
            + len(name).to_bytes(4, 'big')
            + name
            + b'\0'
            + bytes.fromhex(nonce)
        ).digest()
        quote_id = report['intel_quote']
        self.quotes[quote_id] = replace(self.quotes[quote_id], report_data=data)
        report.update(
            report_data=data.hex(),
            model_name=model,
            key_mode='ephemeral',
            signing_algo=self.signing_algo,
            signing_address=case['receipt']['signing_address'],
            signing_public_key=case['signing_key'],
            encryption_public_key=encryption,
        )
        return report

    async def handle(self, request):
        case = self.case
        query = request.url.params
        if request.method == 'POST':
            self.completion_requests.append(request)
            assert request.headers['x-signing-algo'] == self.signing_algo
            assert request.headers['x-key-mode'] == 'ephemeral'
            if self.status == 'pin':
                raise verification_failure('binding.spki_fingerprint_mismatch')
            if self.status != 200:
                return httpx.Response(
                    self.status,
                    json={'error': {'code': self.rejection}},
                    headers={'retry-after': '0'},
                )
            raw = self.response.encode()
            return httpx.Response(
                200,
                stream=ChunkStream([raw[:13], raw[13:]]),
                headers={
                    'content-type': 'text/event-stream'
                    if case['stream']
                    else 'application/json',
                    'inference-id': 'unrelated',
                },
            )
        assert query['signing_algo'] == self.signing_algo
        if '/signature/' in request.url.path:
            self.signature_requests += 1
            if self.signature_statuses:
                return self.signature_statuses.pop(0)
            return httpx.Response(
                200, json={**case['receipt'], 'signature_kind': 'provider_tee'}
            )
        nonce = query['nonce']
        if 'model' in query:
            assert query['key_mode'] == 'ephemeral'
            self.model_requests.append(query['model'])
            reports = [
                self.model_report(nonce, query['model'], key)
                for key in self.encryption_keys
            ]
            for report, state in zip(reports, self.replicas, strict=False):
                if state == 'mismatch':
                    report['signing_address'] = '00' * 64
                if state == 'unavailable':
                    report['intel_quote'] = 'unavailable'
            return httpx.Response(200, json={'model_attestations': reports})
        self.gateway_requests += 1
        report = self.attestation(nonce)
        if query['include_tls_fingerprint'] == 'true':
            report['tls_cert_fingerprint'] = self.peer_spki_fingerprint
        self.bind_gateway_key(
            report, self.signing_algo, bytes.fromhex(case['signing_key'])
        )
        return httpx.Response(200, json={'gateway_attestation': report})


@pytest.mark.parametrize(
    'case', json.loads(CASES.with_name('pq-replicas.json').read_text())
)
async def test_pq_replica_selection(monkeypatch, case):
    gateway = PqGateway(INTEROP[0])
    gateway.encryption_keys = [item['public_key'] for item in INTEROP[:2]]
    gateway.replicas = case['replicas']
    gateway.install(monkeypatch)

    def verify(quote):
        if quote == 'unavailable':
            raise verification_failure('quote.collateral_unavailable', retryable=True)
        return gateway.quotes[quote]

    checks = ModelVerificationOptions(
        verifiers=ModelAttestationVerifiers(cpu=CpuVerifiers(intel=verify))
    )
    async with gateway.build_client(model_verification=checks) as client:
        result = client.verify_deployment(gateway.case['model'])
        if 'code' in case:
            with pytest.raises(VerificationError) as exc:
                await result
            assert exc.value.failure.code == case['code']
            assert exc.value.retryable == case['retryable']
        else:
            assert len((await result).models) == 1


def replay(monkeypatch, case):
    """Reproduce the sender context from the shared interoperability fixture."""
    frame = decode_e2ee_v4_request_frame(bytes.fromhex(case['request_frame']))
    monkeypatch.setattr(
        pq, 'time', SimpleNamespace(time=lambda: frame.client_unix_secs)
    )
    monkeypatch.setattr(
        pq, 'os', SimpleNamespace(urandom=lambda n: frame.request_nonce)
    )
    monkeypatch.setattr(
        pq._XWing,
        'encap',
        lambda *args: (bytes.fromhex(case['secret']), bytes.fromhex(case['enc'])),
    )
    return frame


@pytest.mark.parametrize('case', INTEROP)
async def test_wire_receipt_retries_only_the_signature(monkeypatch, case):
    frame = replay(monkeypatch, case)
    gateway = PqGateway(case)
    gateway.install(monkeypatch)
    gateway.signature_statuses = [
        httpx.Response(404),
        httpx.Response(200, json={'status': 'unavailable'}),
    ]
    async with gateway.build_client(max_retries=5) as client:
        result = await client.send(
            httpx.Request(
                'POST', BASE_URL + 'chat/completions', content=frame.inner_json_bytes
            )
        )
        await result.aread()
        (sent,) = gateway.completion_requests
        assert sent.content == case['request'].encode()
        assert sent.headers['x-model-pub-key'] == case['pin']
        (response_id,) = client._receipts.records
        assert response_id != 'unrelated'
        verified = await client.verify_response(response_id)
        assert verified.attestation.model_key_id == case['pin']
        assert verified.signature_kind == 'provider_tee'
        for nonce, path in [
            (bytes(16), case['path']),
            (frame.request_nonce, '/v1/embeddings'),
        ]:
            with pytest.raises(VerificationError, match='signature.payload_mismatch'):
                verify_model_response(
                    sent.content,
                    case['response'].encode(),
                    verified.signature,
                    verified.attestation,
                    endpoint_path=path,
                    request_nonce=nonce,
                )
        assert gateway.signature_requests == 3
        assert len(gateway.completion_requests) == 1


@pytest.mark.parametrize('case', INTEROP)
async def test_standalone_encrypted_chat_offline(monkeypatch, case):
    frame = replay(monkeypatch, case)
    gateway = PqGateway(case)
    gateway.install(monkeypatch)
    gateway.install_direct(monkeypatch)
    deployment = await verify_deployment(
        case['model'], options=gateway.deployment_options(model_key_mode='ephemeral')
    )
    receipt = create_response_receipt()

    # The provider SDK orders request fields independently of the fixture.
    def encode(timestamp, nonce, body):
        assert json.loads(body) == json.loads(frame.inner_json_bytes)
        return bytes.fromhex(case['request_frame'])

    monkeypatch.setattr(pq, 'encode_e2ee_v4_request_frame', encode)
    result = await create_chat_completion(
        **json.loads(frame.inner_json_bytes),
        options=ChatCompletionOptions(
            model_key=deployment.model_key, e2ee=True, receipt=receipt
        ),
    )
    if case['stream']:
        chunks = [chunk async for chunk in result]
        assert any(chunk.id == receipt.id for chunk in chunks)
    else:
        assert result.id == receipt.id
    signature = decode_completion_signature(
        dict(case['receipt'], signature_kind='provider_tee')
    )
    verified = await verify_response(
        receipt,
        gateway=deployment.gateway,
        models=deployment.models,
        signature=signature,
    )
    assert verified.attestation.model_key_id == case['pin']
    for wrong in [
        replace(signature, kind='gateway'),
        replace(signature, signed_text='bad'),
    ]:
        with pytest.raises(VerificationError):
            await verify_response(
                receipt,
                gateway=deployment.gateway,
                models=deployment.models,
                signature=wrong,
            )
    assert gateway.signature_requests == 0


@pytest.mark.parametrize(
    'terminal', ['done', 'trailing', 'errorOnly', 'errorDone', None]
)
async def test_control_records(monkeypatch, terminal):
    case = INTEROP[0]
    frame = replay(monkeypatch, case)
    gateway = PqGateway(case)
    gateway.install(monkeypatch)
    records = json.loads((SHARED_FIXTURES / 'pq-sse.json').read_text())
    records['trailing'] = records['done'] + records['keepalive']
    gateway.response = (
        records['keepalive']
        + case['response'].removesuffix(records['done'])
        + (records[terminal] if terminal else '')
    )
    async with gateway.build_client() as client:
        response = await client.send(
            httpx.Request(
                'POST', BASE_URL + 'chat/completions', content=frame.inner_json_bytes
            )
        )
        if terminal == 'done':
            assert b'[DONE]' in await response.aread()
        else:
            with pytest.raises(VerificationError, match='e2ee.decryption_failed'):
                await response.aread()


async def test_concurrent_pq_calls_share_models_but_reverify_an_unpinned_gateway(
    monkeypatch,
):
    gateway = PqGateway(INTEROP[0])
    gateway.install(monkeypatch)
    model = gateway.case['model']
    async with gateway.build_client() as client:
        first, second = await asyncio.gather(
            client.verify_deployment(model), client.verify_deployment(model)
        )

    assert first.model_key == second.model_key
    assert gateway.model_requests == [model]
    assert gateway.gateway_requests == 2


@pytest.mark.parametrize(
    'status,code,rotate',
    [
        (409, 'stale_model_key', True),
        (429, 'ephemeral_replica_unavailable', True),
        (503, 'ephemeral_replica_unavailable', True),
        (409, 'ephemeral_replica_unavailable', False),
        (503, 'stale_model_key', False),
    ],
)
async def test_rejection_uses_complete_keys_and_rechecks_golden(
    monkeypatch, status, code, rotate
):
    gateway = PqGateway(INTEROP[0])
    gateway.install(monkeypatch)
    gateway.encryption_keys.append(INTEROP[1]['public_key'])
    gateway.status = status
    gateway.rejection = code
    checked = []

    def golden(gateway, models, **options):
        (model,) = models
        checked.append(model.model_key_id)
        return {'checked': True}

    model = gateway.case['model']
    async with gateway.build_client(
        max_retries=int(rotate), golden_measurements=golden
    ) as client:
        first = await client.verify_deployment(model)
        expires = client._sessions.cached[model][0]
        response = await client.send(
            httpx.Request('POST', BASE_URL + 'embeddings', json={'model': model})
        )
        assert response.status_code == status
        assert len(gateway.completion_requests) == 1
        second = await client.verify_deployment(model)
        assert (first.model_key != second.model_key) is rotate
        assert checked == [
            first.model_key.model_key_id,
            first.model_key.model_key_id,
            second.model_key.model_key_id,
        ]
        assert expires == client._sessions.cached[model][0]
        assert gateway.gateway_requests == 3
        assert gateway.model_requests == [model]


async def test_pin_failure_invalidates_the_session(monkeypatch):
    gateway = PqGateway(INTEROP[0])
    gateway.install(monkeypatch)
    gateway.status = 'pin'
    model = gateway.case['model']
    options = gateway.deployment_options()
    async with gateway.build_client(
        gateway_verification=options.gateway_verification
    ) as client:
        await client.verify_deployment(model)
        with pytest.raises(
            VerificationError, match='binding.spki_fingerprint_mismatch'
        ):
            await client.send(
                httpx.Request(
                    'POST', BASE_URL + 'chat/completions', json={'model': model}
                )
            )
        assert gateway.gateway_requests == 1
        await client.verify_deployment(model)
        assert gateway.gateway_requests == 2


@pytest.mark.parametrize(
    'options', [{'ohttp': True}, {'e2ee_version': 3}, {'e2ee': True, 'e2ee_version': 3}]
)
def test_invalid_pq_options(options):
    with pytest.raises(ApiError, match='api.invalid_input'):
        InferenceClient(signing_algo='ml-dsa-65', **options)


@pytest.mark.parametrize(
    'e2ee,path',
    [
        (True, 'messages'),
        (True, 'responses'),
        (True, 'completions'),
        (True, 'systemone'),
        (False, 'systemone'),
        (True, 'chat/completions?debug=1'),
        (False, 'chat/completions?debug=1'),
    ],
)
async def test_unsupported_before_preflight(monkeypatch, e2ee, path):
    gateway = PqGateway(INTEROP[0])
    gateway.install(monkeypatch)
    async with gateway.build_client(e2ee=e2ee) as client:
        with pytest.raises(ApiError, match='api.invalid_input'):
            await client.send(
                httpx.Request('POST', BASE_URL + path, json={'model': 'm'})
            )
    assert not gateway.gateway_requests


@pytest.mark.parametrize(
    'options',
    [
        {'golden_measurements': True},
        {
            'model_verification': ModelVerificationOptions(
                policy=ModelVerificationPolicy()
            )
        },
    ],
)
def test_plaintext_gateway_only_refuses_model_verification(options):
    gateway = PqGateway(INTEROP[0])
    with pytest.raises(VerificationError, match='policy.model_attestation_required'):
        gateway.build_client(e2ee=False, **options)


@pytest.mark.parametrize(
    'status,headers,expected',
    [
        (404, {}, 3),
        (503, {'x-should-retry': 'false'}, 1),
        (200, {'x-should-retry': 'false'}, 1),
        (429, {'retry-after': '121'}, 1),
        (403, {}, 1),
    ],
)
async def test_receipt_lookup_budget_is_not_multiplied_by_client_retries(
    monkeypatch, status, headers, expected
):
    case = INTEROP[1]
    frame = replay(monkeypatch, case)
    gateway = PqGateway(case)
    gateway.install(monkeypatch)
    gateway.signature_statuses = [
        httpx.Response(status, headers=headers, json={'status': 'unavailable'})
        for _ in range(4)
    ]
    async with gateway.build_client(max_retries=5) as client:
        response = await client.send(
            httpx.Request(
                'POST', BASE_URL + 'chat/completions', content=frame.inner_json_bytes
            )
        )
        with pytest.raises(ApiError):
            await client.verify_response(response.json()['id'])
        assert gateway.signature_requests == expected
        assert len(gateway.completion_requests) == 1


@pytest.mark.parametrize(
    'e2ee,path,stream',
    [
        (False, 'embeddings', True),
        (False, 'images/generations', True),
        (True, 'embeddings', False),
        (True, 'images/generations', True),
        (True, 'chat/completions', 1),
    ],
)
async def test_invalid_stream_rejected_before_verification(
    monkeypatch, e2ee, path, stream
):
    gateway = PqGateway(INTEROP[0])
    gateway.install(monkeypatch)
    async with gateway.build_client(e2ee=e2ee) as client:
        with pytest.raises(ApiError, match='api.invalid_input'):
            await client.send(
                httpx.Request(
                    'POST', BASE_URL + path, json={'model': 'm', 'stream': stream}
                )
            )
    assert not gateway.gateway_requests


@pytest.mark.parametrize(
    'path,body,header',
    [
        ('images/generations', b'[]', True),
        ('images/generations', b'null', True),
        ('images/generations', b'bad', True),
        ('embeddings', b'{"data":[]}', True),
        ('embeddings', b'{"id":"body","data":[{}]}', False),
    ],
)
async def test_invalid_plaintext_response_has_no_receipt(
    monkeypatch, path, body, header
):
    gateway = PqGateway(INTEROP[0])
    handle = gateway.handle

    async def invalid(request):
        if request.method == 'GET':
            return await handle(request)
        headers = {'content-type': 'application/json'}
        if header:
            headers['Inference-Id'] = 'header'
        return httpx.Response(200, headers=headers, content=body)

    monkeypatch.setattr(gateway, 'handle', invalid)
    gateway.install(monkeypatch)
    async with gateway.build_client(e2ee=False) as client:
        with pytest.raises(ApiError, match='api.invalid_response'):
            await client.send(
                httpx.Request('POST', BASE_URL + path, json={'model': 'm'})
            )
        with pytest.raises(ApiError, match='api.completion_not_found'):
            await client.verify_response('header' if header else 'body')


async def test_chunked_pq_model_evidence_is_bounded(monkeypatch):
    gateway = PqGateway(INTEROP[0])
    original = gateway.handle

    async def oversized(request):
        if 'model' in request.url.params:
            return httpx.Response(200, stream=ChunkStream([bytes(8 << 20), b'!']))
        return await original(request)

    monkeypatch.setattr(gateway, 'handle', oversized)
    gateway.install(monkeypatch)
    async with gateway.build_client() as client:
        with pytest.raises(ApiError, match='api.invalid_response'):
            await client.verify_deployment(gateway.case['model'])
    assert not gateway.completion_requests


@pytest.mark.parametrize(
    'headers', [{'x-should-retry': 'false'}, {'retry-after': '121'}]
)
async def test_interrupted_signature_obeys_no_retry_and_retains_wire_receipt(
    monkeypatch,
    headers,
):
    class Interrupted(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b'{'
            raise httpx.ReadError('interrupted')

    case = INTEROP[1]
    frame = replay(monkeypatch, case)
    gateway = PqGateway(case)
    gateway.install(monkeypatch)
    gateway.signature_statuses = [
        httpx.Response(200, headers=headers, stream=Interrupted())
    ]
    async with gateway.build_client(max_retries=5) as client:
        result = await client.send(
            httpx.Request(
                'POST', BASE_URL + 'chat/completions', content=frame.inner_json_bytes
            )
        )
        response_id = result.json()['id']
        with pytest.raises(ApiError, match='api.completion_signature_unavailable'):
            await client.verify_response(response_id)
        assert gateway.signature_requests == 1
        assert (await client.verify_response(response_id)).id == response_id
        assert gateway.signature_requests == 2
        assert len(gateway.completion_requests) == 1


async def test_pq_model_key_from_snp_evidence(monkeypatch):
    from nearai_inference_sdk import SnpReportVerificationResult

    case = INTEROP[0]
    gateway = PqGateway(case)
    gateway.install(monkeypatch)
    make_report = gateway.model_report
    envelope = bytearray((SHARED_FIXTURES / 'custom-snp.scale').read_bytes())

    def model_report(nonce, model, encryption):
        report = make_report(nonce, model, encryption)
        envelope[-65:-1] = bytes.fromhex(report['report_data'])
        report.pop('intel_quote')
        report.pop('event_log')
        report['dstack_attestation'] = envelope.hex()
        report['info']['tcb_info']['app_compose'] = '{}'
        return report

    monkeypatch.setattr(gateway, 'model_report', model_report)

    def amd(evidence):
        assert evidence.report == bytes([1, 2, 3])
        return SnpReportVerificationResult(
            report_data=bytes(envelope[-65:-1]),
            host_data=bytes.fromhex(
                '6d00cf01d35d97b0f842f5332daa76e58b4ecb353b85be06935ed204db5d9ad6'
            ),
            measurement=bytes([0x42]) * 48,
        )

    options = ModelVerificationOptions(
        verifiers=ModelAttestationVerifiers(cpu=CpuVerifiers(amd=amd))
    )
    async with gateway.build_client(model_verification=options) as client:
        deployment = await client.verify_deployment(case['model'])
        assert deployment.model_key.model_key_id == case['pin']
        assert (
            deployment.models[0].deployment.runtime_measurements.snp_launch_measurement
            == '42' * 48
        )
