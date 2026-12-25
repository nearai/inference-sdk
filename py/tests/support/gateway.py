"""Signed in-process Gateway and Chat response fixtures."""

from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import replace

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from eth_account import Account
from eth_account.messages import encode_defunct
from nacl.signing import SigningKey

from nearai_inference_sdk import (
    CpuVerifiers,
    GatewayAttestationVerifiers,
    GatewayVerificationOptions,
    InferenceClient,
    ModelAttestationVerifiers,
    ModelKey,
    ModelVerificationOptions,
    VerifyDeploymentOptions,
)
from nearai_inference_sdk.cloud_api import connection as cloud_api
from nearai_inference_sdk.encryption.classical import (
    EcdsaE2eeClientKeyPair,
    Ed25519E2eeClientKeyPair,
    build_e2ee_request_aad,
    decrypt_e2ee_text,
    e2ee_field_aad,
    encrypt_e2ee_text,
)
from nearai_inference_sdk.transport.verification import FetchResponse

from .attestation import APP_COMPOSE, TLS_FINGERPRINT, boot_log, create_model_quote

BASE_URL = 'https://gateway.test/v1/'
MODEL = 'test-model'
MESSAGES = [{'role': 'user', 'content': 'Hello'}]


class ChunkStream(httpx.AsyncByteStream):
    def __init__(self, chunks: list[bytes], tail_gate: asyncio.Event | None = None):
        self.chunks = chunks
        self.tail_gate = tail_gate

    async def __aiter__(self):
        for index, chunk in enumerate(self.chunks):
            if self.tail_gate is not None and index == len(self.chunks) - 1:
                await self.tail_gate.wait()
            yield chunk


class GatewayTransport(httpx.MockTransport):
    is_closed = False

    async def aclose(self):
        self.is_closed = True


class Gateway:
    """Real message crypto; only the hardware quote verifier is substituted."""

    def __init__(
        self,
        signing_algo: str = 'ed25519',
        kind: str = 'provider_tee',
        *,
        seed: bytes = bytes([7]) * 32,
    ):
        self.signing_algo = signing_algo
        self.kind = kind
        self.gateway_requests = 0
        self.model_requests: list[str] = []
        self.completion_requests: list[httpx.Request] = []
        self.signature_requests = 0
        self.plaintexts: list[str] = []
        self.headers: list[httpx.Headers] = []
        self.attestation_headers: list[httpx.Headers] = []
        self.pins: list[str | None] = []
        self.transports: list[GatewayTransport] = []
        self.peer_spki_fingerprint: str | None = TLS_FINGERPRINT
        self.quotes = {}
        self.signatures = {}
        self.metadata = {'providerType': 'vllm', 'attestationSupported': True}
        self.model_report_count = 1
        self.bad_quote = False
        self.tail_gate: asyncio.Event | None = None
        self.chat_body: bytes | None = None
        self.seed = seed
        if signing_algo == 'ed25519':
            self.key = SigningKey(self.seed)
            self.public_key = bytes(self.key.verify_key).hex()
            self.address = self.public_key
            self.encryption_key = Ed25519E2eeClientKeyPair(
                public_key=self.public_key,
                x25519_secret_key=bytes(self.key.to_curve25519_private_key()),
            )
        else:
            private_key = ec.derive_private_key(
                int.from_bytes(self.seed), ec.SECP256K1()
            )
            self.key = Account.from_key(self.seed)
            self.public_key = (
                private_key.public_key()
                .public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)[1:]
                .hex()
            )
            self.address = self.key.address
            self.encryption_key = EcdsaE2eeClientKeyPair(
                public_key=self.public_key, private_key=private_key
            )

    def bind_gateway_key(self, report, algorithm: str, public: bytes):
        tls = report.get('tls_cert_fingerprint')
        digest = hashlib.sha512(
            b'nearai-gateway-key-v1\0'
            + algorithm.encode()
            + b'\0'
            + public
            + (b'\x01' + bytes.fromhex(tls) if tls else b'\0')
            + bytes.fromhex(report['request_nonce'])
        ).digest()
        quote = report['intel_quote']
        self.quotes[quote] = replace(self.quotes[quote], report_data=digest)
        report.update(
            signing_algo=algorithm,
            signing_public_key=public.hex(),
            signing_address=hashlib.sha512(public).hexdigest(),
            report_data=digest.hex(),
        )

    def attestation(self, nonce: str):
        quote_id = f'{len(self.quotes) + 1:02x}'
        quote = create_model_quote(signing_address=self.address)
        quote = replace(
            quote,
            report_data=quote.report_data[:32] + bytes.fromhex(nonce),
            debug_enabled=self.bad_quote,
        )
        self.quotes[quote_id] = quote
        return {
            'request_nonce': nonce,
            'signing_algo': self.signing_algo,
            'signing_address': self.address,
            'signing_public_key': self.public_key,
            'intel_quote': quote_id,
            'report_data': quote.report_data.hex(),
            'event_log': boot_log()[0],
            'info': {'tcb_info': {'app_compose': APP_COMPOSE}},
        }

    async def handle(self, request: httpx.Request) -> httpx.Response:
        if (
            request.url.path == '/v1/attestation/report'
            and 'model' not in request.url.params
        ):
            self.attestation_headers.append(request.headers)
            assert all(
                name not in request.headers
                for name in ('authorization', 'api-key', 'x-api-key')
            )
        else:
            self.headers.append(request.headers)
        if request.url.path.startswith('/v1/model/'):
            return httpx.Response(200, json={'metadata': self.metadata})
        if request.url.path == '/v1/attestation/report':
            await asyncio.sleep(
                0
            )  # Concurrent callers share the same pending preflight.
            nonce = request.url.params['nonce']
            if 'model' in request.url.params:
                self.model_requests.append(request.url.params['model'])
                attestations = [
                    self.attestation(nonce) for _ in range(self.model_report_count)
                ]
                return httpx.Response(200, json={'model_attestations': attestations})
            self.gateway_requests += 1
            report = self.attestation(nonce)
            if request.url.params['include_tls_fingerprint'] == 'true':
                signer = bytes.fromhex(self.address.removeprefix('0x'))
                prefix = hashlib.sha256(
                    signer + bytes.fromhex(TLS_FINGERPRINT)
                ).digest()
                quote = replace(
                    self.quotes[report['intel_quote']],
                    report_data=prefix + bytes.fromhex(nonce),
                )
                self.quotes[report['intel_quote']] = quote
                report['report_data'] = quote.report_data.hex()
                report['tls_cert_fingerprint'] = TLS_FINGERPRINT
            return httpx.Response(200, json={'gateway_attestation': report})

        if request.url.path.startswith('/v1/signature/'):
            self.signature_requests += 1
            return httpx.Response(
                200,
                json=self.signatures[request.url.path.removeprefix('/v1/signature/')],
            )

        assert request.url.path == '/v1/chat/completions'
        self.completion_requests.append(request)
        body = json.loads(request.content)
        client_key = request.headers.get('x-client-pub-key')
        content = body['messages'][0]['content']
        response_content = 'Hello back'
        if client_key:
            reply_key = ModelKey(signing_algo=self.signing_algo, public_key=client_key)
            aad = e2ee_field_aad(
                build_e2ee_request_aad(reply_key), 'messages[].content'
            )
            content = decrypt_e2ee_text(content, self.encryption_key, 'content', aad)
            response_content = encrypt_e2ee_text(response_content, reply_key)
        self.plaintexts.append(content)

        streaming = body.get('stream', False)
        content_type = 'text/event-stream' if streaming else 'application/json'
        if self.chat_body is not None:
            return self.signed_chat_response(
                request, 'chat-1', [self.chat_body], content_type
            )

        completion_id = f'chatcmpl-{len(self.completion_requests)}'
        choice = {'index': 0, 'finish_reason': 'stop'}
        if streaming:
            choice['delta'] = {'content': response_content}
        else:
            choice['message'] = {'role': 'assistant', 'content': response_content}
        text = json.dumps(
            {
                'id': completion_id,
                'created': 0,
                'model': body['model'],
                'object': 'chat.completion.chunk' if streaming else 'chat.completion',
                'choices': [choice],
            }
        )
        if streaming:
            # Multiline CRLF events exercise both decryption and receipt capture.
            first, rest = text.split(',', 1)
            chunks = [
                f'data: {first},\r\ndata: {rest}\r\n\r\n'.encode(),
                b'data: [DONE]\r\n\r\n',
            ]
            if self.tail_gate is not None:
                chunks.append(b': signed trailing bytes\r\n\r\n')
        else:
            chunks = [text.encode()]
        return self.signed_chat_response(request, completion_id, chunks, content_type)

    def sign(self, text: str) -> str:
        if self.signing_algo == 'ed25519':
            return self.key.sign(text.encode()).signature.hex()
        return self.key.sign_message(encode_defunct(text=text)).signature.hex()

    def signed_chat_response(
        self,
        request: httpx.Request,
        completion_id: str,
        chunks: list[bytes],
        content_type: str,
    ) -> httpx.Response:
        response_bytes = b''.join(chunks)
        signed_text = ':'.join(
            (
                hashlib.sha256(request.content).hexdigest(),
                hashlib.sha256(response_bytes).hexdigest(),
            )
        )
        if self.kind == 'provider_tee':
            signed_text = f'{json.loads(request.content)["model"]}:{signed_text}'
        self.signatures[completion_id] = {
            'text': signed_text,
            'signature': self.sign(signed_text),
            'signing_algo': self.signing_algo,
            'signing_address': self.address,
            'signature_kind': self.kind,
        }
        return httpx.Response(
            200,
            stream=ChunkStream(chunks, self.tail_gate),
            headers={'content-type': content_type},
        )

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        async def fetch(url, *, headers=None, **kwargs):
            response = await self.handle(httpx.Request('GET', url, headers=headers))
            return FetchResponse(
                status=response.status_code,
                body=response.content,
                headers=response.headers,
                peer_spki_fingerprint=self.peer_spki_fingerprint
                if kwargs.get('_capture_peer_spki')
                else None,
            )

        monkeypatch.setattr(cloud_api, 'default_fetch', fetch)

        def create_transport(fingerprint):
            self.pins.append(fingerprint)
            transport = GatewayTransport(self.handle)
            self.transports.append(transport)
            return transport

        monkeypatch.setattr(
            'nearai_inference_sdk.transport.pinned_tls.pinned_transport',
            create_transport,
        )
        monkeypatch.setattr(
            'nearai_inference_sdk.transport.pinned_tls.open_gateway',
            lambda pin: httpx.AsyncClient(transport=create_transport(pin)),
        )

    def install_direct(self, monkeypatch: pytest.MonkeyPatch) -> GatewayTransport:
        """Intercept HTTPX's default transport separately from verified connections."""
        transport = GatewayTransport(self.handle)
        monkeypatch.setattr(
            httpx.AsyncHTTPTransport,
            'handle_async_request',
            transport.handle_async_request,
        )
        monkeypatch.setattr(httpx.AsyncHTTPTransport, 'aclose', transport.aclose)
        return transport

    def deployment_options(self, **options) -> VerifyDeploymentOptions:
        cpu = CpuVerifiers(intel=self.quotes.__getitem__)
        return VerifyDeploymentOptions(
            base_url=BASE_URL,
            signing_algo=self.signing_algo,
            gateway_verification=GatewayVerificationOptions(
                verifiers=GatewayAttestationVerifiers(cpu=cpu)
            ),
            model_verification=ModelVerificationOptions(
                verifiers=ModelAttestationVerifiers(cpu=cpu)
            ),
            **options,
        )

    def client(self, api_key: str | None = 'test-key', **options) -> InferenceClient:
        options.setdefault('e2ee_version', 3)
        return self.build_client(api_key, **options)

    def build_client(
        self, api_key: str | None = 'test-key', **options
    ) -> InferenceClient:
        options.setdefault('e2ee', True)
        options.setdefault('signing_algo', self.signing_algo)
        options.setdefault(
            'model_verification',
            ModelVerificationOptions(
                verifiers=ModelAttestationVerifiers(
                    cpu=CpuVerifiers(intel=self.quotes.__getitem__)
                ),
            ),
        )
        options.setdefault(
            'gateway_verification',
            GatewayVerificationOptions(
                include_spki_fingerprint=False,
                verifiers=GatewayAttestationVerifiers(
                    cpu=CpuVerifiers(intel=self.quotes.__getitem__)
                ),
            ),
        )
        return InferenceClient(
            api_key,
            base_url=BASE_URL,
            **options,
        )
