from __future__ import annotations

import hashlib
import json
from dataclasses import replace

import pytest
from eth_account import Account
from eth_account.messages import encode_defunct

from nearai_inference_sdk import (
    CompletionSignature,
    GatewayTlsBinding,
    MeasuredDeployment,
    RuntimeMeasurements,
    SigningIdentity,
    VerificationError,
    VerifiedGatewayAttestation,
    VerifiedModelAttestation,
    verify_gateway_response,
    verify_model_response,
)

from .support.attestation import create_gateway_attestation, create_model_attestation
from .support.paths import SHARED_FIXTURES

VECTORS = json.loads((SHARED_FIXTURES / 'response-signatures.json').read_text())
REQUEST_BODY = VECTORS['request'].encode()
RESPONSE_BODY = VECTORS['response'].encode()


def _attestation(kind, signer):
    # Signature verification takes a previously attested signing identity.
    common = {
        'signer': signer,
        'tcb_status': 'UpToDate',
        'advisory_ids': (),
        'deployment': MeasuredDeployment(
            app_compose='{}', runtime_measurements=RuntimeMeasurements()
        ),
    }
    if kind == 'provider_tee':
        return VerifiedModelAttestation(
            report=create_model_attestation(signer=signer),
            gpu_evidence='not_provided',
            **common,
        )
    return VerifiedGatewayAttestation(
        report=create_gateway_attestation(signer=signer),
        tls_binding=GatewayTlsBinding(kind='none'),
        **common,
    )


@pytest.fixture(
    params=VECTORS['signatures'],
    ids=lambda v: f'{v["kind"]}/{v["signer"]["signingAlgo"]}',
)
def signed_response(request):
    vector = request.param
    signer = SigningIdentity(
        signing_algo=vector['signer']['signingAlgo'],
        signing_address=vector['signer']['signingAddress'],
    )
    verify = (
        verify_model_response
        if vector['kind'] == 'provider_tee'
        else verify_gateway_response
    )
    signature = CompletionSignature(
        kind=vector['kind'],
        signed_text=vector['signedText'],
        signature=vector['signature'],
        signer=signer,
    )
    return verify, signature, _attestation(signature.kind, signer)


def test_response_verifies_exact_bytes_and_equivalent_signer_hex(signed_response):
    verify, signature, attestation = signed_response
    verify(REQUEST_BODY, RESPONSE_BODY, signature, attestation)
    normalized = replace(
        signature,
        signature='0X' + signature.signature.upper(),
        signer=replace(
            signature.signer,
            signing_address='0X'
            + signature.signer.signing_address.removeprefix('0x').upper(),
        ),
    )
    verify(REQUEST_BODY, RESPONSE_BODY, normalized, attestation)

    if signature.signer.signing_algo == 'ecdsa':
        raw = bytearray.fromhex(signature.signature)
        original = raw[64]
        for variant in VECTORS['ecdsaRecoveryBytes']:
            raw[64] = variant['value']
            altered = replace(signature, signature=raw.hex())
            if variant['equivalentTo'] == original:
                verify(REQUEST_BODY, RESPONSE_BODY, altered, attestation)
            else:
                with pytest.raises(VerificationError) as raised:
                    verify(REQUEST_BODY, RESPONSE_BODY, altered, attestation)
                assert raised.value.failure.code == 'signature.invalid'

    if signature.kind == 'provider_tee':
        for case in VECTORS['modelRequestBytes']:
            with pytest.raises(VerificationError) as raised:
                verify(
                    bytes.fromhex(case['hex']), RESPONSE_BODY, signature, attestation
                )
            assert raised.value.failure.code == 'signature.payload_mismatch'
            assert raised.value.failure.details == {
                'source': case['source'],
                'reason': case['reason'],
            }, case['name']


@pytest.mark.parametrize('variant', VECTORS['signerCases'], ids=lambda v: v['name'])
def test_response_checks_receipt_and_attestation_signers(signed_response, variant):
    verify, signature, attestation = signed_response
    changed = variant[signature.signer.signing_algo]
    signer = SigningIdentity(
        signing_algo=changed['signingAlgo'], signing_address=changed['signingAddress']
    )
    if variant['target'] == 'receipt':
        signature = replace(signature, signer=signer)
    else:
        assert variant['target'] == 'attestation'
        attestation = replace(attestation, signer=signer)
    with pytest.raises(VerificationError) as raised:
        verify(REQUEST_BODY, RESPONSE_BODY, signature, attestation)
    assert raised.value.failure.code == variant['code']


@pytest.mark.parametrize(
    ('tamper', 'code'),
    [
        ('request-bytes', 'signature.payload_mismatch'),
        ('response-bytes', 'signature.payload_mismatch'),
        ('signed-text', 'signature.payload_mismatch'),
        ('signature-bytes', 'signature.invalid'),
        ('malformed-hex', 'signature.format_invalid'),
        ('short-signature', 'signature.format_invalid'),
        ('other-kind', 'signature.kind_mismatch'),
    ],
)
def test_response_rejects_independent_tampering(signed_response, tamper, code):
    verify, signature, attestation = signed_response
    request_body, response_body = REQUEST_BODY, RESPONSE_BODY
    if tamper == 'request-bytes':
        request_body += b' '
    elif tamper == 'response-bytes':
        response_body += b' '
    elif tamper == 'signed-text':
        signature = replace(signature, signed_text=signature.signed_text + 'x')
    elif tamper == 'signature-bytes':
        mutated = bytearray.fromhex(signature.signature)
        mutated[0] ^= 1
        signature = replace(signature, signature=mutated.hex())
    elif tamper in ('malformed-hex', 'short-signature'):
        signature = replace(
            signature, signature='gg' if tamper == 'malformed-hex' else '00'
        )
    else:
        request_body = b''  # Kind mismatch takes precedence over malformed JSON.
        signature = replace(
            signature,
            kind='gateway' if signature.kind == 'provider_tee' else 'provider_tee',
        )
    with pytest.raises(VerificationError) as raised:
        verify(request_body, response_body, signature, attestation)
    assert raised.value.failure.code == code
    if tamper == 'other-kind':
        assert raised.value.failure.details == {
            'expected': signed_response[1].kind,
            'actual': signature.kind,
        }


def test_model_signature_rejects_a_different_signed_model():
    key = Account.from_key(bytes([7]) * 32)
    signer = SigningIdentity(signing_algo='ecdsa', signing_address=key.address)
    attestation = _attestation('provider_tee', signer)
    request = b'{"model":"alias"}'
    text = (
        f'canonical-model:{hashlib.sha256(request).hexdigest()}:'
        f'{hashlib.sha256(RESPONSE_BODY).hexdigest()}'
    )
    signature = CompletionSignature(
        kind='provider_tee',
        signed_text=text,
        signature=key.sign_message(encode_defunct(text=text)).signature.hex(),
        signer=signer,
    )
    with pytest.raises(VerificationError) as raised:
        verify_model_response(request, RESPONSE_BODY, signature, attestation)
    assert raised.value.failure.code == 'signature.payload_mismatch'
    assert raised.value.failure.details == {
        'source': 'signed_payload',
        'reason': 'text_mismatch',
    }


@pytest.mark.parametrize(
    ('request_body', 'reason'),
    [(v['request'].encode(), v['reason']) for v in VECTORS['invalidModelRequests']],
)
def test_model_response_requires_a_canonical_request_model(request_body, reason):
    signer = SigningIdentity(signing_algo='ecdsa', signing_address='11' * 20)
    attestation = _attestation('provider_tee', signer)
    signature = CompletionSignature(
        kind='provider_tee', signed_text='', signature='', signer=signer
    )
    with pytest.raises(VerificationError) as raised:
        verify_model_response(request_body, RESPONSE_BODY, signature, attestation)
    assert raised.value.failure.code == 'signature.payload_mismatch'
    assert raised.value.failure.details == {'source': 'request_model', 'reason': reason}
