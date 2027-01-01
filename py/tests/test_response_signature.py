from __future__ import annotations

import json
from dataclasses import replace
from types import SimpleNamespace

import pytest

from nearai_inference_sdk import (
    AttestationVerifiers,
    CompletionSignature,
    CpuVerifiers,
    GatewayClientBinding,
    ModelAttestationVerifiers,
    SigningIdentity,
    VerificationError,
    verify_gateway_attestation,
    verify_gateway_response,
    verify_model_attestation,
    verify_model_response,
)

from .support.attestation import (
    MODEL_CLIENT_BINDING,
    NONCE,
    TLS_FINGERPRINT,
    create_gateway_attestation,
    create_gateway_tls_quote,
    create_model_attestation,
    create_model_quote,
)
from .support.paths import SHARED_FIXTURES

VECTORS = json.loads((SHARED_FIXTURES / 'response-signatures.json').read_text())
REQUEST_BODY = VECTORS['request'].encode()
RESPONSE_BODY = VECTORS['response'].encode()
PQ_VECTORS = json.loads((SHARED_FIXTURES / 'pq-receipts.json').read_text())


@pytest.fixture(
    params=VECTORS['signatures'],
    ids=lambda v: f'{v["kind"]}/{v["signer"]["signingAlgo"]}',
)
async def signed_response(request):
    vector = request.param
    signer = SigningIdentity(
        signing_algo=vector['signer']['signingAlgo'],
        signing_address=vector['signer']['signingAddress'],
    )
    if vector['kind'] == 'provider_tee':
        quote = create_model_quote(signing_address=signer.signing_address)
        attestation = await verify_model_attestation(
            create_model_attestation(signer=signer),
            MODEL_CLIENT_BINDING,
            verifiers=ModelAttestationVerifiers(
                cpu=CpuVerifiers(intel=lambda _: quote)
            ),
        )
        verify = verify_model_response
    else:
        quote = create_gateway_tls_quote(signing_address=signer.signing_address)
        attestation = await verify_gateway_attestation(
            create_gateway_attestation(
                signer=signer, reported_quote_data=quote.report_data.hex()
            ),
            GatewayClientBinding(nonce=NONCE, spki_fingerprint=TLS_FINGERPRINT),
            verifiers=AttestationVerifiers(cpu=CpuVerifiers(intel=lambda _: quote)),
        )
        verify = verify_gateway_response
    signature = CompletionSignature(
        kind=vector['kind'],
        signed_text=vector['signedText'],
        signature=vector['signature'],
        signer=signer,
    )
    return verify, signature, attestation


async def test_response_verifies_exact_bytes_and_equivalent_signer_hex(signed_response):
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


@pytest.mark.parametrize('variant', VECTORS['signerCases'], ids=lambda v: v['name'])
async def test_response_checks_receipt_and_attestation_signers(
    signed_response, variant
):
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
        ('request-model', 'signature.payload_mismatch'),
        ('response-bytes', 'signature.payload_mismatch'),
        ('signed-text', 'signature.payload_mismatch'),
        ('signature-bytes', 'signature.invalid'),
        ('malformed-hex', 'signature.format_invalid'),
        ('short-signature', 'signature.format_invalid'),
        ('other-kind', 'signature.kind_mismatch'),
    ],
)
async def test_response_rejects_independent_tampering(signed_response, tamper, code):
    verify, signature, attestation = signed_response
    request_body, response_body = REQUEST_BODY, RESPONSE_BODY
    if tamper == 'request-bytes':
        request_body += b' '
    elif tamper == 'request-model':
        request_body = b'{"model":"alias"}'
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
        signature = replace(
            signature,
            kind='gateway' if signature.kind == 'provider_tee' else 'provider_tee',
        )
    with pytest.raises(VerificationError) as raised:
        verify(request_body, response_body, signature, attestation)
    assert raised.value.failure.code == code


@pytest.mark.parametrize(
    ('request_body', 'reason'),
    [(v['request'].encode(), v['reason']) for v in VECTORS['invalidModelRequests']],
)
async def test_model_response_requires_a_canonical_request_model(request_body, reason):
    signer = SigningIdentity(signing_algo='ecdsa', signing_address='11' * 20)
    attestation = await verify_model_attestation(
        create_model_attestation(signer=signer),
        MODEL_CLIENT_BINDING,
        verifiers=ModelAttestationVerifiers(
            cpu=CpuVerifiers(
                intel=lambda _: create_model_quote(
                    signing_address=signer.signing_address
                )
            )
        ),
    )
    signature = CompletionSignature(
        kind='provider_tee', signed_text='', signature='', signer=signer
    )
    with pytest.raises(VerificationError) as raised:
        verify_model_response(request_body, RESPONSE_BODY, signature, attestation)
    assert raised.value.failure.code == 'signature.payload_mismatch'
    assert raised.value.failure.details == {'source': 'request_model', 'reason': reason}


@pytest.mark.parametrize('vector', PQ_VECTORS['cases'], ids=lambda v: v['algorithm'])
@pytest.mark.parametrize('kind', ['gateway', 'provider_tee'])
def test_pq_receipt_accepts_only_its_own_signature(vector, kind):
    receipt = next(r for r in vector['receipts'] if r['kind'] == kind)
    signer = SigningIdentity(
        signing_algo=vector['algorithm'], signing_address=vector['address']
    )
    # Only the fields that receipt verification reads.
    attestation = SimpleNamespace(
        signer=signer,
        model_key_id=vector['modelKeyId'],
        signing_public_key=vector['publicKey'],
        report=SimpleNamespace(
            signer=signer,
            signing_public_key=vector['publicKey'],
            reported_model_name=PQ_VECTORS['model'],
        ),
    )
    if kind == 'gateway':
        verifier = verify_gateway_response
        context = {'response_id': PQ_VECTORS['responseId']}
    else:
        verifier = verify_model_response
        context = {
            'endpoint_path': PQ_VECTORS['path'],
            'request_nonce': bytes.fromhex(PQ_VECTORS['requestNonce']),
        }

    def verify(signature):
        verifier(
            PQ_VECTORS['request'].encode(),
            PQ_VECTORS['response'].encode(),
            CompletionSignature(
                kind=kind,
                signed_text=receipt['signedText'],
                signature=signature,
                signer=signer,
            ),
            attestation,
            **context,
        )

    valid = receipt['signature']
    verify(valid)

    rejected = dict(receipt['rejected'])
    for edit in PQ_VECTORS['edits']:
        head, end = edit['head'], len(valid) - edit['drop']
        rejected[edit['name']] = head + valid[len(head) : end] + edit['tail']
    for other in PQ_VECTORS['cases']:
        for item in other['receipts']:
            if item['signature'] != valid:
                name = f'{other["algorithm"]} {item["kind"]} signature'
                rejected[name] = item['signature']

    for name, signature in rejected.items():
        with pytest.raises(VerificationError) as raised:
            verify(signature)
        assert raised.value.failure.code == 'signature.invalid', name
