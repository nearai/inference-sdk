import hashlib
import json
from pathlib import Path

import pytest

from nearai_inference_sdk.core.attestation_common import verify_report_data_binding
from nearai_inference_sdk.types.attestation_common import SigningIdentity
from nearai_inference_sdk.utils.errors import VerificationError


@pytest.mark.parametrize('algo', ['ed25519', 'ecdsa'])
def test_ephemeral_report_uses_kms_identity_layout(algo) -> None:
    source = (
        Path(__file__).resolve().parents[2] / 'test-fixtures/ephemeral-model-key.json'
    )
    fixture = json.loads(source.read_text())
    identity = fixture['signer' if algo == 'ed25519' else 'ecdsa_signer']
    report = bytes.fromhex(
        fixture['report_data' if algo == 'ed25519' else 'ecdsa_report_data']
    )
    signer = SigningIdentity(signing_algo=algo, signing_address=identity)
    nonce = fixture['nonce']

    verify_report_data_binding(report_data=report, nonce=nonce, signer=signer)

    altered = report[:31] + bytes([report[31] ^ 1]) + report[32:]
    for data, challenge in [(report, '11' * 32), (altered, nonce)]:
        with pytest.raises(VerificationError):
            verify_report_data_binding(report_data=data, nonce=challenge, signer=signer)


@pytest.mark.parametrize('selected_index', [0, 1])
@pytest.mark.parametrize('signing_algo', ['ed25519', 'ecdsa'])
@pytest.mark.parametrize('ephemeral', [False, True])
async def test_session_selects_once_and_binds_receipts(
    monkeypatch, selected_index, signing_algo, ephemeral
):
    from unittest.mock import Mock

    import httpx
    from eth_account.messages import encode_defunct

    from nearai_inference_sdk.core import inference_client
    from nearai_inference_sdk.types.attestation_common import SigningIdentity
    from nearai_inference_sdk.types.chat import CompletionSignature

    from .support.gateway import MODEL, Gateway

    gateways = [Gateway(signing_algo, seed=bytes([seed]) * 32) for seed in (7, 8)]
    gateway = gateways[0]
    gateways[1].quotes = gateway.quotes
    original_handle = gateway.handle

    async def handle(request):
        if (
            request.url.path == '/v1/attestation/report'
            and 'model' in request.url.params
        ):
            nonce = request.url.params['nonce']
            reports = [g.attestation(nonce) for g in gateways]
            if ephemeral:
                for report in reports:
                    report.update(key_mode='ephemeral', model_name=MODEL)
            return httpx.Response(200, json={'model_attestations': reports})
        return await original_handle(request)

    monkeypatch.setattr(gateway, 'handle', handle)
    gateway.install(monkeypatch)
    choose = Mock(side_effect=lambda reports: reports[selected_index])
    monkeypatch.setattr(inference_client.random, 'choice', choose)

    async with gateway.client(
        e2ee_version=4, model_key_mode='ephemeral' if ephemeral else None
    ) as client:
        session = await client._start_verification(MODEL)
        chosen = selected_index if ephemeral else 0
        assert session.model_key.public_key == gateways[chosen].public_key
        assert await client._start_verification(MODEL) is session
        assert choose.call_count == int(ephemeral)
        if ephemeral:
            assert len(choose.call_args.args[0]) == 2
            choose.side_effect = lambda reports: reports[1 - selected_index]
            refreshed = await client._start_verification(MODEL, force_refresh=True)
            assert (
                refreshed.model_key.public_key
                == gateways[1 - selected_index].public_key
            )
            assert choose.call_count == 2
            assert session.model_key.public_key == gateways[chosen].public_key

        request, response = f'{{"model":"{MODEL}"}}'.encode(), b'{"id":"receipt"}'
        text = f'{MODEL}:{hashlib.sha256(request).hexdigest()}:{hashlib.sha256(response).hexdigest()}'
        for index, signer in enumerate(gateways):
            signature = CompletionSignature(
                kind='provider_tee',
                signer=SigningIdentity(
                    signing_algo=signing_algo, signing_address=signer.address
                ),
                signed_text=text,
                signature=(
                    signer.key.sign(text.encode()).signature.hex()
                    if signing_algo == 'ed25519'
                    else signer.key.sign_message(
                        encode_defunct(text=text)
                    ).signature.hex()
                ),
            )
            if index == chosen:
                receipt = session.verify_response(
                    'receipt', request, response, signature
                )
                assert receipt.attestations == (
                    session.attestation_result.models[chosen],
                )
            else:
                with pytest.raises(VerificationError) as error:
                    session.verify_response('receipt', request, response, signature)
                assert error.value.failure.code == 'signature.signer_mismatch'
