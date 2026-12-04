import json
from pathlib import Path

import pytest

from nearai_inference_sdk.core.attestation_model import (
    verify_ephemeral_model_report_data,
)
from nearai_inference_sdk.utils.errors import VerificationError


def test_ephemeral_model_key_binds_model_signer_and_nonce() -> None:
    source = (
        Path(__file__).resolve().parents[2] / 'test-fixtures/ephemeral-model-key.json'
    )
    fixture = json.loads(source.read_text())
    nonce, signer, model = (fixture[field] for field in ('nonce', 'signer', 'model'))
    report = bytes.fromhex(fixture['report_data'])
    verify_ephemeral_model_report_data(report, nonce, signer, model)

    kms_binding = bytes.fromhex(signer + nonce)
    for evidence, expected_nonce, key, requested_model in (
        (report, nonce, signer, 'different-model'),
        (report, nonce, '11' * 32, model),
        (report, '11' * 32, signer, model),
        (kms_binding, nonce, signer, model),
    ):
        with pytest.raises(VerificationError):
            verify_ephemeral_model_report_data(
                evidence, expected_nonce, key, requested_model
            )

    key = fixture['ecdsa_public_key']
    report = bytes.fromhex(fixture['ecdsa_report_data'])
    verify_ephemeral_model_report_data(report, nonce, key, model, 'ecdsa')
    with pytest.raises(VerificationError):
        verify_ephemeral_model_report_data(report, nonce, '11' * 64, model, 'ecdsa')
    with pytest.raises(VerificationError):
        verify_ephemeral_model_report_data(report, nonce, signer, model, 'ed25519')
