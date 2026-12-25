"""Verify ML-DSA signatures over Gateway and encrypted model receipts."""

import json
from hashlib import sha256, sha512

from cryptography.exceptions import InvalidSignature

from ..inference.e2ee_v4 import E2EE_V4_SUPPORTED_ENDPOINTS
from ..types.attestation_gateway import GatewayAttestation
from ..types.chat import CompletionSignature
from ..types.verification import VerifiedModelAttestation
from ..utils.errors import verification_failure
from ..utils.json import parse_json
from ..utils.pq import signing_key


def _model_receipt_text(
    algorithm, address, pin, request_id, path, model, stream, body, response_hash
):
    return json.dumps(
        [
            'nearai-e2ee-receipt-v1',
            algorithm,
            address,
            pin[2:],
            request_id.hex(),
            path,
            model,
            stream,
            'success',
            sha512(body).hexdigest(),
            response_hash,
        ],
        separators=(',', ':'),
        ensure_ascii=False,
    )


def verify_model_receipt(
    request_body: bytes,
    response_body: bytes,
    signature: CompletionSignature,
    attestation: VerifiedModelAttestation,
    *,
    endpoint_path: str | None = None,
    request_nonce: bytes | None = None,
) -> None:
    """Verify a provider TEE signature over exact request and response bytes."""

    signer = attestation.signer
    try:
        envelope = parse_json(request_body)
    except ValueError as exc:
        raise verification_failure(
            'signature.payload_mismatch',
            {'source': 'request_model', 'reason': 'invalid_json'},
        ) from exc
    if (
        endpoint_path not in E2EE_V4_SUPPORTED_ENDPOINTS
        or endpoint_path == '/v1/completions'
        or not isinstance(request_nonce, bytes)
        or len(request_nonce) != 16
        or not attestation.model_key_id
        or not attestation.signing_public_key
        or not isinstance(envelope, dict)
        or not isinstance(envelope.get('encrypted_request'), str)
        or not isinstance(envelope.get('model'), str)
        or envelope['model'] != attestation.report.reported_model_name
        or not isinstance(envelope.get('stream', False), bool)
    ):
        raise verification_failure(
            'signature.payload_mismatch',
            {'source': 'signed_payload', 'reason': 'text_mismatch'},
        )
    text = _model_receipt_text(
        signer.signing_algo,
        signer.signing_address,
        attestation.model_key_id,
        request_nonce,
        endpoint_path,
        envelope['model'],
        envelope.get('stream', False),
        request_body,
        sha512(response_body).hexdigest(),
    )
    _verify(signer, attestation.signing_public_key, signature, text)


def verify_gateway_receipt(
    report: GatewayAttestation,
    response_id: str | None,
    request: bytes,
    response: bytes,
    signature: CompletionSignature,
) -> None:
    if not response_id or not response_id.strip():
        raise verification_failure(
            'input.invalid', {'field': 'response_id', 'reason': 'required'}
        )
    text = json.dumps(
        [
            'nearai-gateway-receipt-v1',
            report.signer.signing_algo,
            report.signer.signing_address,
            response_id,
            sha256(request).hexdigest(),
            sha256(response).hexdigest(),
        ],
        separators=(',', ':'),
        ensure_ascii=False,
    )
    _verify(report.signer, report.signing_public_key, signature, text)


def _verify(signer, public_key, signature, text):
    if signature.signer != signer:
        raise verification_failure('signature.signer_mismatch')
    if signature.signed_text != text:
        raise verification_failure(
            'signature.payload_mismatch',
            {'source': 'signed_payload', 'reason': 'text_mismatch'},
        )
    key = signing_key(signer, public_key)
    try:
        key.verify(bytes.fromhex(signature.signature), text.encode())
    except (InvalidSignature, ValueError) as exc:
        raise verification_failure(
            'signature.invalid', {'signingAlgo': signer.signing_algo}
        ) from exc
