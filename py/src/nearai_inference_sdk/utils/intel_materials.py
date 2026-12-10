"""Translate original Intel response bodies and headers for DCAP verification."""

import json
import re
from urllib.parse import unquote

from dcap_qvl import QuoteCollateralV3

from ..types.verification_materials import IntelPcsResponse, IntelTdxCollateral


def _chain(response: IntelPcsResponse, *names: str) -> str:
    for key, value in response.headers.items():
        if key.lower() in names:
            return unquote(value, errors='strict')
    raise ValueError(f'Missing {names[0]}')


def _crl(raw: bytes) -> str:
    if re.fullmatch(rb'(?:[0-9a-fA-F]{2})+', raw.strip()):
        return raw.strip().decode('ascii')
    if raw.startswith(b'\x30'):
        return raw.hex()
    raise ValueError('Invalid CRL encoding')


def _signed_document(body: bytes, field: str) -> tuple[str, str]:
    # Keep the signed JSON exactly as received, including whitespace.
    text = body.decode('utf-8')
    document = json.loads(text)
    if not isinstance(document[field], dict):
        raise TypeError(f'Invalid {field}')
    signature = bytes.fromhex(document['signature']).hex()
    decoder = json.JSONDecoder()
    rest = text.lstrip()[1:].lstrip()
    while rest:
        name, end = decoder.raw_decode(rest)
        rest = rest[end:].lstrip()[1:].lstrip()
        _, end = decoder.raw_decode(rest)
        if name == field:
            return rest[:end], signature
        rest = rest[end:].lstrip()[1:].lstrip()
    raise ValueError(f'Missing {field}')


def decode_intel_collateral(raw: IntelTdxCollateral) -> QuoteCollateralV3:
    tcb, tcb_signature = _signed_document(raw.tcb_info.body, 'tcbInfo')
    qe, qe_signature = _signed_document(raw.qe_identity.body, 'enclaveIdentity')
    material = {
        'tcb_info': tcb,
        'tcb_info_signature': tcb_signature,
        'tcb_info_issuer_chain': _chain(
            raw.tcb_info, 'tcb-info-issuer-chain', 'sgx-tcb-info-issuer-chain'
        ),
        'qe_identity': qe,
        'qe_identity_signature': qe_signature,
        'qe_identity_issuer_chain': _chain(
            raw.qe_identity, 'sgx-enclave-identity-issuer-chain'
        ),
        'pck_crl': _crl(raw.pck_crl.body),
        'pck_crl_issuer_chain': _chain(raw.pck_crl, 'sgx-pck-crl-issuer-chain'),
        'root_ca_crl': _crl(raw.root_ca_crl),
    }
    if pck := raw.pck_certificate:
        material['pck_certificate_chain'] = (
            pck.body.decode().rstrip()
            + '\n'
            + _chain(pck, 'sgx-pck-certificate-issuer-chain')
        )
    return QuoteCollateralV3.from_json(json.dumps(material))
