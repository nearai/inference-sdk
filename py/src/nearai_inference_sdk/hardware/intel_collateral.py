"""Translate original Intel response bodies and headers for DCAP verification."""

import json
import re
from struct import unpack_from
from urllib.parse import unquote

from dcap_qvl import Quote, QuoteCollateralV3

from ..types.collateral import IntelPcsResponse, IntelTdxCollateral


def _chain(response: IntelPcsResponse, *names: str) -> str:
    for key, value in response.headers.items():
        if key.lower() in names:
            return (
                unquote(value, errors='strict')
                .replace('-----BEGIN+CERTIFICATE-----', '-----BEGIN CERTIFICATE-----')
                .replace('-----END+CERTIFICATE-----', '-----END CERTIFICATE-----')
            )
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


def encrypted_ppid(quote: bytes, parsed: Quote) -> tuple[bytes, bytes, bytes, bytes]:
    # The Python DCAP binding validates the quote but does not expose its PPID fields.
    if not parsed.is_tdx() or parsed.header.version not in (4, 5):
        raise ValueError('Expected a TDX quote')
    # Quote header and TD report, followed by the v4 signature data.
    signed = (
        48 + 584 if parsed.header.version == 4 else 54 + unpack_from('<I', quote, 50)[0]
    )
    # Skip signature, attestation key, outer cert header, QE report and QE signature.
    auth = signed + 4 + 64 + 64 + 6 + 384 + 64
    cert = auth + 2 + unpack_from('<H', quote, auth)[0]
    kind, size = unpack_from('<HI', quote, cert)
    if (kind, size) not in ((2, 276), (3, 404)):
        raise ValueError('Expected an encrypted PPID')
    # CPU SVN (16), little-endian PCE SVN (2), PCE ID (2).
    payload = quote[cert + 6 : cert + 6 + size]
    if len(payload) != size:
        raise ValueError('Truncated encrypted PPID')
    return payload[:-20], payload[-20:-4], payload[-4:-2], payload[-2:]


def check_pck_tcb(quote: bytes, parsed: Quote, pck: IntelPcsResponse) -> None:
    level = next(
        (value for name, value in pck.headers.items() if name.lower() == 'sgx-tcbm'),
        None,
    )
    if level is None:
        return
    _, cpu_svn, pce_svn, _ = encrypted_ppid(quote, parsed)
    if (
        not re.fullmatch('[0-9a-fA-F]{36}', level)
        or bytes.fromhex(level) != cpu_svn + pce_svn
    ):
        raise ValueError('SGX-TCBm does not match the quote')


def decode_intel_collateral(
    raw: IntelTdxCollateral, quote: bytes, parsed: Quote
) -> QuoteCollateralV3:
    tcb, tcb_signature = _signed_document(raw.tcb_info.body, 'tcbInfo')
    qe, qe_signature = _signed_document(raw.qe_identity.body, 'enclaveIdentity')
    collateral = {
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
    if (pck := raw.pck_certificate) is not None:
        check_pck_tcb(quote, parsed, pck)
        collateral['pck_certificate_chain'] = (
            pck.body.decode().rstrip()
            + '\n'
            + _chain(pck, 'sgx-pck-certificate-issuer-chain')
        )
    return QuoteCollateralV3.from_json(json.dumps(collateral))
