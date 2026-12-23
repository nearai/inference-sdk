"""Deterministic evidence used by the public SDK contract tests."""

from __future__ import annotations

from dataclasses import replace

from nearai_inference_sdk import (
    GatewayAttestation,
    ModelAttestation,
    ModelClientBinding,
    SigningIdentity,
    TdxBootMeasurements,
    TdxQuoteVerificationResult,
)
from nearai_inference_sdk.utils.common import sha256, sha384

NONCE = '11' * 32
MODEL_CLIENT_BINDING = ModelClientBinding(nonce=NONCE)
SIGNING_ADDRESS = f'0x{"22" * 20}'
TLS_FINGERPRINT = '33' * 32
BOOT_MEASUREMENTS = TdxBootMeasurements(
    mr_td=b'\x01' * 48,
    rt_mr0=b'\x02' * 48,
    rt_mr1=b'\x03' * 48,
    rt_mr2=b'\x04' * 48,
)
APP_COMPOSE = (
    '{"services":{"model":"example@sha256:'
    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}'
)


def boot_log(*events: tuple[str, str]) -> tuple[list[object], bytes]:
    """Finish boot with system-ready and return the log and expected RTMR3."""
    log: list[object] = []
    rtmr = bytes(48)
    event_type = 0x08000001
    for name, payload in (*events, ('system-ready', '')):
        data = (
            event_type.to_bytes(4, 'little')
            + f':{name}:'.encode()
            + bytes.fromhex(payload.removeprefix('0x'))
        )
        digest = sha384(data)
        rtmr = sha384(rtmr + digest)
        log.append(
            {
                'imr': 3,
                'event_type': event_type,
                'event': name,
                'event_payload': payload,
                'digest': digest.hex(),
            }
        )
    return log, rtmr


def create_gateway_tls_quote(
    *,
    signing_address: str = SIGNING_ADDRESS,
    tls_fingerprint: str = TLS_FINGERPRINT,
    **overrides: object,
) -> TdxQuoteVerificationResult:
    signing_address_bytes = bytes.fromhex(signing_address.removeprefix('0x'))
    report_prefix = sha256(signing_address_bytes + bytes.fromhex(tls_fingerprint))
    quote = TdxQuoteVerificationResult(
        tcb_status='UpToDate',
        advisory_ids=(),
        debug_enabled=False,
        report_data=report_prefix + bytes.fromhex(NONCE),
        mr_config_id=b'\x01' + sha256(APP_COMPOSE.encode()) + bytes(15),
        rt_mr3=boot_log()[1],
    )
    return replace(quote, **overrides)


def create_model_quote(
    *,
    signing_address: str = SIGNING_ADDRESS,
    **overrides: object,
) -> TdxQuoteVerificationResult:
    signing_address_bytes = bytes.fromhex(signing_address.removeprefix('0x'))
    report_prefix = signing_address_bytes.ljust(32, b'\x00')
    quote = TdxQuoteVerificationResult(
        tcb_status='UpToDate',
        advisory_ids=(),
        debug_enabled=False,
        report_data=report_prefix + bytes.fromhex(NONCE),
        mr_config_id=b'\x01' + sha256(APP_COMPOSE.encode()) + bytes(15),
        rt_mr3=boot_log()[1],
    )
    return replace(quote, **overrides)


def create_model_attestation(**overrides: object) -> ModelAttestation:
    attestation = ModelAttestation(
        nonce=NONCE,
        signer=SigningIdentity(signing_algo='ecdsa', signing_address=SIGNING_ADDRESS),
        intel_quote='aa',
        event_log=boot_log()[0],
        app_compose=APP_COMPOSE,
    )
    return replace(attestation, **overrides)


def create_gateway_attestation(**overrides: object) -> GatewayAttestation:
    quote = create_gateway_tls_quote()
    attestation = GatewayAttestation(
        nonce=NONCE,
        signer=SigningIdentity(signing_algo='ecdsa', signing_address=SIGNING_ADDRESS),
        intel_quote='aa',
        event_log=boot_log()[0],
        app_compose=APP_COMPOSE,
        spki_fingerprint=TLS_FINGERPRINT,
        reported_quote_data=quote.report_data.hex(),
    )
    return replace(attestation, **overrides)


def cloud_attestation(nonce: str, **overrides: object) -> dict[str, object]:
    return {
        'request_nonce': nonce,
        'signing_algo': 'ecdsa',
        'signing_address': SIGNING_ADDRESS,
        'intel_quote': 'aa',
        'event_log': [],
        'info': {'tcb_info': {'app_compose': '{}'}},
        'tls_cert_fingerprint': '33' * 32,
        **overrides,
    }
