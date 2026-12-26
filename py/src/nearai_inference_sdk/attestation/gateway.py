"""NEAR AI Cloud Gateway attestation verification."""

from __future__ import annotations

from ..hardware.intel import local_quote_verifier
from ..types.attestation_common import is_pq
from ..types.attestation_gateway import GatewayAttestation
from ..types.collateral import GatewayCollateral
from ..types.verification import (
    GatewayAttestationPolicy,
    GatewayAttestationVerifiers,
    GatewayClientBinding,
    GatewayTlsBinding,
    VerifiedGatewayAttestation,
)
from ..utils.errors import verification_failure
from .bindings import (
    verify_peer_spki_fingerprint,
    verify_report_data_binding,
    verify_report_data_binding_with_tls_fingerprint,
)
from .deployment import check_deployment, legacy_deployment, validate_attestation_policy
from .dstack import verify_dstack_deployment, verify_dstack_quote
from .verifiers import cpu_verifiers, has_hardware_verifiers


async def verify_gateway_attestation(
    attestation: GatewayAttestation,
    client_binding: GatewayClientBinding,
    *,
    policy: GatewayAttestationPolicy | None = None,
    verifiers: GatewayAttestationVerifiers | None = None,
    collateral: GatewayCollateral | None = None,
) -> VerifiedGatewayAttestation:
    """Verify Gateway evidence and its quote-bound TLS identity when present."""

    validate_attestation_policy(policy)
    if verifiers is None:
        verifiers = GatewayAttestationVerifiers()
    if collateral is not None:
        if collateral.cpu is None or has_hardware_verifiers(verifiers):
            raise verification_failure(
                'input.invalid', {'field': 'collateral', 'reason': 'invalid_collateral'}
            )
        intel = local_quote_verifier(collateral.cpu)
    else:
        intel = cpu_verifiers(verifiers).intel
    verified_quote = await verify_dstack_quote(
        attestation=attestation,
        reported_quote_data=attestation.reported_quote_data,
        nonce=client_binding.nonce,
        policy=policy,
        tdx_quote_verifier=intel,
    )
    if is_pq(attestation.signer.signing_algo):
        from .pq_gateway import verify_binding

        tls_binding = verify_binding(
            attestation, client_binding, verified_quote.quote.report_data
        )
    elif attestation.spki_fingerprint is not None:
        peer_spki_fingerprint = client_binding.spki_fingerprint
        if peer_spki_fingerprint is None:
            raise verification_failure('binding.spki_fingerprint_required')
        spki_fingerprint = verify_report_data_binding_with_tls_fingerprint(
            report_data=verified_quote.quote.report_data,
            nonce=client_binding.nonce,
            signer=verified_quote.signer,
            reported_spki_fingerprint=attestation.spki_fingerprint,
        )
        verify_peer_spki_fingerprint(spki_fingerprint, peer_spki_fingerprint)
        tls_binding = GatewayTlsBinding(
            kind='attested', spki_fingerprint=spki_fingerprint
        )
    else:
        verify_report_data_binding(
            report_data=verified_quote.quote.report_data,
            nonce=client_binding.nonce,
            signer=verified_quote.signer,
        )
        tls_binding = GatewayTlsBinding(kind='none')
    deployment = verify_dstack_deployment(
        attestation.app_compose, attestation.event_log, verified_quote.quote
    )
    await check_deployment(deployment, legacy_deployment(verifiers))
    return VerifiedGatewayAttestation(
        boot_measurements=verified_quote.quote.boot_measurements,
        report=attestation,
        signer=verified_quote.signer,
        tcb_status=verified_quote.quote.tcb_status,
        advisory_ids=tuple(verified_quote.quote.advisory_ids),
        deployment=deployment,
        tls_binding=tls_binding,
    )
