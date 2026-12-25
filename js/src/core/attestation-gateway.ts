import type {
  VerifiedGatewayAttestation,
  VerifyGatewayAttestationParams,
} from '../types/verification';
import { getIntelCpuVerifier, localQuoteVerifier } from '../utils/intel';
import { inputError, VerificationError } from '../utils/errors';
import {
  verifyPeerSpkiFingerprint,
  verifyReportDataBinding,
  verifyReportDataBindingWithTlsFingerprint,
} from './attestation-common';
import { runDeploymentVerifier } from './deployment-verifier';
import {
  verifyDstackDeployment,
  verifyDstackQuote,
} from './dstack-attestation';
import { verifyGatewayBinding } from './pq-gateway';

/** Verify Gateway evidence using the report-data layout returned by Cloud API. */
export async function verifyGatewayAttestation({
  attestation,
  clientBinding,
  policy,
  verifiers,
  collateral,
}: VerifyGatewayAttestationParams): Promise<VerifiedGatewayAttestation> {
  const intel = getIntelCpuVerifier(verifiers);
  if (
    collateral !== undefined &&
    (!collateral?.cpu || intel || verifiers?.cpu?.amd)
  ) {
    throw inputError({ field: 'collateral', reason: 'invalid_collateral' });
  }
  const verifiedQuote = await verifyDstackQuote({
    attestation,
    nonce: clientBinding.nonce,
    policy,
    tdxQuoteVerifier: collateral ? localQuoteVerifier(collateral.cpu) : intel,
    reportedQuoteData: attestation.reportedQuoteData,
  });
  let tlsBinding: VerifiedGatewayAttestation['tlsBinding'];
  if (
    verifiedQuote.signer.signingAlgo === 'ml-dsa-65' ||
    verifiedQuote.signer.signingAlgo === 'ml-dsa-87'
  ) {
    tlsBinding = verifyGatewayBinding(
      attestation,
      clientBinding,
      verifiedQuote.quote.reportData,
    );
  } else if (attestation.spkiFingerprint !== undefined) {
    const peerSpkiFingerprint = clientBinding.spkiFingerprint;
    if (peerSpkiFingerprint === undefined) {
      throw new VerificationError({
        code: 'binding.spki_fingerprint_required',
      });
    }
    const spkiFingerprint = await verifyReportDataBindingWithTlsFingerprint({
      reportData: verifiedQuote.quote.reportData,
      nonce: clientBinding.nonce,
      signingAddress: verifiedQuote.signer.signingAddress,
      reportedSpkiFingerprint: attestation.spkiFingerprint,
    });
    verifyPeerSpkiFingerprint(spkiFingerprint, peerSpkiFingerprint);
    tlsBinding = { kind: 'attested', spkiFingerprint };
  } else {
    verifyReportDataBinding({
      reportData: verifiedQuote.quote.reportData,
      nonce: clientBinding.nonce,
      signingAddress: verifiedQuote.signer.signingAddress,
    });
    tlsBinding = { kind: 'none' };
  }
  const deployment = await verifyDstackDeployment(verifiedQuote);
  const deploymentProvenance = await runDeploymentVerifier(
    deployment,
    verifiers?.deployment?.bind(verifiers),
  );

  return {
    signer: verifiedQuote.signer,
    bootMeasurements: verifiedQuote.quote.bootMeasurements,
    tcbStatus: verifiedQuote.quote.tcbStatus,
    advisoryIds: verifiedQuote.quote.advisoryIds,
    deployment,
    deploymentProvenance,
    tlsBinding,
    report: attestation,
  };
}
