import type {
  VerifiedGatewayAttestation,
  VerifyGatewayAttestationParams,
} from '../types/verification';
import type { VerifyGatewayAttestationLocalParams } from '../types/verification-materials';
import { localQuoteVerifier } from '../utils/intel';
import { VerificationError } from '../utils/errors';
import {
  verifyPeerSpkiFingerprint,
  verifyReportDataBinding,
  verifyReportDataBindingWithTlsFingerprint,
} from './attestation-common';
import {
  verifyDstackDeployment,
  verifyDstackQuote,
} from './dstack-attestation';
import { runDeploymentVerifier } from './deployment-verifier';

/** Verify Gateway evidence using the report-data layout returned by Cloud API. */
export async function verifyGatewayAttestation({
  attestation,
  clientBinding,
  policy,
  verifiers,
}: VerifyGatewayAttestationParams): Promise<VerifiedGatewayAttestation> {
  const verifiedQuote = await verifyDstackQuote({
    attestation,
    nonce: clientBinding.nonce,
    policy,
    tdxQuoteVerifier: verifiers?.tdxQuote,
    advertisedReportData: attestation.reportedQuoteData,
  });
  let tlsBinding: VerifiedGatewayAttestation['tlsBinding'];
  if (attestation.spkiFingerprint !== undefined) {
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
    verifiers?.deployment,
  );

  return {
    signer: verifiedQuote.signer,
    tcbStatus: verifiedQuote.quote.tcbStatus,
    advisoryIds: verifiedQuote.quote.advisoryIds,
    deployment,
    deploymentProvenance,
    tlsBinding,
    report: attestation,
  };
}

/** Verify Gateway evidence with caller-supplied CPU materials without HTTP requests. */
export async function verifyGatewayAttestationLocal({
  materials,
  ...params
}: VerifyGatewayAttestationLocalParams): Promise<VerifiedGatewayAttestation> {
  return verifyGatewayAttestation({
    ...params,
    verifiers: { tdxQuote: localQuoteVerifier(materials?.cpu) },
  });
}
