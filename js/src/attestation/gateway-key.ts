import type { SigningIdentity } from '../types/attestation-common';
import type { GatewayAttestation } from '../types/attestation-gateway';
import type {
  GatewayClientBinding,
  GatewayTlsBinding,
} from '../types/verification';
import { isPqAlgorithm } from '../utils/algorithms';
import { VerificationError } from '../utils/errors';
import {
  verifyPeerSpkiFingerprint,
  verifyReportDataBinding,
  verifyReportDataBindingWithTlsFingerprint,
  verifyReportDataClaim,
} from './bindings';
import { verifyPqGatewayBinding } from './pq-gateway';

export async function verifyGatewayKey(
  attestation: GatewayAttestation,
  clientBinding: GatewayClientBinding,
  signer: SigningIdentity,
  reportData: Uint8Array,
): Promise<GatewayTlsBinding> {
  verifyReportDataClaim(attestation.reportedQuoteData, reportData);
  if (isPqAlgorithm(signer.signingAlgo))
    return verifyPqGatewayBinding(attestation, clientBinding, reportData);
  const { nonce, spkiFingerprint: peer } = clientBinding;
  const { signingAddress } = signer;
  const { spkiFingerprint: reportedSpkiFingerprint } = attestation;
  if (reportedSpkiFingerprint === undefined) {
    verifyReportDataBinding({ reportData, nonce, signingAddress });
    return { kind: 'none' };
  }
  if (peer === undefined)
    throw new VerificationError({ code: 'binding.spki_fingerprint_required' });
  const spkiFingerprint = await verifyReportDataBindingWithTlsFingerprint({
    reportData,
    nonce,
    signingAddress,
    reportedSpkiFingerprint,
  });
  verifyPeerSpkiFingerprint(spkiFingerprint, peer);
  return { kind: 'attested', spkiFingerprint };
}
