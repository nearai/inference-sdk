import type {
  VerifiedGatewayAttestation,
  VerifyGatewayAttestationParams,
} from '../types/verification';
import { type DefaultVerifiers, resolveCpuChecks } from './verifiers';
import { VerificationError } from '../utils/errors';
import {
  verifyReportDataClaim,
  verifySigner,
  verifyPeerSpkiFingerprint,
  verifyReportDataBinding,
  verifyReportDataBindingWithTlsFingerprint,
} from './bindings';
import { verifyNativeTdx } from './cpu';
import { legacyDeployment } from '../compat/verifiers';
import { requireHardwarePolicy, runDeploymentPolicy } from './deployment';

/** Verify Gateway evidence using the report-data layout returned by Cloud API. */
export async function verifyGatewayAttestation(
  params: VerifyGatewayAttestationParams,
): Promise<VerifiedGatewayAttestation> {
  requireHardwarePolicy(params.policy);
  return verifyGateway(params, {});
}

export async function verifyGateway(
  params: VerifyGatewayAttestationParams,
  defaults: DefaultVerifiers,
): Promise<VerifiedGatewayAttestation> {
  const { attestation, clientBinding } = params;
  const checks = resolveCpuChecks(params, defaults);
  const signer = verifySigner(attestation, clientBinding.nonce);
  const cpu = await verifyNativeTdx(attestation, checks);
  verifyReportDataClaim(attestation.reportedQuoteData, cpu.reportData);
  let tlsBinding: VerifiedGatewayAttestation['tlsBinding'];
  if (attestation.spkiFingerprint !== undefined) {
    const peerSpkiFingerprint = clientBinding.spkiFingerprint;
    if (peerSpkiFingerprint === undefined) {
      throw new VerificationError({
        code: 'binding.spki_fingerprint_required',
      });
    }
    const spkiFingerprint = await verifyReportDataBindingWithTlsFingerprint({
      reportData: cpu.reportData,
      nonce: clientBinding.nonce,
      signingAddress: signer.signingAddress,
      reportedSpkiFingerprint: attestation.spkiFingerprint,
    });
    verifyPeerSpkiFingerprint(spkiFingerprint, peerSpkiFingerprint);
    tlsBinding = { kind: 'attested', spkiFingerprint };
  } else {
    verifyReportDataBinding({
      reportData: cpu.reportData,
      nonce: clientBinding.nonce,
      signingAddress: signer.signingAddress,
    });
    tlsBinding = { kind: 'none' };
  }
  const deployment = {
    appCompose: attestation.appCompose,
    runtimeMeasurements: await cpu.verifyDeployment(attestation.appCompose),
  };
  await runDeploymentPolicy(deployment, legacyDeployment(params.verifiers));

  return {
    signer,
    bootMeasurements: cpu.bootMeasurements,
    tcbStatus: cpu.tcbStatus,
    advisoryIds: cpu.advisoryIds,
    deployment,
    tlsBinding,
    report: attestation,
  };
}
