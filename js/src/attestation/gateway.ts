import { legacyDeployment } from '../compat/verifiers';
import type {
  VerifiedGatewayAttestation,
  VerifyGatewayAttestationParams,
} from '../types/verification';
import { verifySigner } from './bindings';
import { verifyNativeTdx } from './cpu';
import { requireHardwarePolicy, runDeploymentPolicy } from './deployment';
import { verifyGatewayKey } from './gateway-key';
import { type DefaultVerifiers, resolveCpuChecks } from './verifiers';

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
  const { appCompose } = attestation;
  const hardware = await verifyNativeTdx(attestation, checks);
  const tlsBinding = await verifyGatewayKey(
    attestation,
    clientBinding,
    signer,
    hardware.reportData,
  );
  const deployment = {
    appCompose,
    runtimeMeasurements: await hardware.verifyDeployment(appCompose),
  };
  await runDeploymentPolicy(deployment, legacyDeployment(params.verifiers));

  return {
    signer,
    bootMeasurements: hardware.bootMeasurements,
    tcbStatus: hardware.tcbStatus,
    advisoryIds: hardware.advisoryIds,
    deployment,
    tlsBinding,
    report: attestation,
  };
}
