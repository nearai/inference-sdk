import { legacyDeployment } from '../compat/verifiers';
import { verifyNvidiaPayload } from '../hardware/nvidia';
import type { ModelAttestation } from '../types/attestation-model';
import type {
  GpuEvidenceStatus,
  VerifiedModelAttestation,
  VerifyModelAttestationParams,
} from '../types/verification';
import { VerificationError } from '../utils/errors';
import { verifyGpuNonce, verifySigner } from './bindings';
import { verifyNativeTdx } from './cpu';
import { requireHardwarePolicy, runDeploymentPolicy } from './deployment';
import { verifyDstack } from './dstack';
import { verifyComposeManagerAttestation } from './manager';
import { verifyModelKey } from './model-key';
import { type DefaultVerifiers, resolveModelChecks } from './verifiers';

type DstackModelAttestation = Omit<
  ModelAttestation,
  'intelQuote' | 'eventLog'
> & {
  dstackAttestation: string;
};

/** Construct an unverified model report from a dstack envelope. */
export function modelAttestationFromDstack(
  report: DstackModelAttestation,
): ModelAttestation {
  return { ...report, intelQuote: '', eventLog: [] };
}

/**
 * Verify model evidence returned through NEAR AI Cloud. This verifies freshness
 * and the model signing identity but does not claim a client-to-model TLS
 * binding; the client's TLS connection terminates at the gateway.
 */
export async function verifyModelAttestation(
  params: VerifyModelAttestationParams,
): Promise<VerifiedModelAttestation> {
  requireHardwarePolicy(params.policy);
  return verifyModel(params, {});
}

export async function verifyModel(
  params: VerifyModelAttestationParams,
  defaults: DefaultVerifiers,
): Promise<VerifiedModelAttestation> {
  const checks = resolveModelChecks(params, defaults);
  const { attestation, clientBinding } = params;
  const { nonce } = clientBinding;
  const signer = verifySigner(attestation, nonce);
  const { appCompose, dstackAttestation: envelope } = attestation;
  const hardware =
    envelope === undefined
      ? await verifyNativeTdx(attestation, checks.cpu)
      : await verifyDstack(envelope, checks.cpu);
  const runtimeMeasurements = await hardware.verifyDeployment(appCompose);
  const binding = await verifyModelKey(
    attestation,
    clientBinding,
    signer,
    hardware.reportData,
  );
  const composeManager = checks.manager
    ? await verifyComposeManagerAttestation({
        ...checks.manager,
        appCompose,
        modelTdx:
          hardware.platform === 'tdx'
            ? {
                bootMeasurements: hardware.bootMeasurements,
                runtimeMeasurements,
              }
            : undefined,
        nonce,
      })
    : undefined;
  const deployment = {
    appCompose,
    runtimeMeasurements,
    ...(composeManager && { composeManager }),
  };
  await runDeploymentPolicy(deployment, legacyDeployment(params.verifiers));
  const gpuEvidence = await verifyModelGpuEvidence(params, checks);
  return {
    signer,
    bootMeasurements: hardware.bootMeasurements,
    tcbStatus: hardware.tcbStatus,
    advisoryIds: hardware.advisoryIds,
    deployment,
    gpuEvidence,
    report: attestation,
    ...binding,
  };
}

async function verifyModelGpuEvidence(
  {
    attestation: { nvidiaPayload: payload },
    clientBinding: { nonce },
    policy,
  }: VerifyModelAttestationParams,
  checks: ReturnType<typeof resolveModelChecks>,
): Promise<GpuEvidenceStatus> {
  if (payload === undefined) {
    if (policy?.gpuEvidence === 'required') {
      throw new VerificationError({
        code: 'policy.gpu_evidence_required',
      });
    }
    return 'not_provided';
  }

  verifyGpuNonce(payload, nonce);
  await verifyNvidiaPayload(payload, checks.resolveNvidia());
  return 'verified';
}
