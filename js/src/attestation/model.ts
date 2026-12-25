import { sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { Buffer } from 'buffer';
import { computeAddress } from 'ethers';
import {
  type ClassicalSigningAlgo,
  classicalKeys,
  isPqAlgorithm,
} from '../algorithms';
import { legacyDeployment } from '../compat/verifiers';
import { verifyNvidiaPayload } from '../hardware/nvidia';
import type { SigningIdentity } from '../types/attestation-common';
import type { ModelAttestation } from '../types/attestation-model';
import type {
  GpuEvidenceStatus,
  ModelClientBinding,
  VerifiedModelAttestation,
  VerifyModelAttestationParams,
} from '../types/verification';
import { hexToBuffer, sha256, utf8 } from '../utils/common';
import { VerificationError } from '../utils/errors';
import {
  verifyGpuNonce,
  verifyQuoteReportDataNonce,
  verifyReportDataBinding,
  verifyReportDataClaim,
  verifySigner,
} from './bindings';
import { verifyNativeTdx } from './cpu';
import { requireHardwarePolicy, runDeploymentPolicy } from './deployment';
import { verifyDstack } from './dstack';
import { verifyComposeManagerAttestation } from './manager';
import { verifyPQModelBinding } from './pq-model';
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
  const envelope = attestation.dstackAttestation;
  const hardware =
    envelope === undefined
      ? await verifyNativeTdx(attestation, checks.cpu)
      : await verifyDstack(envelope, checks.cpu);
  const runtimeMeasurements = await hardware.verifyDeployment(
    attestation.appCompose,
  );
  const binding = await bindModel(
    attestation,
    clientBinding,
    signer,
    hardware.reportData,
  );
  const composeManager = checks.manager
    ? await verifyComposeManagerAttestation({
        ...checks.manager,
        appCompose: attestation.appCompose,
        modelTdx:
          runtimeMeasurements.snpLaunchMeasurement === undefined
            ? {
                bootMeasurements: hardware.bootMeasurements,
                runtimeMeasurements,
              }
            : undefined,
        nonce,
      })
    : undefined;
  const deployment = {
    appCompose: attestation.appCompose,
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

async function bindModel(
  attestation: VerifyModelAttestationParams['attestation'],
  clientBinding: ModelClientBinding,
  signer: SigningIdentity,
  reportData: Uint8Array,
) {
  const { nonce } = clientBinding;
  verifyReportDataClaim(attestation.reportedQuoteData, reportData);
  const { signingAlgo } = signer;
  if (isPqAlgorithm(signingAlgo)) {
    const { ephemeralModel: model, ephemeralSigningAlgo } = clientBinding;
    const { signingPublicKey, encryptionPublicKey } = attestation;
    if (
      !model ||
      attestation.modelName !== model ||
      ephemeralSigningAlgo !== signingAlgo ||
      attestation.keyMode !== 'ephemeral' ||
      !signingPublicKey ||
      !encryptionPublicKey
    )
      throw modelKeyBindingMismatch();
    const signing = hexToBuffer(signingPublicKey);
    if (bytesToHex(sha512(signing)) !== signer.signingAddress)
      throw modelKeyBindingMismatch();
    const modelKeyId = verifyPQModelBinding({
      algorithm: signingAlgo,
      model,
      signing,
      encryption: hexToBuffer(encryptionPublicKey),
      nonce: hexToBuffer(nonce),
      reportData,
    });
    return { signingPublicKey, modelKeyId };
  }
  const signingPublicKey = verifySigningPublicKey(attestation, signer);
  if (clientBinding.ephemeralModel !== undefined) {
    if (
      attestation.keyMode !== 'ephemeral' ||
      attestation.modelName !== clientBinding.ephemeralModel ||
      signer.signingAlgo !==
        (clientBinding.ephemeralSigningAlgo ?? 'ed25519') ||
      signingPublicKey === undefined
    )
      throw modelKeyBindingMismatch();
    await verifyEphemeralModelReportData(
      reportData,
      nonce,
      signingPublicKey,
      clientBinding.ephemeralModel,
      signingAlgo,
    );
  } else {
    if (attestation.keyMode !== undefined) throw modelKeyBindingMismatch();
    verifyReportDataBinding({
      reportData,
      nonce,
      signingAddress: signer.signingAddress,
    });
  }
  return signingPublicKey === undefined ? {} : { signingPublicKey };
}

function modelKeyBindingMismatch(): VerificationError {
  return new VerificationError({ code: 'binding.model_public_key_mismatch' });
}

export async function verifyEphemeralModelReportData(
  evidence: Uint8Array,
  nonce: string,
  publicKey: string,
  model: string,
  signingAlgo: ClassicalSigningAlgo = 'ed25519',
): Promise<void> {
  const reportData = verifyQuoteReportDataNonce({
    reportData: evidence,
    nonce,
  });
  if (signingAlgo !== 'ed25519' && signingAlgo !== 'ecdsa')
    throw modelKeyBindingMismatch();
  const key = hexToBuffer(publicKey, 'attestation.signingPublicKey');
  const modelBytes = utf8(model);
  const length = Buffer.alloc(4);
  length.writeUInt32BE(modelBytes.length);
  if (key.length !== classicalKeys[signingAlgo].publicKeyBytes)
    throw modelKeyBindingMismatch();

  const digest = await sha256(
    Buffer.concat([
      utf8(`nearai-ephemeral-${signingAlgo}-model-key-v1\0`),
      key,
      length,
      modelBytes,
      Buffer.from([0]), // The Gateway terminates TLS. No model TLS fingerprint is bound.
    ]),
  );
  if (!reportData.subarray(0, 32).equals(digest))
    throw modelKeyBindingMismatch();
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

/**
 * When Cloud API supplies a model E2EE public key, bind it to the signer
 * already authenticated by quote report data. Ed25519 signer addresses are
 * the public key itself. ECDSA signer addresses are derived from the raw
 * secp256k1 `X || Y` public key.
 */
function verifySigningPublicKey(
  attestation: VerifyModelAttestationParams['attestation'],
  { signingAlgo, signingAddress }: SigningIdentity,
): string | undefined {
  if (attestation.signingPublicKey === undefined) {
    return undefined;
  }
  const signingPublicKey = hexToBuffer(
    attestation.signingPublicKey,
    'attestation.signingPublicKey',
  );
  const verifiedSigningAddress = hexToBuffer(
    signingAddress,
    'signer.signingAddress',
  );
  const publicKeyMatchesSigner =
    signingAlgo === 'ed25519'
      ? signingPublicKey.length === 32 &&
        signingPublicKey.equals(verifiedSigningAddress)
      : ecdsaPublicKeyMatchesSigner(signingPublicKey, verifiedSigningAddress);
  if (!publicKeyMatchesSigner) {
    throw new VerificationError({
      code: 'binding.model_public_key_mismatch',
    });
  }
  return signingAlgo === 'ecdsa' && signingPublicKey.length === 65
    ? signingPublicKey.subarray(1).toString('hex')
    : signingPublicKey.toString('hex');
}

function ecdsaPublicKeyMatchesSigner(
  signingPublicKey: Buffer,
  signingAddress: Buffer,
): boolean {
  const rawPublicKey =
    signingPublicKey.length === 65 && signingPublicKey[0] === 0x04
      ? signingPublicKey.subarray(1)
      : signingPublicKey;
  if (rawPublicKey.length !== 64) {
    return false;
  }

  try {
    const derivedSigningAddress = Buffer.from(
      computeAddress(`0x04${rawPublicKey.toString('hex')}`).slice(2),
      'hex',
    );
    return derivedSigningAddress.equals(signingAddress);
  } catch {
    return false;
  }
}
