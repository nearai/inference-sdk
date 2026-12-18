import type {
  TdxQuoteVerifier,
  GpuEvidenceStatus,
  RuntimeMeasurements,
  GpuEvidenceVerifier,
  VerifiedModelAttestation,
  VerifyModelAttestationParams,
} from '../types/verification';
import { sha512 } from '@noble/hashes/sha512';
import { bytesToHex } from '@noble/hashes/utils';
import { verifyPQModelBinding } from './pq-v4';
import { Buffer } from 'buffer';
import { computeAddress } from 'ethers';
import { decodeNvidiaPayloadNonce } from '../boundaries/nvidia';
import type { SigningAlgo } from '../types/attestation-common';
import { localQuoteVerifier } from '../utils/intel';
import { hexToBuffer, sha256, utf8 } from '../utils/common';
import {
  inputError,
  VerificationError,
  wrapVerificationError,
} from '../utils/errors';
import { createGpuEvidenceVerifier, localGpuVerifier } from '../utils/nvidia';
import {
  verifyQuoteReportDataNonce,
  verifyReportDataBinding,
  verifyReportDataBindingWithTlsFingerprint,
  verifyReportDataClaim,
  verifyReportedNonce,
} from './attestation-common';
import { verifySigningAddressLength } from './dstack-attestation';
import { verifyModelHardware } from './model-hardware';
import { verifyComposeManagerAttestation } from './compose-manager-attestation';
import { runDeploymentVerifier } from './deployment-verifier';

/**
 * Verify model evidence returned through NEAR AI Cloud. This verifies freshness
 * and the model signing identity but does not claim a client-to-model TLS
 * binding; the client's TLS connection terminates at the gateway.
 */
export async function verifyModelAttestation(
  params: VerifyModelAttestationParams,
): Promise<VerifiedModelAttestation> {
  return verifyModelEvidence(params);
}

export async function verifyModelEvidence(
  params: VerifyModelAttestationParams,
  fingerprint?: string,
): Promise<VerifiedModelAttestation> {
  const { collateral, verifiers } = params;
  let managerVerifier: TdxQuoteVerifier | null | undefined =
    verifiers?.tdxQuote;
  if (collateral !== undefined) {
    if (!collateral?.cpu || verifiers?.tdxQuote || verifiers?.gpuEvidence) {
      throw inputError({ field: 'collateral', reason: 'invalid_collateral' });
    }
    if (
      collateral.composeManager &&
      !params.attestation.composeManagerAttestation
    ) {
      throw inputError({
        field: 'attestation.composeManagerAttestation',
        reason: 'invalid_collateral',
      });
    }
    managerVerifier = collateral.composeManager
      ? localQuoteVerifier(collateral.composeManager)
      : null;
    params = {
      attestation: params.attestation,
      clientBinding: params.clientBinding,
      policy: params.policy,
      collateral,
      verifiers: {
        deployment: verifiers?.deployment?.bind(verifiers),
        tdxQuote: localQuoteVerifier(collateral.cpu),
        gpuEvidence: localGpuVerifier(collateral.gpu),
      },
    };
  }
  const [deployment, gpuEvidence] = await Promise.all([
    verifyModelCpuAttestation(params, fingerprint, managerVerifier),
    verifyModelGpuEvidence(params),
  ]);
  return {
    ...deployment,
    gpuEvidence,
    report: params.attestation,
  };
}

type VerifiedModelDeployment = Omit<
  VerifiedModelAttestation,
  'gpuEvidence' | 'report'
>;

export async function verifyModelCpuAttestation(
  {
    attestation,
    clientBinding,
    collateral,
    policy,
    verifiers,
  }: VerifyModelAttestationParams,
  fingerprint?: string,
  managerVerifier: TdxQuoteVerifier | null | undefined = verifiers?.tdxQuote,
): Promise<VerifiedModelDeployment> {
  const { nonce } = clientBinding;
  verifyReportedNonce({ reportedNonce: attestation.nonce, nonce });
  const signer = verifySigningAddressLength(
    attestation.signer.signingAlgo,
    attestation.signer.signingAddress,
  );
  const hardware = await verifyModelHardware(
    attestation,
    policy,
    verifiers?.tdxQuote,
    collateral?.cpu,
  );
  verifyReportDataClaim(attestation.reportedQuoteData, hardware.reportData);
  const binding = {
    reportData: hardware.reportData,
    nonce,
    signingAddress: signer.signingAddress,
  };
  let signingPublicKey = attestation.signingPublicKey;
  let modelKeyId: string | undefined;
  if (
    signer.signingAlgo === 'ml-dsa-65' ||
    signer.signingAlgo === 'ml-dsa-87'
  ) {
    const model = clientBinding.ephemeralModel;
    if (
      !model ||
      attestation.modelName !== model ||
      attestation.keyMode !== 'ephemeral' ||
      clientBinding.ephemeralSigningAlgo !== signer.signingAlgo ||
      !signingPublicKey ||
      !attestation.encryptionPublicKey
    )
      throw modelKeyBindingMismatch();
    const signing = hexToBuffer(signingPublicKey);
    if (bytesToHex(sha512(signing)) !== signer.signingAddress)
      throw modelKeyBindingMismatch();
    modelKeyId = verifyPQModelBinding({
      algorithm: signer.signingAlgo,
      signing,
      model,
      encryption: hexToBuffer(attestation.encryptionPublicKey),
      nonce: hexToBuffer(nonce),
      reportData: hardware.reportData,
      tls: fingerprint === undefined ? undefined : hexToBuffer(fingerprint),
    });
  } else {
    if (clientBinding.ephemeralSigningAlgo?.startsWith('ml-dsa-'))
      throw modelKeyBindingMismatch();
    signingPublicKey = verifySigningPublicKey({
      attestation,
      signingAlgo: signer.signingAlgo,
      signingAddress: signer.signingAddress,
    });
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
        hardware.reportData,
        nonce,
        signingPublicKey,
        clientBinding.ephemeralModel,
        signer.signingAlgo,
        fingerprint,
      );
    } else {
      if (attestation.keyMode !== undefined) throw modelKeyBindingMismatch();
      if (fingerprint === undefined) verifyReportDataBinding(binding);
      else
        await verifyReportDataBindingWithTlsFingerprint({
          ...binding,
          reportedSpkiFingerprint: fingerprint,
        });
    }
  }
  const { deployment, deploymentProvenance } = await verifyMeasuredModel({
    attestation,
    measurements: hardware.measurements,
    nonce,
    policy,
    verifiers,
    managerVerifier,
  });

  return {
    signer,
    tcbStatus: hardware.tcbStatus,
    advisoryIds: hardware.advisoryIds,
    deployment,
    deploymentProvenance,
    ...(modelKeyId === undefined ? {} : { modelKeyId }),
    ...(signingPublicKey === undefined ? {} : { signingPublicKey }),
  };
}

function modelKeyBindingMismatch(): VerificationError {
  return new VerificationError({ code: 'binding.model_public_key_mismatch' });
}

export async function verifyEphemeralModelReportData(
  evidence: Uint8Array,
  nonce: string,
  publicKey: string,
  model: string,
  signingAlgo: 'ed25519' | 'ecdsa' = 'ed25519',
  tlsFingerprint?: string,
): Promise<void> {
  const reportData = verifyQuoteReportDataNonce({
    reportData: evidence,
    nonce,
  });
  if (signingAlgo !== 'ed25519' && signingAlgo !== 'ecdsa')
    throw modelKeyBindingMismatch();
  const tls =
    tlsFingerprint === undefined ? undefined : hexToBuffer(tlsFingerprint);
  if (tls !== undefined && tls.length !== 32) throw modelKeyBindingMismatch();
  const key = hexToBuffer(publicKey, 'attestation.signingPublicKey');
  const modelBytes = utf8(model);
  const length = Buffer.alloc(4);
  length.writeUInt32BE(modelBytes.length);
  if (key.length !== (signingAlgo === 'ecdsa' ? 64 : 32))
    throw modelKeyBindingMismatch();

  const digest = await sha256(
    Buffer.concat([
      utf8(
        signingAlgo === 'ecdsa'
          ? 'nearai-ephemeral-ecdsa-model-key-v1\0'
          : 'nearai-ephemeral-ed25519-model-key-v1\0',
      ),
      key,
      length,
      modelBytes,
      tls === undefined
        ? Buffer.from([0])
        : Buffer.concat([Buffer.from([1]), tls]),
    ]),
  );
  if (!reportData.subarray(0, 32).equals(digest))
    throw modelKeyBindingMismatch();
}

/** GPU verification is independent of the model's CPU quote and deployment. */
export function verifyModelGpuEvidence({
  attestation,
  clientBinding: { nonce },
  policy,
  verifiers,
}: VerifyModelAttestationParams): Promise<GpuEvidenceStatus> {
  return verifyGpuEvidence({
    payload: attestation.nvidiaPayload,
    nonce,
    requirement: policy?.gpuEvidence ?? 'if-present',
    verifier: verifiers?.gpuEvidence ?? createGpuEvidenceVerifier(),
  });
}

type VerifySigningPublicKeyParams = {
  readonly attestation: VerifyModelAttestationParams['attestation'];
  readonly signingAlgo: SigningAlgo;
  readonly signingAddress: string;
};

/**
 * When Cloud API supplies a model E2EE public key, bind it to the signer
 * already authenticated by quote report data. Ed25519 signer addresses are
 * the public key itself. ECDSA signer addresses are derived from the raw
 * secp256k1 `X || Y` public key.
 */
function verifySigningPublicKey({
  attestation,
  signingAlgo,
  signingAddress,
}: VerifySigningPublicKeyParams): string | undefined {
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

type VerifyGpuEvidenceParams = {
  payload?: string;
  nonce: string;
  requirement: 'if-present' | 'required';
  verifier: GpuEvidenceVerifier;
};

export async function verifyGpuEvidence(
  input: VerifyGpuEvidenceParams,
): Promise<GpuEvidenceStatus> {
  if (input.payload === undefined) {
    if (input.requirement === 'required') {
      throw new VerificationError({
        code: 'policy.gpu_evidence_required',
      });
    }
    return 'not_provided';
  }

  // Bind the provider payload to the same nonce before handing it to either
  // the default NRAS verifier or a caller-supplied GPU verifier.
  verifyReportedNonce({
    reportedNonce: decodeNvidiaPayloadNonce(input.payload),
    nonce: input.nonce,
    source: 'nvidiaPayload',
  });

  try {
    await input.verifier(input.payload);
  } catch (cause) {
    throw wrapVerificationError(
      {
        code: 'gpu.attestation_rejected',
        details: { source: 'custom_verifier' },
      },
      cause,
    );
  }
  return 'verified';
}

export async function verifyMeasuredModel({
  attestation,
  measurements,
  nonce,
  policy,
  verifiers,
  managerVerifier = verifiers?.tdxQuote,
}: Pick<VerifyModelAttestationParams, 'policy' | 'verifiers'> & {
  attestation: Pick<
    VerifyModelAttestationParams['attestation'],
    'appCompose' | 'composeManagerAttestation'
  >;
  measurements: RuntimeMeasurements;
  managerVerifier?: TdxQuoteVerifier | null;
  nonce: string;
}) {
  const composeManager =
    attestation.composeManagerAttestation === undefined ||
    managerVerifier === null
      ? undefined
      : await verifyComposeManagerAttestation({
          attestation: attestation.composeManagerAttestation,
          appCompose: attestation.appCompose,
          nonce,
          policy,
          tdxQuoteVerifier: managerVerifier,
        });
  const baseDeployment = {
    appCompose: attestation.appCompose,
    runtimeMeasurements: measurements,
  };
  const deployment =
    composeManager === undefined
      ? baseDeployment
      : { ...baseDeployment, composeManager };
  const deploymentProvenance = await runDeploymentVerifier(
    deployment,
    verifiers?.deployment,
  );

  return { deployment, deploymentProvenance };
}
