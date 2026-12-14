import { Buffer } from 'buffer';
import { computeAddress } from 'ethers';
import { decodeNvidiaPayloadNonce } from '../boundaries/nvidia';
import type { SigningAlgo } from '../types/attestation-common';
import type { ModelAttestation } from '../types/attestation-model';
import type {
  AttestationPolicy,
  DeploymentVerifier,
  GpuEvidenceStatus,
  GpuEvidenceVerifier,
  TdxQuoteVerifier,
  VerifiedModelAttestation,
  VerifyModelAttestationParams,
} from '../types/verification';
import type { VerifyModelAttestationLocalParams } from '../types/verification-materials';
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
  verifyReportedNonce,
} from './attestation-common';
import { verifyComposeManagerAttestation } from './compose-manager-attestation';
import { runDeploymentVerifier } from './deployment-verifier';
import type { VerifiedDstackQuote } from './dstack-attestation';
import {
  verifyDstackDeployment,
  verifyDstackQuote,
} from './dstack-attestation';

/**
 * Verify model evidence returned through NEAR AI Cloud. This verifies freshness
 * and the model signing identity but does not claim a client-to-model TLS
 * binding; the client's TLS connection terminates at the gateway.
 */
export async function verifyModelAttestation(
  params: VerifyModelAttestationParams,
): Promise<VerifiedModelAttestation> {
  return verifyModel(params, params.verifiers?.tdxQuote);
}

/** Verify one model report using caller-supplied materials without sending HTTP requests. */
export async function verifyModelAttestationLocal({
  materials,
  ...params
}: VerifyModelAttestationLocalParams): Promise<VerifiedModelAttestation> {
  if (
    materials?.composeManager &&
    !params.attestation.composeManagerAttestation
  ) {
    throw inputError({
      field: 'attestation.composeManagerAttestation',
      reason: 'invalid_materials',
    });
  }
  const verifiers = {
    tdxQuote: localQuoteVerifier(materials?.cpu),
    gpuEvidence: localGpuVerifier(materials?.gpu),
  };
  const result = await verifyModel(
    { ...params, verifiers },
    materials?.composeManager
      ? localQuoteVerifier(materials.composeManager)
      : null,
  );
  return result.gpuEvidence === 'verified'
    ? { ...result, gpuEvidence: 'nonce_only' }
    : result;
}

async function verifyModel(
  params: VerifyModelAttestationParams,
  managerVerifier?: TdxQuoteVerifier | null,
): Promise<VerifiedModelAttestation> {
  // CPU and GPU evidence bind independently to the same client nonce.
  const [deployment, gpuEvidence] = await Promise.all([
    verifyModelCpuAttestation(params, managerVerifier),
    verifyModelGpuEvidence(params),
  ]);
  return { ...deployment, gpuEvidence, report: params.attestation };
}

type VerifiedModelDeployment = Omit<
  VerifiedModelAttestation,
  'gpuEvidence' | 'report'
>;

async function verifyModelCpuAttestation(
  {
    attestation,
    clientBinding,
    policy,
    verifiers,
  }: VerifyModelAttestationParams,
  managerVerifier?: TdxQuoteVerifier | null,
): Promise<VerifiedModelDeployment> {
  const { nonce } = clientBinding;
  const verifiedQuote = await verifyDstackQuote({
    attestation,
    nonce,
    policy,
    tdxQuoteVerifier: verifiers?.tdxQuote,
    advertisedReportData: attestation.reportedQuoteData,
  });
  if (clientBinding.ephemeralModel === undefined) {
    if (attestation.keyMode !== undefined) throw modelKeyBindingMismatch();
    verifyReportDataBinding({
      reportData: verifiedQuote.quote.reportData,
      nonce,
      signingAddress: verifiedQuote.signer.signingAddress,
    });
  } else {
    if (
      attestation.keyMode !== 'ephemeral' ||
      attestation.modelName !== clientBinding.ephemeralModel ||
      verifiedQuote.signer.signingAlgo !==
        (clientBinding.ephemeralSigningAlgo ?? 'ed25519') ||
      attestation.signingPublicKey === undefined
    )
      throw modelKeyBindingMismatch();

    const key = verifySigningPublicKey({
      attestation,
      signingAlgo: verifiedQuote.signer.signingAlgo,
      signingAddress: verifiedQuote.signer.signingAddress,
    });
    if (key === undefined) throw modelKeyBindingMismatch();
    await verifyEphemeralModelReportData(
      verifiedQuote.quote.reportData,
      nonce,
      key,
      clientBinding.ephemeralModel,
      verifiedQuote.signer.signingAlgo,
    );
  }
  return verifyModelDeployment({
    attestation,
    verifiedQuote,
    deploymentVerifier: verifiers?.deployment,
    nonce,
    policy,
    tdxQuoteVerifier: managerVerifier,
  });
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

type VerifyModelDeploymentParams = {
  attestation: ModelAttestation;
  verifiedQuote: VerifiedDstackQuote;
  deploymentVerifier?: DeploymentVerifier;
  nonce: string;
  policy?: AttestationPolicy;
  tdxQuoteVerifier?: TdxQuoteVerifier | null;
};

/** Shared model checks after the endpoint-specific report-data binding passes. */
export async function verifyModelDeployment({
  attestation,
  verifiedQuote,
  deploymentVerifier,
  nonce,
  policy,
  tdxQuoteVerifier,
}: VerifyModelDeploymentParams): Promise<VerifiedModelDeployment> {
  const composeManager =
    attestation.composeManagerAttestation === undefined ||
    tdxQuoteVerifier === null
      ? undefined
      : await verifyComposeManagerAttestation({
          attestation: attestation.composeManagerAttestation,
          appCompose: attestation.appCompose,
          nonce,
          policy,
          tdxQuoteVerifier,
        });
  const baseDeployment = await verifyDstackDeployment(verifiedQuote);
  const deployment =
    composeManager === undefined
      ? baseDeployment
      : { ...baseDeployment, composeManager };
  const deploymentProvenance = await runDeploymentVerifier(
    deployment,
    deploymentVerifier,
  );

  const signingPublicKey = verifySigningPublicKey({
    attestation,
    signingAlgo: verifiedQuote.signer.signingAlgo,
    signingAddress: verifiedQuote.signer.signingAddress,
  });

  return {
    signer: verifiedQuote.signer,
    tcbStatus: verifiedQuote.quote.tcbStatus,
    advisoryIds: verifiedQuote.quote.advisoryIds,
    deployment,
    deploymentProvenance,
    ...(signingPublicKey === undefined ? {} : { signingPublicKey }),
  };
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

async function verifyGpuEvidence(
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
