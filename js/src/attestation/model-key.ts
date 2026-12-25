import { sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import { Buffer } from 'buffer';
import { computeAddress } from 'ethers';
import type { SigningIdentity } from '../types/attestation-common';
import type { ModelAttestation } from '../types/attestation-model';
import type { ModelClientBinding } from '../types/verification';
import {
  type ClassicalSigningAlgo,
  classicalKeys,
  isPqAlgorithm,
  type PqSigningAlgo,
} from '../utils/algorithms';
import { hexToBuffer, sha256, utf8 } from '../utils/common';
import { VerificationError } from '../utils/errors';
import {
  verifyQuoteReportDataNonce,
  verifyReportDataBinding,
  verifyReportDataClaim,
} from './bindings';
import { verifyPqModelBinding } from './pq-model';

export async function verifyModelKey(
  attestation: ModelAttestation,
  binding: ModelClientBinding,
  signer: SigningIdentity,
  reportData: Uint8Array,
) {
  verifyReportDataClaim(attestation.reportedQuoteData, reportData);
  const { signingAlgo, signingAddress } = signer;
  if (isPqAlgorithm(signingAlgo))
    return verifyPqKey(
      attestation,
      binding,
      signingAlgo,
      signingAddress,
      reportData,
    );

  const signingPublicKey = verifySigningPublicKey(attestation, signer);
  const { ephemeralModel, ephemeralSigningAlgo = 'ed25519', nonce } = binding;
  if (ephemeralModel === undefined) {
    if (attestation.keyMode !== undefined) throw modelKeyBindingMismatch();
    verifyReportDataBinding({ reportData, nonce, signingAddress });
    return signingPublicKey === undefined ? {} : { signingPublicKey };
  }
  requireEphemeralKey(attestation, ephemeralModel);
  if (signingAlgo !== ephemeralSigningAlgo || signingPublicKey === undefined)
    throw modelKeyBindingMismatch();
  await verifyEphemeralModelReportData(
    reportData,
    nonce,
    signingPublicKey,
    ephemeralModel,
    signingAlgo,
  );
  return { signingPublicKey };
}

function requireEphemeralKey(attestation: ModelAttestation, model: string) {
  if (attestation.keyMode !== 'ephemeral' || attestation.modelName !== model)
    throw modelKeyBindingMismatch();
}

function verifyPqKey(
  attestation: ModelAttestation,
  { nonce, ephemeralModel: model, ephemeralSigningAlgo }: ModelClientBinding,
  signingAlgo: PqSigningAlgo,
  signingAddress: string,
  reportData: Uint8Array,
) {
  if (!model || signingAlgo !== ephemeralSigningAlgo)
    throw modelKeyBindingMismatch();
  requireEphemeralKey(attestation, model);
  const { signingPublicKey, encryptionPublicKey } = attestation;
  if (!signingPublicKey || !encryptionPublicKey)
    throw modelKeyBindingMismatch();
  const signing = hexToBuffer(signingPublicKey);
  if (bytesToHex(sha512(signing)) !== signingAddress)
    throw modelKeyBindingMismatch();
  const modelKeyId = verifyPqModelBinding({
    algorithm: signingAlgo,
    model,
    signing,
    encryption: hexToBuffer(encryptionPublicKey),
    nonce: hexToBuffer(nonce),
    reportData,
  });
  return { signingPublicKey, modelKeyId };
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

/**
 * When Cloud API supplies a model E2EE public key, bind it to the signer
 * already authenticated by quote report data. Ed25519 signer addresses are
 * the public key itself. ECDSA signer addresses are derived from the raw
 * secp256k1 `X || Y` public key.
 */
function verifySigningPublicKey(
  attestation: ModelAttestation,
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
  if (!publicKeyMatchesSigner) throw modelKeyBindingMismatch();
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
