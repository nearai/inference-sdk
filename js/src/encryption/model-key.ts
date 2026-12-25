import { Buffer } from 'buffer';
import ed2curve from 'ed2curve';
import {
  type ClassicalSigningAlgo,
  classicalKeys,
  isPqAlgorithm,
  type PqSigningAlgo,
} from '../utils/algorithms';

import { hexToBuffer } from '../utils/common';
import { invalidInput, VerificationError } from '../utils/errors';

const ED25519_PUBLIC_KEY_BYTES = classicalKeys.ed25519.publicKeyBytes;
export const ECDSA_PUBLIC_KEY_BYTES = 65;
const ECDSA_RAW_PUBLIC_KEY_BYTES = classicalKeys.ecdsa.publicKeyBytes;

/** Model public key and signing algorithm used for routing, encryption, and signature verification. */
export type ModelKey = ClassicalModelKey | PqModelKey;

export type PqModelKey = {
  readonly signingAlgo: PqSigningAlgo;
  readonly publicKey: string;
  readonly encryptionPublicKey: string;
  readonly modelKeyId?: string;
  readonly keyMode?: 'ephemeral';
};

export function isPqModelKey(key: ModelKey): key is PqModelKey {
  return isPqAlgorithm(key.signingAlgo);
}

export type ClassicalModelKey = {
  readonly signingAlgo: ClassicalSigningAlgo;
  /** Verified keys carry their scope. Hand-supplied keys may omit it. */
  readonly keyMode?: 'standard' | 'ephemeral';
  /** Hexadecimal model public key, obtained from verified attestation evidence. */
  readonly publicKey: string;
};

export function resolveKeyMode(key?: ModelKey, requested?: 'ephemeral') {
  if (key && isPqModelKey(key)) return 'ephemeral';
  if (key?.keyMode === 'standard' && requested)
    throw invalidInput({
      field: 'modelKeyMode',
      reason: 'unsupported_value',
      expected: 'the verified model key mode',
    });
  return key?.keyMode === 'ephemeral' ? key.keyMode : requested;
}

export function canonicalPublicKeyBytes(key: ClassicalModelKey): Uint8Array {
  if (key.signingAlgo === 'ecdsa') {
    return toEcdsaPublicKey(key.publicKey);
  }
  const publicKey = hexToBuffer(key.publicKey, 'replyPublicKey');
  toX25519PublicKey(publicKey);
  return publicKey;
}

/** Routing uses X || Y without the SEC1 format byte for ECDSA. */
export function modelKeyPin(key: ClassicalModelKey): string {
  const bytes = canonicalPublicKeyBytes(key);
  const raw = key.signingAlgo === 'ecdsa' ? bytes.subarray(1) : bytes;
  return Buffer.from(raw).toString('hex');
}

export function toX25519PublicKey(ed25519PublicKey: Uint8Array): Uint8Array {
  if (ed25519PublicKey.length !== ED25519_PUBLIC_KEY_BYTES) {
    throw new VerificationError({ code: 'e2ee.model_public_key_invalid' });
  }
  const x25519PublicKey = ed2curve.convertPublicKey(ed25519PublicKey);
  if (x25519PublicKey === null) {
    throw new VerificationError({ code: 'e2ee.model_public_key_invalid' });
  }
  return x25519PublicKey;
}

export function toEcdsaPublicKey(publicKey: string): Uint8Array {
  const bytes = hexToBuffer(publicKey, 'modelSigningPublicKey');
  if (bytes.length === ECDSA_RAW_PUBLIC_KEY_BYTES) {
    return Buffer.concat([Buffer.from([0x04]), bytes]);
  }
  if (bytes.length === ECDSA_PUBLIC_KEY_BYTES && bytes[0] === 0x04) {
    return bytes;
  }
  throw new VerificationError({ code: 'e2ee.model_public_key_invalid' });
}
