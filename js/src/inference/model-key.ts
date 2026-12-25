import { Buffer } from 'buffer';
import ed2curve from 'ed2curve';
import type { SigningAlgo } from '../types/attestation-common';
import { hexToBuffer } from '../utils/common';
import { VerificationError } from '../utils/errors';

const ED25519_PUBLIC_KEY_BYTES = 32;
export const ECDSA_PUBLIC_KEY_BYTES = 65;
const ECDSA_RAW_PUBLIC_KEY_BYTES = 64;

/** Model public key and signing algorithm used for routing, encryption, and signature verification. */
export type ModelKey = {
  readonly signingAlgo: SigningAlgo;
  /** Hexadecimal model public key, obtained from verified attestation evidence. */
  readonly publicKey: string;
};

export function canonicalPublicKeyBytes(key: ModelKey): Uint8Array {
  if (key.signingAlgo === 'ecdsa') {
    return toEcdsaPublicKey(key.publicKey);
  }
  const publicKey = hexToBuffer(key.publicKey, 'replyPublicKey');
  toX25519PublicKey(publicKey);
  return publicKey;
}

/** Routing uses X || Y without the SEC1 format byte for ECDSA. */
export function modelKeyPin(key: ModelKey): string {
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
