import { gcm } from '@noble/ciphers/aes.js';
import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { Buffer } from 'buffer';
import ed2curve from 'ed2curve';
import { ethers } from 'ethers';
import nacl from 'tweetnacl';
import type { SigningAlgo } from '../types/attestation-common';
import type { E2eeModelKey, ModelKey } from '../types/e2ee';
import { hexToBuffer, utf8 } from '../utils/common';
import { VerificationError } from '../utils/errors';

const E2EE_KEY_BYTES = 32;
const ED25519_NONCE_BYTES = 24;
const ED25519_ENVELOPE_PREFIX_BYTES = E2EE_KEY_BYTES + ED25519_NONCE_BYTES;
const ECDSA_PUBLIC_KEY_BYTES = 65;
const ECDSA_RAW_PUBLIC_KEY_BYTES = 64;
const ECDSA_NONCE_BYTES = 12;
const ECDSA_ENVELOPE_PREFIX_BYTES = ECDSA_PUBLIC_KEY_BYTES + ECDSA_NONCE_BYTES;
const E2EE_AUTH_TAG_BYTES = 16;
const ED25519_HKDF_INFO = utf8('ed25519_encryption');
const ECDSA_HKDF_INFO = utf8('ecdsa_encryption');

type Ed25519E2eeClientKeyPair = {
  readonly signingAlgo: 'ed25519';
  readonly publicKey: string;
  readonly x25519SecretKey: Uint8Array;
};

type EcdsaE2eeClientKeyPair = {
  readonly signingAlgo: 'ecdsa';
  /** A 64-byte uncompressed secp256k1 X || Y public key. */
  readonly publicKey: string;
  readonly privateKey: string;
};

export type E2eeClientKeyPair =
  Ed25519E2eeClientKeyPair | EcdsaE2eeClientKeyPair;

/** Internal request encryption context; legacy callers omit associatedData. */
export type E2eeEncryptionKey = E2eeModelKey & {
  readonly associatedData?: Uint8Array;
};

/** Canonical reply public key bytes used in v3/v4 AAD. */
export function canonicalE2eePublicKey(key: E2eeModelKey): Uint8Array {
  if (key.signingAlgo === 'ecdsa') {
    return ethers.getBytes(toEcdsaPublicKey(key.publicKey));
  }
  const publicKey = hexToBuffer(key.publicKey, 'replyPublicKey');
  toX25519PublicKey(key.publicKey);
  return new Uint8Array(publicKey);
}

/** Routing uses X || Y without the SEC1 format byte for ECDSA. */
export function modelKeyPin(key: ModelKey): string {
  const bytes = canonicalE2eePublicKey(key);
  const raw = key.signingAlgo === 'ecdsa' ? bytes.subarray(1) : bytes;
  return Buffer.from(raw).toString('hex');
}

/** Build the canonical reply-key prefix for v3 field AAD. */
export function buildE2eeRequestAad(replyKey: E2eeModelKey): Uint8Array {
  const publicKey = canonicalE2eePublicKey(replyKey);
  return Buffer.concat([
    Buffer.from('nearai-e2ee-request-v3', 'utf8'),
    Buffer.from([replyKey.signingAlgo === 'ecdsa' ? 1 : 2]),
    Buffer.from(publicKey),
  ]);
}

export function buildE2eeFieldAad(aad: Uint8Array, field: string): Uint8Array {
  return aad.length === 0
    ? aad
    : Buffer.concat([aad, Buffer.from([0]), utf8(field)]);
}

type EncryptE2eeTextParams = {
  readonly plaintext: string;
  readonly modelKey: E2eeEncryptionKey;
};

type DecryptE2eeTextParams = {
  readonly associatedData?: Uint8Array;
  readonly ciphertext: string;
  readonly clientKeyPair: E2eeClientKeyPair;
  readonly field: string;
};

/** Create a fresh client key pair for the selected E2EE protocol. */
export function createE2eeClientKeyPair(
  signingAlgo: SigningAlgo = 'ed25519',
): E2eeClientKeyPair {
  if (signingAlgo === 'ecdsa') {
    const privateKey = `0x${Buffer.from(nacl.randomBytes(E2EE_KEY_BYTES)).toString('hex')}`;
    const signingKey = new ethers.SigningKey(privateKey);
    return {
      signingAlgo,
      publicKey: signingKey.publicKey.slice(4),
      privateKey,
    };
  }

  const keyPair = nacl.sign.keyPair();
  const x25519SecretKey = ed2curve.convertSecretKey(keyPair.secretKey);
  if (x25519SecretKey === null) {
    throw new VerificationError({ code: 'e2ee.model_public_key_invalid' });
  }
  return {
    signingAlgo,
    publicKey: Buffer.from(keyPair.publicKey).toString('hex'),
    x25519SecretKey,
  };
}

type EncryptE2eeBytesParams = {
  readonly plaintext: Uint8Array;
  readonly modelKey: E2eeEncryptionKey;
};

type DecryptE2eeBytesParams = {
  readonly associatedData?: Uint8Array;
  readonly ciphertext: string;
  readonly clientKeyPair: E2eeClientKeyPair;
  readonly field: string;
};

export type EncryptedE2eeBytes = {
  readonly ciphertext: string;
  readonly sharedSecret: Uint8Array;
};

export type DecryptedE2eeBytes = {
  readonly plaintext: Uint8Array;
  readonly sharedSecret: Uint8Array;
};

/** Encrypt raw bytes for a quote-bound model E2EE key and return the ECDH shared secret. */
export function encryptE2eeBytesWithSharedSecret({
  plaintext,
  modelKey,
}: EncryptE2eeBytesParams): EncryptedE2eeBytes {
  return modelKey.signingAlgo === 'ed25519'
    ? encryptEd25519BytesWithSharedSecret({
        plaintext,
        publicKey: modelKey.publicKey,
        associatedData: modelKey.associatedData,
      })
    : encryptEcdsaBytesWithSharedSecret({
        plaintext,
        publicKey: modelKey.publicKey,
        associatedData: modelKey.associatedData,
      });
}

/** Encrypt raw bytes for a quote-bound model E2EE key. */
export function encryptE2eeBytes(params: EncryptE2eeBytesParams): string {
  return encryptE2eeBytesWithSharedSecret(params).ciphertext;
}

/** Decrypt raw bytes produced by the selected E2EE protocol and return the ECDH shared secret. */
export function decryptE2eeBytesWithSharedSecret({
  ciphertext,
  clientKeyPair,
  field,
  associatedData,
}: DecryptE2eeBytesParams): DecryptedE2eeBytes {
  try {
    return clientKeyPair.signingAlgo === 'ed25519'
      ? decryptEd25519BytesWithSharedSecret({
          ciphertext,
          clientKeyPair,
          field,
          associatedData,
        })
      : decryptEcdsaBytesWithSharedSecret({
          ciphertext,
          clientKeyPair,
          field,
          associatedData,
        });
  } catch (cause) {
    throw new VerificationError(
      {
        code: 'e2ee.decryption_failed',
        details: { field },
      },
      { cause },
    );
  }
}

/** Decrypt raw bytes produced by the selected E2EE protocol. */
export function decryptE2eeBytes(params: DecryptE2eeBytesParams): Uint8Array {
  return decryptE2eeBytesWithSharedSecret(params).plaintext;
}

/** Derive a 32-byte key with HKDF-SHA256. */
export function deriveHkdfSha256({
  ikm,
  salt,
  info,
  length = E2EE_KEY_BYTES,
}: {
  readonly ikm: Uint8Array;
  readonly salt?: Uint8Array;
  readonly info: Uint8Array;
  readonly length?: number;
}): Uint8Array {
  return hkdf(sha256, ikm, salt, info, length);
}

/** Return the symmetric AEAD nonce length in bytes for a signing suite. */
export function symmetricNonceBytes(signingAlgo: SigningAlgo): number {
  return signingAlgo === 'ecdsa' ? ECDSA_NONCE_BYTES : ED25519_NONCE_BYTES;
}

/** Encrypt with the suite's symmetric AEAD (AES-256-GCM for ECDSA, XChaCha20-Poly1305 for Ed25519). */
export function encryptE2eeSymmetric({
  signingAlgo,
  key,
  nonce,
  plaintext,
  associatedData,
}: {
  readonly signingAlgo: SigningAlgo;
  readonly key: Uint8Array;
  readonly nonce?: Uint8Array;
  readonly plaintext: Uint8Array;
  readonly associatedData?: Uint8Array;
}): { readonly nonce: Uint8Array; readonly ciphertextWithTag: Uint8Array } {
  const expectedNonceLen = symmetricNonceBytes(signingAlgo);
  const actualNonce = nonce ?? nacl.randomBytes(expectedNonceLen);
  if (
    key.length !== E2EE_KEY_BYTES ||
    actualNonce.length !== expectedNonceLen
  ) {
    throw new Error('Invalid symmetric E2EE key or nonce length');
  }
  const ciphertextWithTag =
    signingAlgo === 'ecdsa'
      ? gcm(key, actualNonce, associatedData).encrypt(plaintext)
      : xchacha20poly1305(key, actualNonce, associatedData).encrypt(plaintext);
  return {
    nonce: new Uint8Array(actualNonce),
    ciphertextWithTag: new Uint8Array(ciphertextWithTag),
  };
}

/** Decrypt with the suite's symmetric AEAD. */
export function decryptE2eeSymmetric({
  signingAlgo,
  key,
  nonce,
  ciphertextWithTag,
  associatedData,
  field,
}: {
  readonly signingAlgo: SigningAlgo;
  readonly key: Uint8Array;
  readonly nonce: Uint8Array;
  readonly ciphertextWithTag: Uint8Array;
  readonly associatedData?: Uint8Array;
  readonly field: string;
}): Uint8Array {
  const expectedNonceLen = symmetricNonceBytes(signingAlgo);
  if (
    key.length !== E2EE_KEY_BYTES ||
    nonce.length !== expectedNonceLen ||
    ciphertextWithTag.length < E2EE_AUTH_TAG_BYTES
  ) {
    throw new VerificationError({
      code: 'e2ee.decryption_failed',
      details: { field },
    });
  }
  try {
    return signingAlgo === 'ecdsa'
      ? gcm(key, nonce, associatedData).decrypt(ciphertextWithTag)
      : xchacha20poly1305(key, nonce, associatedData).decrypt(
          ciphertextWithTag,
        );
  } catch (cause) {
    throw new VerificationError(
      {
        code: 'e2ee.decryption_failed',
        details: { field },
      },
      { cause },
    );
  }
}

/** Encrypt one UTF-8 field for a quote-bound model E2EE key. */
export function encryptE2eeText({
  plaintext,
  modelKey,
}: EncryptE2eeTextParams): string {
  return encryptE2eeBytes({ plaintext: utf8(plaintext), modelKey });
}

/** Decrypt one UTF-8 field produced by the selected E2EE protocol. */
export function decryptE2eeText({
  ciphertext,
  clientKeyPair,
  field,
  associatedData,
}: DecryptE2eeTextParams): string {
  // The server represents an encrypted empty field as an empty string rather
  // than an envelope. Preserve that protocol value without treating it as a
  // malformed ciphertext.
  if (ciphertext === '') {
    return '';
  }
  try {
    const plaintext = decryptE2eeBytes({
      ciphertext,
      clientKeyPair,
      field,
      associatedData,
    });
    return new TextDecoder('utf-8', { fatal: true }).decode(plaintext);
  } catch (cause) {
    if (cause instanceof VerificationError) throw cause;
    throw new VerificationError(
      {
        code: 'e2ee.decryption_failed',
        details: { field },
      },
      { cause },
    );
  }
}

type EncryptProtocolBytesParams = {
  readonly associatedData?: Uint8Array | undefined;
  readonly plaintext: Uint8Array;
  readonly publicKey: string;
};

function assertNonZeroSharedSecret(sharedSecret: Uint8Array): void {
  let acc = 0;
  for (let i = 0; i < sharedSecret.length; i += 1) {
    acc |= sharedSecret[i] ?? 0;
  }
  if (acc === 0) {
    throw new Error('Non-contributory X25519 shared secret');
  }
}

function encryptEd25519BytesWithSharedSecret({
  plaintext,
  publicKey,
  associatedData,
}: EncryptProtocolBytesParams): EncryptedE2eeBytes {
  const recipientX25519PublicKey = toX25519PublicKey(publicKey);
  const ephemeralSecretKey = nacl.randomBytes(E2EE_KEY_BYTES);
  const ephemeralPublicKey = nacl.scalarMult.base(ephemeralSecretKey);
  const nonce = nacl.randomBytes(ED25519_NONCE_BYTES);
  const sharedSecret = nacl.scalarMult(
    ephemeralSecretKey,
    recipientX25519PublicKey,
  );
  assertNonZeroSharedSecret(sharedSecret);
  const encryptionKey = deriveE2eeKey({
    sharedSecret,
    info: ED25519_HKDF_INFO,
  });
  const ciphertext = xchacha20poly1305(
    encryptionKey,
    nonce,
    associatedData,
  ).encrypt(plaintext);

  return {
    ciphertext: Buffer.concat([
      Buffer.from(ephemeralPublicKey),
      Buffer.from(nonce),
      Buffer.from(ciphertext),
    ]).toString('hex'),
    sharedSecret: new Uint8Array(sharedSecret),
  };
}

function encryptEcdsaBytesWithSharedSecret({
  plaintext,
  publicKey,
  associatedData,
}: EncryptProtocolBytesParams): EncryptedE2eeBytes {
  const recipientPublicKey = toEcdsaPublicKey(publicKey);
  const ephemeralPrivateKey = `0x${Buffer.from(nacl.randomBytes(E2EE_KEY_BYTES)).toString('hex')}`;
  const ephemeralKey = new ethers.SigningKey(ephemeralPrivateKey);
  const nonce = nacl.randomBytes(ECDSA_NONCE_BYTES);
  const sharedSecret = ecdsaSharedSecret({
    privateKey: ephemeralPrivateKey,
    publicKey: recipientPublicKey,
  });
  const encryptionKey = deriveE2eeKey({
    sharedSecret,
    info: ECDSA_HKDF_INFO,
  });
  const ciphertext = gcm(encryptionKey, nonce, associatedData).encrypt(
    plaintext,
  );

  return {
    ciphertext: Buffer.concat([
      Buffer.from(ephemeralKey.publicKey.slice(2), 'hex'),
      Buffer.from(nonce),
      Buffer.from(ciphertext),
    ]).toString('hex'),
    sharedSecret: new Uint8Array(sharedSecret),
  };
}

type DecryptProtocolBytesParams<TClientKeyPair extends E2eeClientKeyPair> = {
  readonly associatedData?: Uint8Array | undefined;
  readonly ciphertext: string;
  readonly clientKeyPair: TClientKeyPair;
  readonly field: string;
};

function decryptEd25519BytesWithSharedSecret({
  ciphertext,
  clientKeyPair,
  field,
  associatedData,
}: DecryptProtocolBytesParams<Ed25519E2eeClientKeyPair>): DecryptedE2eeBytes {
  const envelope = hexToBuffer(ciphertext, field);
  if (envelope.length < ED25519_ENVELOPE_PREFIX_BYTES + E2EE_AUTH_TAG_BYTES) {
    throw new Error('E2EE envelope is too short');
  }
  const ephemeralPublicKey = envelope.subarray(0, E2EE_KEY_BYTES);
  const nonce = envelope.subarray(
    E2EE_KEY_BYTES,
    ED25519_ENVELOPE_PREFIX_BYTES,
  );
  const encrypted = envelope.subarray(ED25519_ENVELOPE_PREFIX_BYTES);
  const sharedSecret = nacl.scalarMult(
    clientKeyPair.x25519SecretKey,
    ephemeralPublicKey,
  );
  assertNonZeroSharedSecret(sharedSecret);
  const decryptionKey = deriveE2eeKey({
    sharedSecret,
    info: ED25519_HKDF_INFO,
  });
  return {
    plaintext: xchacha20poly1305(decryptionKey, nonce, associatedData).decrypt(
      encrypted,
    ),
    sharedSecret: new Uint8Array(sharedSecret),
  };
}

function decryptEcdsaBytesWithSharedSecret({
  ciphertext,
  clientKeyPair,
  field,
  associatedData,
}: DecryptProtocolBytesParams<EcdsaE2eeClientKeyPair>): DecryptedE2eeBytes {
  const envelope = hexToBuffer(ciphertext, field);
  if (envelope.length < ECDSA_ENVELOPE_PREFIX_BYTES + E2EE_AUTH_TAG_BYTES) {
    throw new Error('E2EE envelope is too short');
  }
  const ephemeralPublicKey = envelope.subarray(0, ECDSA_PUBLIC_KEY_BYTES);
  if (ephemeralPublicKey[0] !== 0x04) {
    throw new Error('ECDSA ephemeral public key is not uncompressed');
  }
  const nonce = envelope.subarray(
    ECDSA_PUBLIC_KEY_BYTES,
    ECDSA_ENVELOPE_PREFIX_BYTES,
  );
  const encrypted = envelope.subarray(ECDSA_ENVELOPE_PREFIX_BYTES);
  const sharedSecret = ecdsaSharedSecret({
    privateKey: clientKeyPair.privateKey,
    publicKey: `0x${ephemeralPublicKey.toString('hex')}`,
  });
  const decryptionKey = deriveE2eeKey({
    sharedSecret,
    info: ECDSA_HKDF_INFO,
  });
  return {
    plaintext: gcm(decryptionKey, nonce, associatedData).decrypt(encrypted),
    sharedSecret: new Uint8Array(sharedSecret),
  };
}

function toX25519PublicKey(publicKey: string): Uint8Array {
  const ed25519PublicKey = hexToBuffer(publicKey, 'modelSigningPublicKey');
  if (ed25519PublicKey.length !== E2EE_KEY_BYTES) {
    throw new VerificationError({ code: 'e2ee.model_public_key_invalid' });
  }
  const x25519PublicKey = ed2curve.convertPublicKey(ed25519PublicKey);
  if (x25519PublicKey === null) {
    throw new VerificationError({ code: 'e2ee.model_public_key_invalid' });
  }
  return x25519PublicKey;
}

function toEcdsaPublicKey(publicKey: string): string {
  const bytes = hexToBuffer(publicKey, 'modelSigningPublicKey');
  if (bytes.length === ECDSA_RAW_PUBLIC_KEY_BYTES) {
    return `0x04${bytes.toString('hex')}`;
  }
  if (bytes.length === ECDSA_PUBLIC_KEY_BYTES && bytes[0] === 0x04) {
    return `0x${bytes.toString('hex')}`;
  }
  throw new VerificationError({ code: 'e2ee.model_public_key_invalid' });
}

type DeriveE2eeKeyParams = {
  readonly sharedSecret: Uint8Array;
  readonly info: Uint8Array;
};

function deriveE2eeKey({
  sharedSecret,
  info,
}: DeriveE2eeKeyParams): Uint8Array {
  return hkdf(sha256, sharedSecret, undefined, info, E2EE_KEY_BYTES);
}

type EcdsaSharedSecretParams = {
  readonly privateKey: string;
  readonly publicKey: string;
};

/** The legacy ECDSA protocol uses the X coordinate of the shared point. */
function ecdsaSharedSecret({
  privateKey,
  publicKey,
}: EcdsaSharedSecretParams): Uint8Array {
  const sharedPoint = ethers.getBytes(
    new ethers.SigningKey(privateKey).computeSharedSecret(publicKey),
  );
  return sharedPoint.subarray(1, E2EE_KEY_BYTES + 1);
}
