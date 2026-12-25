import { sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes } from '@noble/hashes/utils.js';
import {
  encodeModelKeys,
  encodePin,
  type PqModelKeys,
} from '../encryption/pq-model-key';
import { VerificationError } from '../utils/errors';

export type PqModelBinding = PqModelKeys & {
  nonce: Uint8Array;
  tls?: Uint8Array;
  reportData: Uint8Array;
};

/** Verify both keys against authenticated quote bytes and return the v4 pin. */
export function verifyPqModelBinding(input: PqModelBinding): string {
  const { nonce, tls, reportData } = input;
  if (nonce.length !== 32 || (tls !== undefined && tls.length !== 32))
    throw new VerificationError({ code: 'binding.model_public_key_mismatch' });
  const encoded = encodeModelKeys(input);
  const fingerprint = tls
    ? concatBytes(Uint8Array.of(1), tls)
    : Uint8Array.of(0);
  const digest = sha512(concatBytes(encoded.data, fingerprint, nonce));
  if (bytesToHex(digest) !== bytesToHex(reportData)) {
    throw new VerificationError({ code: 'binding.model_public_key_mismatch' });
  }

  return encodePin(encoded);
}
