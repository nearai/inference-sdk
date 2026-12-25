import { sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { type PqSigningAlgo, pqKeys } from '../utils/algorithms';
import { VerificationError } from '../utils/errors';

export type PqModelKeys = {
  algorithm: PqSigningAlgo;
  model: string;
  encryption: Uint8Array;
  signing: Uint8Array;
};

export function encodeModelKeys({
  algorithm,
  model,
  encryption,
  signing,
}: PqModelKeys) {
  const { suiteId: suite, publicKeyBytes } = pqKeys[algorithm];
  const name = utf8ToBytes(model);
  if (
    name.length === 0 ||
    name.length > 0xffffffff ||
    /[\ud800-\udfff]/u.test(model) ||
    encryption.length !== 1216 ||
    signing.length !== publicKeyBytes
  ) {
    throw new VerificationError({ code: 'binding.model_public_key_mismatch' });
  }

  const length = new Uint8Array(4);
  new DataView(length.buffer).setUint32(0, name.length);
  const data = concatBytes(
    utf8ToBytes(`nearai-ephemeral-xwing-${algorithm}-model-key-v1\0`),
    encryption,
    signing,
    length,
    name,
  );
  return { suite, data };
}

/** Compute a routing pin for keys already authenticated by the caller. */
export function modelKeyPin(keys: PqModelKeys): string {
  return encodePin(encodeModelKeys(keys));
}

export function encodePin({
  suite,
  data,
}: ReturnType<typeof encodeModelKeys>): string {
  const bundle = sha512(
    concatBytes(utf8ToBytes('nearai-e2ee-bundle-v1\0'), data),
  );
  return bytesToHex(concatBytes(Uint8Array.of(suite), bundle));
}
