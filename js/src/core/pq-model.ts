import { sha512 } from '@noble/hashes/sha512';
import { bytesToHex, concatBytes, utf8ToBytes } from '@noble/hashes/utils';
import { VerificationError } from '../utils/errors';

export type PQModelBinding = {
  algorithm: 'ml-dsa-65' | 'ml-dsa-87';
  model: string;
  encryption: Uint8Array;
  signing: Uint8Array;
  nonce: Uint8Array;
  tls?: Uint8Array;
  reportData: Uint8Array;
};

type ModelKeys = Pick<
  PQModelBinding,
  'algorithm' | 'model' | 'encryption' | 'signing'
>;

function encodeModelKeys({ algorithm, model, encryption, signing }: ModelKeys) {
  const suite =
    algorithm === 'ml-dsa-65' ? 3 : algorithm === 'ml-dsa-87' ? 4 : 0;
  const name = utf8ToBytes(model);
  if (
    !suite ||
    name.length === 0 ||
    name.length > 0xffffffff ||
    /[\ud800-\udfff]/u.test(model) ||
    encryption.length !== 1216 ||
    signing.length !== (suite === 3 ? 1952 : 2592)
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
export function modelKeyPin(keys: ModelKeys): string {
  return encodePin(encodeModelKeys(keys));
}

function encodePin({
  suite,
  data,
}: ReturnType<typeof encodeModelKeys>): string {
  const bundle = sha512(
    concatBytes(utf8ToBytes('nearai-e2ee-bundle-v1\0'), data),
  );
  return bytesToHex(concatBytes(Uint8Array.of(suite), bundle));
}

/** Verify both keys against authenticated quote bytes and return the v4 pin. */
export function verifyPQModelBinding(input: PQModelBinding): string {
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
