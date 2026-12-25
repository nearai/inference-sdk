import type { SigningAlgo } from '../types/attestation-common';
import { signingAddressBytes } from '../utils/algorithms';
import { hexToBuffer } from '../utils/common';
import { invalidInput } from '../utils/errors';

type ValidateApiSigningAddressParams = {
  readonly signingAddress: string;
  readonly signingAlgo?: SigningAlgo;
  readonly field: string;
};

export function validateApiSigningAddress({
  signingAddress,
  signingAlgo,
  field,
}: ValidateApiSigningAddressParams) {
  let address: ReturnType<typeof hexToBuffer>;
  try {
    address = hexToBuffer(signingAddress);
  } catch (cause) {
    throw invalidInput(
      {
        field,
        reason: 'invalid_hex',
        expected: 'a hexadecimal signing address',
      },
      cause,
    );
  }
  const allowedLengths =
    signingAlgo === undefined
      ? [20, 32, 64]
      : [signingAddressBytes[signingAlgo]];
  if (!allowedLengths.includes(address.length)) {
    const expected =
      allowedLengths.length === 1
        ? `${allowedLengths[0]}-byte hexadecimal signing address`
        : '20-, 32- or 64-byte hexadecimal signing address';
    throw invalidInput({
      field,
      reason: 'wrong_length',
      expected,
      actual: `${address.length} bytes`,
    });
  }
  return address;
}
