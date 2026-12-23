import type { VerifiedCompletionResult } from '../types/inference-client';
import { invalidInput } from '../utils/errors';
import {
  type Receipts,
  type ResponseRecord,
  retainResponse,
  verifyRecord,
} from './records';

/** Opaque handle for a single standalone inference call, including its retries. */
export interface ResponseReceipt extends Receipt {}

class Receipt {
  #record?: ResponseRecord;

  static claim(receipt: Receipt): Pick<Receipts, 'generation' | 'register'> {
    if (!(receipt instanceof Receipt) || receipt.#record) {
      throw invalidInput({
        field: 'receipt',
        reason: 'unsupported_value',
        expected: 'a fresh receipt from createResponseReceipt()',
      });
    }
    const record: ResponseRecord = {};
    receipt.#record = record;
    return {
      generation: 0,
      register(captured) {
        retainResponse(record, captured);
      },
    };
  }

  static verify(receipt: Receipt) {
    return verifyRecord(
      receipt instanceof Receipt ? receipt.#record : undefined,
    );
  }
}

/** Pass the receipt in the inference options to retain the signed exchange. */
export function createResponseReceipt(): ResponseReceipt {
  return new Receipt();
}

export const claimReceipt = Receipt.claim;

/** Verify a standalone response after consuming its body or stream. */
export function verifyResponse(
  receipt: ResponseReceipt,
): Promise<VerifiedCompletionResult> {
  return Receipt.verify(receipt);
}
