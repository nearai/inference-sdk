import { fetchCompletionSignature } from '../cloud-api/signature';
import type { CloudApiOptions } from '../types/cloud-api';
import type { E2eeModelKey } from '../types/e2ee';
import type { VerifiedCompletionResult } from '../types/inference-client';
import type {
  VerifiedGatewayAttestation,
  VerifiedModelAttestation,
} from '../types/verification';
import { ApiError, invalidInput } from '../utils/errors';
import {
  type SignerPolicy,
  verifyCapturedResponse,
  type WireExchange,
} from './verify';

export type VerifyResponseOptions = CloudApiOptions & {
  gateway: VerifiedGatewayAttestation;
  models?: readonly VerifiedModelAttestation[];
};

/** One standalone request, including its retries. */
export interface ResponseReceipt extends Receipt {}

type Capture = WireExchange & {
  signerPolicy: SignerPolicy;
  modelKey?: E2eeModelKey;
  ephemeral: boolean;
};

class Receipt {
  #claimed = false;
  #capture?: Capture;
  #failure?: { cause: unknown };

  static claim(
    receipt: Receipt,
    modelKey: E2eeModelKey | undefined,
    ephemeral: boolean,
  ) {
    if (!(receipt instanceof Receipt) || receipt.#claimed) {
      throw invalidInput({
        field: 'receipt',
        reason: 'unsupported_value',
        expected: 'a fresh receipt from createResponseReceipt()',
      });
    }
    receipt.#claimed = true;
    return (exchange: WireExchange, signerPolicy: SignerPolicy) => {
      receipt.#capture = { ...exchange, signerPolicy, modelKey, ephemeral };
      // A stream can fail before the caller attempts verification.
      void exchange.responseBody.catch((cause: unknown) => {
        receipt.#capture = undefined;
        receipt.#failure = { cause };
      });
    };
  }

  static async verify(receipt: Receipt, options: VerifyResponseOptions) {
    if (receipt.#failure) throw receipt.#failure.cause;
    const capture = receipt.#capture;
    if (!capture) throw new ApiError({ code: 'api.completion_not_found' });
    const { gateway, models = [], ...connection } = options;
    const { signerPolicy, modelKey, ephemeral } = capture;
    return verifyCapturedResponse({
      ...capture,
      binding: {
        signingAlgo: gateway.signer.signingAlgo,
        gateway,
        model:
          signerPolicy === 'gatewayOrModel'
            ? { key: modelKey, reports: models, ephemeral }
            : undefined,
        fetchSignature: (query) =>
          fetchCompletionSignature({ ...connection, ...query }),
      },
    });
  }
}

export function createResponseReceipt(): ResponseReceipt {
  return new Receipt();
}

export const claimReceipt = Receipt.claim;

/** Check the recorded bytes against the supplied evidence after reading the response. */
export function verifyResponse(
  receipt: ResponseReceipt,
  options: VerifyResponseOptions,
): Promise<VerifiedCompletionResult> {
  return Receipt.verify(receipt, options);
}
