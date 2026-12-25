import { resolveCloudApiOptions } from '../cloud-api/connection';
import { getCompletionSignature } from '../cloud-api/signature';
import type { ModelKey } from '../inference/model-key';
import type { SigningAlgo } from '../types/attestation-common';
import type { CompletionSignature } from '../types/chat';
import type { CloudApiOptions } from '../types/cloud-api';
import type { VerifiedCompletionResult } from '../types/inference-client';
import type {
  VerifiedGatewayAttestation,
  VerifiedModelAttestation,
} from '../types/verification';
import { ApiError, invalidInput } from '../utils/errors';
import type { RecordExchange } from './capture';
import {
  type SignerPolicy,
  verifyCapturedResponse,
  type WireExchange,
} from './verify';

export type VerifyResponseOptions = CloudApiOptions & {
  gateway: VerifiedGatewayAttestation;
  models?: readonly VerifiedModelAttestation[];
  /** Verify locally with this signature. Omit it to fetch the signature by receipt ID. */
  signature?: CompletionSignature;
};

/** One standalone request, including its retries. */
export interface ResponseReceipt extends Receipt {}

type Capture = WireExchange & {
  signerPolicy: SignerPolicy;
  modelKey?: ModelKey;
  ephemeral: boolean;
  signingAlgo?: SigningAlgo;
};

class Receipt {
  #claimed = false;
  #record?: Capture | { id: string; cause: unknown };

  /** The response ID used for signature lookup. Read it after consuming the response. */
  get id(): string {
    return this.#requireRecord().id;
  }

  #requireRecord() {
    if (!this.#record) throw new ApiError({ code: 'api.completion_not_found' });
    return this.#record;
  }

  static claim(
    receipt: Receipt,
    modelKey: ModelKey | undefined,
    ephemeral: boolean,
    signingAlgo?: SigningAlgo,
  ): RecordExchange {
    if (!(receipt instanceof Receipt) || receipt.#claimed) {
      throw invalidInput({
        field: 'receipt',
        reason: 'unsupported_value',
        expected: 'a fresh receipt from createResponseReceipt()',
      });
    }
    receipt.#claimed = true;
    return (exchange, signerPolicy) => {
      receipt.#record = {
        ...exchange,
        signerPolicy,
        modelKey,
        ephemeral,
        signingAlgo,
      };
      // On failure release the captured bytes but keep the ID and original error.
      const { id, responseBody } = exchange;
      void responseBody.catch((cause: unknown) => {
        receipt.#record = { id, cause };
      });
    };
  }

  static async verify(receipt: Receipt, options: VerifyResponseOptions) {
    const capture = receipt.#requireRecord();
    if ('cause' in capture) throw capture.cause;
    const { gateway, models = [], signature, ...connection } = options;
    const { signerPolicy, modelKey, ephemeral } = capture;
    return verifyCapturedResponse(
      {
        ...capture,
        binding: {
          signingAlgo: capture.signingAlgo ?? gateway.signer.signingAlgo,
          gateway,
          model:
            signerPolicy === 'gatewayOrModel'
              ? { key: modelKey, reports: models, ephemeral }
              : undefined,
          fetchSignature: (query) =>
            getCompletionSignature(
              resolveCloudApiOptions(connection),
              query,
              !!capture.context,
            ),
        },
      },
      signature,
    );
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
