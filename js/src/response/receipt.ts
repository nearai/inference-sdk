import { resolveCloudApiOptions } from '../cloud-api/connection';
import { getCompletionSignature } from '../cloud-api/signature';
import type { ModelKey } from '../encryption/model-key';
import type { SigningAlgo } from '../types/attestation-common';
import type { CompletionSignature } from '../types/chat';
import type { CloudApiOptions } from '../types/cloud-api';
import type { VerifiedCompletionResult } from '../types/response';
import type {
  VerifiedGatewayAttestation,
  VerifiedModelAttestation,
} from '../types/verification';
import { isPqAlgorithm } from '../utils/algorithms';
import { ApiError, invalidInput, VerificationError } from '../utils/errors';
import type { RecordExchange } from './capture';
import {
  type SignerPolicy,
  verifyCapturedResponse,
  type WireExchange,
} from './verify';

export type VerifyResponseOptions = CloudApiOptions & {
  gateway: VerifiedGatewayAttestation;
  models?: readonly VerifiedModelAttestation[];
  /** Supply a signature for local verification or omit it to fetch by ID. */
  signature?: CompletionSignature;
};

type RequestIdentity = { modelKey?: ModelKey; signingAlgo?: SigningAlgo };
type RecordedExchange = WireExchange &
  RequestIdentity & { signerPolicy: SignerPolicy };
type FailedExchange = { id: string; cause: unknown };

/** A standalone receipt belongs to one request, including its retries. */
export interface ResponseReceipt extends Receipt {}

class Receipt {
  #claimed = false;
  #exchange?: RecordedExchange | FailedExchange;

  /** Read the response ID after consuming the response. */
  get id(): string {
    return this.#read().id;
  }

  #read() {
    if (!this.#exchange)
      throw new ApiError({ code: 'api.completion_not_found' });
    return this.#exchange;
  }

  static claim(receipt: Receipt, identity: RequestIdentity): RecordExchange {
    if (!(receipt instanceof Receipt) || receipt.#claimed)
      throw invalidInput({
        field: 'receipt',
        reason: 'unsupported_value',
        expected: 'a fresh receipt from createResponseReceipt()',
      });
    receipt.#claimed = true;
    return (exchange, signerPolicy) => {
      receipt.#exchange = { ...exchange, ...identity, signerPolicy };
      const { id } = exchange;
      void exchange.responseBody.catch((cause: unknown) => {
        receipt.#exchange = { id, cause };
      });
    };
  }

  static async verify(
    receipt: ResponseReceipt,
    options: VerifyResponseOptions,
  ): Promise<VerifiedCompletionResult> {
    const exchange = receipt.#read();
    if ('cause' in exchange) throw exchange.cause;
    const { gateway, models = [], signature, ...connection } = options;
    const { modelKey, signerPolicy, signingAlgo } = exchange;
    const algorithm = gateway.signer.signingAlgo;
    // Only classical requests can defer algorithm selection until verification.
    if (
      signingAlgo === undefined
        ? isPqAlgorithm(algorithm)
        : signingAlgo !== algorithm
    )
      throw new VerificationError({ code: 'signature.signer_mismatch' });
    return verifyCapturedResponse(
      {
        ...exchange,
        binding: {
          gateway,
          reports: models,
          modelKey,
          signerPolicy,
          signingAlgo: algorithm,
        },
        fetchSignature: (query) =>
          getCompletionSignature(
            resolveCloudApiOptions(connection),
            query,
            !!exchange.context,
          ),
      },
      signature,
    );
  }
}

export const claimReceipt = Receipt.claim;
export function createResponseReceipt(): ResponseReceipt {
  return new Receipt();
}

export async function verifyResponse(
  receipt: ResponseReceipt,
  options: VerifyResponseOptions,
): Promise<VerifiedCompletionResult> {
  return Receipt.verify(receipt, options);
}
