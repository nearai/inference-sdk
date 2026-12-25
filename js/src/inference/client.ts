import type { ProviderOptions } from '../cloud-api/inference/provider';
import type { Receipts } from '../receipts/records';
import { bindReceipt, type CapturedResponse } from '../receipts/verify';
import type { Sessions } from '../session/deployment';
import { isVerificationError } from '../utils/errors';
import { createSender, type RequestTarget, type SendOptions } from './execute';
import type { InferenceConfig } from './options';

type ClientInvocation = SendOptions & {
  saveReceipt?: (record: CapturedResponse) => void;
};

export class Inference {
  #sessions: Sessions;
  #receipts?: Receipts;
  #execute;
  readonly provider: ProviderOptions;

  constructor(
    config: InferenceConfig,
    sessions: Sessions,
    receipts?: Receipts,
  ) {
    this.#sessions = sessions;
    this.#receipts = receipts;
    this.#execute = createSender(config);
    this.provider = {
      cloud: config.cloud,
      startRequest: () => {
        const saveReceipt = this.#receipts?.recorder();
        return (request, deadline) =>
          this.send(request, { source: 'provider', deadline, saveReceipt });
      },
    };
  }

  send(request: Request, invocation: ClientInvocation) {
    const saveReceipt = invocation.saveReceipt ?? this.#receipts?.recorder();
    return this.#execute(request, {
      ...invocation,
      target: (model, signal, pinModelKey) =>
        this.#requestTarget(model, signal, pinModelKey, saveReceipt),
    });
  }

  async #requestTarget(
    model: string,
    signal: AbortSignal,
    pinModelKey: boolean,
    saveReceipt: ClientInvocation['saveReceipt'],
  ): Promise<RequestTarget> {
    const session = await this.#sessions.forRequest(model, signal, pinModelKey);
    return {
      fetch: async (input, init) => {
        try {
          return await session.fetch(input, init);
        } catch (error) {
          if (
            isVerificationError(error) &&
            error.failure.code === 'binding.spki_fingerprint_mismatch'
          )
            this.#sessions.invalidate(model, session);
          throw error;
        }
      },
      modelKey: session.route?.modelKey,
      recordExchange: saveReceipt
        ? (exchange, policy) =>
            saveReceipt({ ...exchange, binding: bindReceipt(session, policy) })
        : undefined,
      rejectKey: session.route?.ephemeral
        ? () => this.#sessions.rejectKey(model, session)
        : undefined,
    };
  }
}
