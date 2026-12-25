import * as v from 'valibot';
import type { ProviderOptions } from '../cloud-api/inference/provider';
import type { Receipts } from '../receipts/records';
import { bindReceipt, type CapturedResponse } from '../receipts/verify';
import type { Sessions } from '../session/deployment';
import { parseJsonBytes } from '../utils/common';
import { createSender, type RequestTarget, type SendOptions } from './execute';
import type { InferenceConfig } from './options';

const rejectedKey = v.object({
  error: v.object({
    code: v.picklist(['stale_model_key', 'ephemeral_replica_unavailable']),
  }),
});

async function isKeyRejected(response: Response) {
  if (![409, 429, 503].includes(response.status)) return false;
  const body: unknown = await response
    .clone()
    .arrayBuffer()
    .then(parseJsonBytes)
    .catch(() => undefined);
  return v.is(rejectedKey, body);
}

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
      target: (model, signal) =>
        this.#requestTarget(model, signal, saveReceipt),
    });
  }

  async #requestTarget(
    model: string,
    signal: AbortSignal,
    saveReceipt: ClientInvocation['saveReceipt'],
  ): Promise<RequestTarget> {
    const session = await this.#sessions.forRequest(model, signal);
    return {
      fetch: session.fetch,
      modelKey: session.route?.modelKey,
      recordExchange: saveReceipt
        ? (exchange, policy) =>
            saveReceipt({ ...exchange, binding: bindReceipt(session, policy) })
        : undefined,
      onResponse: session.route?.ephemeral
        ? async (response) => {
            if (await isKeyRejected(response))
              this.#sessions.rejectKey(model, session);
          }
        : undefined,
    };
  }
}
