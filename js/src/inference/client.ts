import * as v from 'valibot';
import type { ProviderOptions } from '../cloud-api/inference/provider';
import type { Receipts } from '../receipts/records';
import { bindReceipt, type CapturedResponse } from '../receipts/verify';
import type { Sessions } from '../session/preflight';
import { parseJsonBytes } from '../utils/common';
import { createSender, type SendOptions } from './execute';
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
  register?: (record: CapturedResponse) => void;
};

export class Inference {
  private execute;
  readonly provider: ProviderOptions;
  constructor(
    config: InferenceConfig,
    private sessions: Sessions,
    private receipts?: Receipts,
  ) {
    this.execute = createSender(config);
    this.provider = {
      cloud: config.cloud,
      startRequest: () => {
        const register = this.recorder();
        return (request, deadline) =>
          this.send(request, { source: 'provider', deadline, register });
      },
    };
  }

  private recorder() {
    const receipts = this.receipts;
    if (!receipts) return;
    const generation = receipts.generation;
    return (record: CapturedResponse) => receipts.register(record, generation);
  }

  send(request: Request, invocation: ClientInvocation) {
    const register = invocation.register ?? this.recorder();
    return this.execute(request, {
      ...invocation,
      target: async (model, signal) => {
        const session = await this.sessions.forRequest(model, signal);
        return {
          fetch: session.fetch,
          modelKey: session.route?.modelKey,
          record: register
            ? (exchange, policy) =>
                register({ ...exchange, binding: bindReceipt(session, policy) })
            : undefined,
          onResponse: session.route?.ephemeral
            ? async (response) => {
                if (await isKeyRejected(response))
                  this.sessions.rejectKey(model, session);
              }
            : undefined,
        };
      },
    });
  }
}
