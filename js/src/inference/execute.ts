import { parseJsonBytes } from '../utils/common';
import * as v from 'valibot';
import type { Receipts } from '../receipts/records';
import { bindReceipt, type CapturedResponse } from '../receipts/verify';
import type { Sessions } from '../session/preflight';
import { mergeCloudApiRequestHeaders } from '../cloud-api/connection';
import type { ProviderOptions } from '../cloud-api/inference/provider';
import { dispatch } from '../cloud-api/inference/attempt';
import { retryRequest } from '../transport/retry';
import { createRouter } from './endpoints';
import type { InferenceConfig } from './options';
import type { Operation } from './protocol';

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

// Provider calls retry the native SDK operation. Raw fetch retries the wire request here.
type Invocation = {
  source: 'provider' | 'fetch';
  maxRetries?: number;
  deadline?: AbortSignal;
  headers?: Headers;
  register?: (record: CapturedResponse) => void;
};

export class Inference {
  private route;
  readonly provider: ProviderOptions;
  constructor(
    private config: InferenceConfig,
    private sessions: Sessions,
    private receipts?: Pick<Receipts, 'generation' | 'register'>,
  ) {
    this.route = createRouter(config.cloud.baseUrl);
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

  async send(request: Request, invocation: Invocation) {
    const endpoint = this.route(request);
    const {
      source,
      maxRetries = 0,
      deadline,
      register = this.recorder(),
    } = invocation;
    const headers =
      invocation.headers ??
      mergeCloudApiRequestHeaders({
        configuration: this.config.cloud.request,
        requestHeaders: request.headers,
      });
    const operation = await endpoint.parse({
      request,
      headers,
      config: this.config,
      source,
    });
    const { signal } = request;
    const { response, session, requestBody, decryptResponse } =
      await retryRequest(maxRetries, signal, () =>
        this.sendOnce(operation, signal, deadline),
      );
    const binding = bindReceipt(session, endpoint.signerPolicy);
    return operation.receive({
      response,
      signal,
      decryptResponse,
      register: register
        ? (id, responseBody) =>
            register({ id, requestBody, responseBody, binding })
        : undefined,
    });
  }

  private async sendOnce(
    operation: Operation,
    signal: AbortSignal,
    deadline?: AbortSignal,
  ) {
    const session = await this.sessions.forRequest(operation.model, signal);
    signal.throwIfAborted();
    const wire = operation.prepare(session.route);
    const response = await dispatch(
      session.fetch,
      wire.request,
      operation.resource,
      deadline,
    );
    if (session.route?.ephemeral && (await isKeyRejected(response)))
      this.sessions.rejectKey(operation.model, session);
    return {
      response,
      session,
      requestBody: wire.requestBody,
      decryptResponse: wire.decryptResponse,
    };
  }
}
