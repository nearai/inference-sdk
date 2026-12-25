import * as v from 'valibot';
import { mergeCloudApiRequestHeaders } from '../cloud-api/connection';
import { dispatch } from '../cloud-api/inference/attempt';
import type { RecordExchange } from '../receipts/capture';
import { limitResponseBody } from '../transport/body';
import { retryRequest } from '../transport/retry';
import { parseJsonBytes } from '../utils/common';
import { ApiError } from '../utils/errors';
import { createRouter, type Endpoint } from './endpoints';
import { isPqModelKey, type ModelKey } from './model-key';
import type { Operation, Reply, RequestConfig } from './protocol';

export type RequestTarget = {
  fetch: typeof globalThis.fetch;
  modelKey?: ModelKey;
  recordExchange?: RecordExchange;
  rejectKey?: () => void;
};

export type SendOptions = {
  source: 'provider' | 'fetch';
  maxRetries?: number;
  deadline?: AbortSignal;
  headers?: Headers;
};

type Invocation = SendOptions & {
  target: (
    model: string,
    signal: AbortSignal,
    pinModelKey: boolean,
  ) => RequestTarget | Promise<RequestTarget>;
};

// Provider calls retry the native SDK operation. Raw fetch retries the wire request here.
export function createSender(config: RequestConfig) {
  const route = createRouter(config);
  return async function send(request: Request, call: Invocation) {
    const endpoint = route(request);
    const headers =
      call.headers ??
      mergeCloudApiRequestHeaders({
        configuration: config.cloud.request,
        requestHeaders: request.headers,
      });
    const operation = await endpoint.parse({
      request,
      headers,
      config,
      source: call.source,
      encryptedPath: endpoint.encryptedPath,
    });
    const { signal } = request;
    const reply = await retryRequest(call.maxRetries ?? 0, signal, () =>
      sendOnce(endpoint, operation, signal, call),
    );
    return operation.receive(reply);
  };
}

async function sendOnce(
  endpoint: Endpoint,
  operation: Operation,
  signal: AbortSignal,
  call: Invocation,
): Promise<Reply> {
  const target = await call.target(
    operation.model,
    signal,
    endpoint.pinModelKey,
  );
  signal.throwIfAborted();
  const { request, requestBody, decryptResponse, context } =
    await operation.prepare(endpoint.pinModelKey ? target.modelKey : undefined);
  const response = await dispatch(
    target.fetch,
    request,
    operation.resource,
    call.deadline,
  );
  const pqKey = target.modelKey && isPqModelKey(target.modelKey);
  if ((target.rejectKey || pqKey) && (await isKeyRejected(response))) {
    target.rejectKey?.();
    // A rejected PQ key is retired. Only a new call may select another key.
    if (pqKey) {
      void response.body?.cancel().catch(() => undefined);
      throw new ApiError({
        code: 'api.http_status',
        details: { resource: operation.resource, status: response.status },
        retryable: false,
      });
    }
  }
  const { recordExchange } = target;
  return {
    response,
    signal,
    decryptResponse,
    receipt: recordExchange
      ? {
          requestBody,
          context,
          signerPolicy: endpoint.signerPolicy,
          recordExchange,
        }
      : undefined,
  };
}

const rejectedKey = v.object({
  error: v.object({
    code: v.picklist(['stale_model_key', 'ephemeral_replica_unavailable']),
  }),
});

async function isKeyRejected(response: Response) {
  if (![409, 429, 503].includes(response.status)) return false;
  const body: unknown = await limitResponseBody(response.clone(), 64 << 10)
    .arrayBuffer()
    .then(parseJsonBytes)
    .catch(() => undefined);
  if (!v.is(rejectedKey, body)) return false;
  return response.status === 409
    ? body.error.code === 'stale_model_key'
    : body.error.code === 'ephemeral_replica_unavailable';
}
