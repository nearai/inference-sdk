import { mergeCloudApiRequestHeaders } from '../cloud-api/connection';
import { dispatch } from '../cloud-api/inference/attempt';
import type { RecordExchange } from '../receipts/capture';
import { retryRequest } from '../transport/retry';
import { createRouter, type Endpoint } from './endpoints';
import type { ModelKey } from './model-key';
import type { Operation, Reply, RequestConfig } from './protocol';

export type RequestTarget = {
  fetch: typeof globalThis.fetch;
  modelKey?: ModelKey;
  recordExchange?: RecordExchange;
  onResponse?: (response: Response) => Promise<void>;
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
  const route = createRouter(config.cloud.baseUrl);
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
  const { request, requestBody, decryptResponse } = operation.prepare(
    endpoint.pinModelKey ? target.modelKey : undefined,
  );
  const response = await dispatch(
    target.fetch,
    request,
    operation.resource,
    call.deadline,
  );
  if (target.onResponse) await target.onResponse(response);
  const { recordExchange } = target;
  return {
    response,
    signal,
    decryptResponse,
    receipt: recordExchange
      ? { requestBody, signerPolicy: endpoint.signerPolicy, recordExchange }
      : undefined,
  };
}
