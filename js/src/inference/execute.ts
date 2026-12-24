import { mergeCloudApiRequestHeaders } from '../cloud-api/connection';
import { dispatch } from '../cloud-api/inference/attempt';
import type { SignerPolicy, WireExchange } from '../receipts/verify';
import { retryRequest } from '../transport/retry';
import type { E2eeModelKey } from '../types/e2ee';
import { createRouter } from './endpoints';
import type { Operation, RequestConfig } from './protocol';

type Target = {
  fetch: typeof globalThis.fetch;
  modelKey?: E2eeModelKey;
  record?: (exchange: WireExchange, policy: SignerPolicy) => void;
  onResponse?: (response: Response) => Promise<void>;
};

export type SendOptions = {
  source: 'provider' | 'fetch';
  maxRetries?: number;
  deadline?: AbortSignal;
  headers?: Headers;
};

type Invocation = SendOptions & {
  target: (model: string, signal: AbortSignal) => Target | Promise<Target>;
};

async function sendOnce(
  operation: Operation,
  signal: AbortSignal,
  call: Invocation,
) {
  const target = await call.target(operation.model, signal);
  signal.throwIfAborted();
  const wire = operation.prepare(target.modelKey);
  const response = await dispatch(
    target.fetch,
    wire.request,
    operation.resource,
    call.deadline,
  );
  if (target.onResponse) await target.onResponse(response);
  return {
    response,
    record: target.record,
    requestBody: wire.requestBody,
    decryptResponse: wire.decryptResponse,
  };
}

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
    });
    const { signal } = request;
    const { response, record, requestBody, decryptResponse } =
      await retryRequest(call.maxRetries ?? 0, signal, () =>
        sendOnce(operation, signal, call),
      );
    return operation.receive({
      response,
      signal,
      decryptResponse,
      register: record
        ? (id, responseBody) =>
            record({ id, requestBody, responseBody }, endpoint.signerPolicy)
        : undefined,
    });
  };
}
