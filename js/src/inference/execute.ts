import * as v from 'valibot';
import { mergeCloudApiRequestHeaders } from '../cloud-api/connection';
import { isPqModelKey, type ModelKey } from '../encryption/model-key';
import type { ProviderOptions } from '../providers/provider';
import type { RecordExchange, Reply } from '../response/capture';
import { limitResponseBody } from '../transport/body';
import {
  type RequestResult,
  retryRequest,
  SendError,
} from '../transport/retry';
import { dispatch } from '../transport/send';
import { parseJsonBytes } from '../utils/common';
import { ApiError, isApiError } from '../utils/errors';
import { jsonReceiptId } from './json';
import type { InferenceConfig } from './options';
import { type InferencePlan, planInference } from './plan';
import type { Operation } from './protocol';
import { parseRequest } from './request';

export type Target = {
  fetch: typeof globalThis.fetch;
  modelKey?: ModelKey;
  record?: RecordExchange;
  retireKey?: () => void;
};

export type SelectTarget = (
  model: string,
  signal: AbortSignal,
  plan: InferencePlan,
) => Target | Promise<Target>;

export function providerOptions(
  config: InferenceConfig,
  select: () => SelectTarget,
): ProviderOptions {
  return {
    cloud: config.cloud,
    startRequest: () => providerRequest(config, select()),
    jsonReceiptId: (data, headers) => jsonReceiptId(data, headers, config),
  };
}

// Each SDK call owns its receipt and may make several HTTP attempts.
// A local verification or decryption failure must never replay the prompt.
function providerRequest(config: InferenceConfig, select: SelectTarget) {
  let failure: unknown;
  return async (request: Request) => {
    if (failure) throw failure;
    // Gateway credentials come from the connection, including proxy keys.
    request.headers.delete('api-key');
    request.headers.delete('x-api-key');
    try {
      return await sendInference(config, request, {
        source: 'provider',
        select,
      });
    } catch (error) {
      const canRetry = error instanceof SendError && error.delay !== undefined;
      if (!request.signal.aborted && !canRetry) failure = error;
      throw error;
    }
  };
}

type SendOptions = {
  source: 'provider' | 'fetch';
  headers?: Headers;
  maxRetries?: number;
  select: SelectTarget;
};

// A provider retries the native operation. Only raw HTTP supplies a retry budget here.
export async function sendInference(
  config: InferenceConfig,
  request: Request,
  options: SendOptions,
) {
  const plan = planInference(request, config);
  const headers =
    options.headers ??
    mergeCloudApiRequestHeaders({
      configuration: config.cloud.request,
      requestHeaders: request.headers,
    });
  const operation = await parseRequest({
    request,
    config,
    headers,
    plan,
    source: options.source,
  });
  const { signal } = request;
  const reply = await retryRequest(
    options.maxRetries ?? 0,
    signal,
    async () => {
      const target = await options.select(operation.model, signal, plan);
      signal.throwIfAborted();
      return sendAttempt(operation, plan, target, signal);
    },
  );
  if (reply.retryable === false && options.source === 'provider') {
    // A provider SDK could retry this status. Stop it before the prompt is replayed.
    void reply.response.body?.cancel().catch(() => undefined);
    throw new ApiError({
      code: 'api.http_status',
      details: { resource: operation.resource, status: reply.response.status },
      retryable: false,
    });
  }
  return operation.receive(reply);
}

async function sendAttempt(
  operation: Operation,
  plan: InferencePlan,
  target: Target,
  signal: AbortSignal,
): Promise<Reply & RequestResult> {
  const key = plan.pinModelKey ? target.modelKey : undefined;
  const { request, requestBody, context, decryptResponse } =
    await operation.prepare(key);
  const response = await dispatch(target.fetch, request, operation.resource);
  const pq = key !== undefined && isPqModelKey(key);
  if (key && (target.retireKey || pq) && (await rejectedKey(response, pq))) {
    target.retireKey?.();
    if (pq) return { response, signal, retryable: false };
  }

  const receipt = target.record
    ? {
        requestBody,
        context,
        signerPolicy: plan.signerPolicy,
        recordExchange: target.record,
      }
    : undefined;
  return { response, signal, decryptResponse, receipt };
}

const rejection = v.object({ error: v.object({ code: v.string() }) });
async function rejectedKey(response: Response, pq: boolean) {
  const { status } = response;
  if (![409, 429, 503].includes(status)) return false;
  const bytes = limitResponseBody(response.clone(), 64 << 10);
  const body: unknown = await bytes
    .arrayBuffer()
    .then(parseJsonBytes)
    .catch((error: unknown) => {
      // A truncated PQ refusal cannot authorize replay or key rotation.
      if (pq && isApiError(error)) {
        void response.body?.cancel().catch(() => undefined);
        throw error;
      }
      return undefined;
    });
  const code =
    status === 409 ? 'stale_model_key' : 'ephemeral_replica_unavailable';
  return v.is(rejection, body) && body.error.code === code;
}
