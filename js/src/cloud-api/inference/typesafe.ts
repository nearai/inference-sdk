import * as typesafe from '@typesafe-ai/sdk';
import { createRequest } from '../connection';
import {
  type ProviderOptions,
  type ProviderSend,
  createProviderRequest,
} from './provider';
import { retryCount } from '../../transport/retry';
import type { SystemOneDecision, SystemOneParams } from '../../types/systemone';
import { isApiError, isVerificationError } from '../../utils/errors';

export function systemOne<const Q extends typesafe.Questions>(
  provider: ProviderOptions,
  request: SystemOneParams<Q>,
  options?: typesafe.RequestOptions,
): typesafe.APIPromise<SystemOneDecision<Q>> {
  const { retry, ...requestOptions } = options ?? {};
  const count = retryCount(retry?.maxRetries ?? provider.cloud.maxRetries);
  const operation = createProviderRequest(provider, count);
  const client = createTypeSafeClient(provider.cloud.baseUrl, operation.send);
  const result = operation.run(options?.signal, () =>
    client.systemOne(request, requestOptions),
  );
  const response = result
    .then(({ response }) => response)
    .catch((error: unknown) => {
      options?.signal?.throwIfAborted();
      if (
        error instanceof Error &&
        (isApiError(error.cause) || isVerificationError(error.cause))
      ) {
        throw error.cause;
      }
      throw error;
    });
  return new typesafe.APIPromise(response, async (response) => {
    const decision = await (await result).call;
    const answers = Object.fromEntries(
      Object.entries(decision.answers).map(([name, answer]) => [
        name,
        answer.type === 'box'
          ? { ...answer, confidence: answer.confidence ?? null }
          : answer,
      ]),
    ) as typeof decision.answers;
    return {
      ...decision,
      answers,
      decisionId: response.headers.get('x-generation-id') as string,
    };
  });
}

function createTypeSafeClient(baseUrl: string, send: ProviderSend) {
  const systemOneUrl = new URL('systemone', baseUrl);
  return new typesafe.TypeSafeClient({
    apiKey: '@nearai/inference-sdk-internal',
    baseURL: baseUrl,
    defaultModel: '', // Require the caller's model for deployment verification.
    dangerouslyAllowBrowser: true,
    compression: false,
    retry: { maxRetries: 0 },
    timeout: 120_000,
    logLevel: 'off',
    fetch: async (_url, init) => {
      const request = createRequest(systemOneUrl, init);
      try {
        return await send(request, init?.signal ?? request.signal);
      } catch (error) {
        if (
          isApiError(error) &&
          error.failure.code === 'api.http_status' &&
          error.failure.details.resource === 'systemone'
        ) {
          return new Response(null, { status: error.failure.details.status });
        }
        throw error;
      }
    },
  });
}
