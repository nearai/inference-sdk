import { APIPromise, TypeSafeClient } from '@typesafe-ai/sdk';
import { createRequest } from '../cloud-api/connection';
import { readDecisionId } from '../inference/systemone';
import type { SystemOneMethod } from '../types/inference';
import { PLACEHOLDER_API_KEY, type ProviderOptions } from './provider';

export function createTypeSafeResources(provider: ProviderOptions) {
  const { baseUrl, maxRetries } = provider.cloud;
  const endpoint = new URL('systemone', baseUrl);

  function client() {
    const send = provider.startRequest();
    return new TypeSafeClient({
      baseURL: baseUrl,
      apiKey: PLACEHOLDER_API_KEY,
      defaultModel: '', // Require the caller's model.
      dangerouslyAllowBrowser: true,
      compression: false,
      logLevel: 'off',
      retry: { maxRetries },
      fetch: (_url, init) => send(createRequest(endpoint, init)),
    });
  }

  const systemOne: SystemOneMethod = (body, options) => {
    const call = client().systemOne(body, options);
    return new APIPromise(call.asResponse(), async (response) => ({
      ...(await call),
      decisionId: readDecisionId(response),
    }));
  };

  return { systemOne };
}
