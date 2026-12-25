import { Anthropic } from '@anthropic-ai/sdk';
import { createRequest } from '../cloud-api/connection';
import type { InferenceMessages } from '../types/inference';
import {
  createOnly,
  PLACEHOLDER_API_KEY,
  type ProviderOptions,
} from './provider';

export function createAnthropicResources(provider: ProviderOptions) {
  const { baseUrl, request, maxRetries } = provider.cloud;
  // Anthropic includes v1 in the resource path. The Gateway base already includes its prefix.
  const sdkUrl = new URL('v1/messages', baseUrl);
  const endpoint = new URL('messages', baseUrl);

  function client() {
    const send = provider.startRequest();
    return new Anthropic({
      baseURL: baseUrl,
      apiKey: PLACEHOLDER_API_KEY,
      webhookKey: null,
      defaultHeaders: request.defaultHeaders,
      dangerouslyAllowBrowser: true,
      logLevel: 'off',
      maxRetries,
      fetch: (input, init) => {
        const url = new URL(input instanceof Request ? input.url : input);
        if (url.origin === sdkUrl.origin && url.pathname === sdkUrl.pathname) {
          url.pathname = endpoint.pathname;
        }
        return send(createRequest(url, init));
      },
    });
  }

  return {
    messages: createOnly<InferenceMessages>(() => client().messages),
  };
}
