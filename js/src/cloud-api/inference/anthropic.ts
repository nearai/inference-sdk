import {
  APIPromise,
  APIUserAbortError,
  Anthropic,
  type ClientOptions,
} from '@anthropic-ai/sdk';
import { createRequest } from '../connection';
import type { ProviderOptions, ProviderSend } from './provider';
import { createOnly, type ProviderAdapter } from './resources';

// The upstream constructor merges platform-specific environment headers into
// defaultHeaders. Gateway requests should only inherit this client's settings.
class GatewayAnthropic extends Anthropic {
  // Anthropic stores these options at runtime but omits them from its declarations.
  declare protected _options: ClientOptions;

  constructor(options: ClientOptions) {
    super(options);
    this._options.defaultHeaders = options.defaultHeaders;
  }
}

export function createAnthropicMessages(provider: ProviderOptions) {
  const {
    cloud: { baseUrl, request },
  } = provider;
  // Anthropic includes v1 in the resource path. The configured base already contains the API prefix.
  const sdkUrl = new URL('v1/messages', baseUrl);
  const endpoint = new URL('messages', baseUrl);
  const clientFor = (send: ProviderSend) =>
    new GatewayAnthropic({
      logLevel: 'off',
      webhookKey: null,
      apiKey: '@nearai/inference-sdk-internal',
      defaultHeaders: {
        'anthropic-version':
          request.defaultHeaders.get('anthropic-version') ?? '2023-06-01',
      },
      baseURL: baseUrl,
      dangerouslyAllowBrowser: true,
      maxRetries: 0,
      fetch: (input, init) => {
        const message = createRequest(input, init);
        const url = new URL(message.url);
        if (url.origin === sdkUrl.origin && url.pathname === sdkUrl.pathname) {
          url.pathname = endpoint.pathname;
        }
        return send(new Request(url, message), init?.signal ?? message.signal);
      },
    });
  const adapter: ProviderAdapter<Anthropic> = {
    clientFor,
    abortError: () => new APIUserAbortError(),
    wrap: (client, { props, parse }) => new APIPromise(client, props, parse),
  };

  return createOnly(adapter, (sdk) => sdk.messages, provider, 'messages');
}
