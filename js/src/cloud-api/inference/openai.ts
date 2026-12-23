import {
  APIPromise,
  APIUserAbortError,
  type ClientOptions,
  OpenAI,
} from 'openai';
import type { InferenceEmbeddings } from '../../types/inference-client';
import {
  type CloudApiRequestConfiguration,
  createRequest,
} from '../connection';
import type { ProviderOptions, ProviderSend } from './provider';
import { createOnly, type ProviderAdapter } from './resources';

// The upstream constructor merges platform-specific environment headers into
// defaultHeaders. Gateway requests should only inherit this client's settings.
class GatewayOpenAI extends OpenAI {
  constructor(options: ClientOptions) {
    super(options);
    this._options.defaultHeaders = options.defaultHeaders;
  }
}

export function createOpenAiResources(provider: ProviderOptions) {
  const {
    cloud: { baseUrl, request },
  } = provider;
  const clientFor = (send: ProviderSend) =>
    new GatewayOpenAI({
      logLevel: 'off',
      adminAPIKey: null,
      organization: null,
      project: null,
      webhookSecret: null,
      apiKey: request.apiKey ?? '@nearai/inference-sdk-internal',
      baseURL: baseUrl,
      maxRetries: 0,
      dangerouslyAllowBrowser: true,
      defaultHeaders: defaultHeaders(request),
      fetch: (input, init) =>
        send(createRequest(input, init), init?.signal ?? undefined),
    });

  const adapter: ProviderAdapter<OpenAI> = {
    clientFor,
    abortError: () => new APIUserAbortError(),
    wrap: (client, { props, parse }) => new APIPromise(client, props, parse),
  };

  return {
    chat: {
      completions: createOnly(
        adapter,
        (sdk) => sdk.chat.completions,
        provider,
        'chat/completions',
      ),
    },
    embeddings: createOnly(
      adapter,
      (sdk): InferenceEmbeddings => sdk.embeddings,
      provider,
      'embeddings',
    ),
    responses: createOnly(
      adapter,
      (sdk) => sdk.responses,
      provider,
      'responses',
    ),
  };
}

function defaultHeaders(
  requestConfiguration: CloudApiRequestConfiguration,
): Record<string, string | null> {
  const headers: Record<string, string | null> = Object.fromEntries(
    requestConfiguration.defaultHeaders,
  );
  if (requestConfiguration.apiKey !== undefined) {
    delete headers.authorization;
  } else if (!requestConfiguration.defaultHeaders.has('authorization')) {
    // OpenAI's wrapper requires an explicit authentication decision even when
    // an aggregator uses a different header name.
    headers.authorization = null;
  }
  return headers;
}
