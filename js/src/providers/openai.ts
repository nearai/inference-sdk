import { OpenAI } from 'openai';
import { createRequest } from '../cloud-api/connection';
import type {
  InferenceChatCompletions,
  InferenceEmbeddings,
  InferenceResponses,
} from '../types/inference';
import {
  createOnly,
  PLACEHOLDER_API_KEY,
  type ProviderOptions,
} from './provider';

export function createOpenAiResources(provider: ProviderOptions) {
  const { baseUrl, request, maxRetries } = provider.cloud;

  function client() {
    const send = provider.startRequest();
    return new OpenAI({
      baseURL: baseUrl,
      apiKey: request.apiKey ?? PLACEHOLDER_API_KEY,
      adminAPIKey: null,
      organization: null,
      project: null,
      webhookSecret: null,
      defaultHeaders: request.defaultHeaders,
      dangerouslyAllowBrowser: true,
      logLevel: 'off',
      maxRetries,
      fetch: (input, init) => send(createRequest(input, init)),
    });
  }

  return {
    chat: {
      completions: createOnly<InferenceChatCompletions>(
        () => client().chat.completions,
      ),
    },
    embeddings: createOnly<InferenceEmbeddings>(() => client().embeddings),
    responses: createOnly<InferenceResponses>(() => client().responses),
  };
}
