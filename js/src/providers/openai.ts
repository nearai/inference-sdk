import { OpenAI } from 'openai';
import { createRequest } from '../cloud-api/connection';
import type {
  EmbeddingCreateParams,
  ImageGenerateParams,
  InferenceChatCompletions,
  InferenceEmbeddings,
  InferenceImages,
  InferenceResponses,
} from '../types/inference';
import type { OpenAIPromise, OpenAIRequestOptions } from '../types/providers';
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

  function withReceiptId<T>(call: OpenAIPromise<T>) {
    return call._thenUnwrap((data, { response }) => ({
      ...data,
      id: provider.jsonReceiptId(data, response.headers),
    }));
  }

  const embeddings = {
    create(body: EmbeddingCreateParams, options?: OpenAIRequestOptions) {
      return withReceiptId(client().embeddings.create(body, options));
    },
  } as InferenceEmbeddings;

  const images: InferenceImages = {
    generate(body: ImageGenerateParams, options?: OpenAIRequestOptions) {
      return withReceiptId(client().images.generate(body, options));
    },
  };

  return {
    chat: {
      completions: createOnly<InferenceChatCompletions>(
        () => client().chat.completions,
      ),
    },
    embeddings,
    images,
    responses: createOnly<InferenceResponses>(() => client().responses),
  };
}
