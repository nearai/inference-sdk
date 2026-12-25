import type * as anthropic from '@anthropic-ai/sdk';
import type * as typesafe from '@typesafe-ai/sdk';
import type * as openai from 'openai';
import { resolveCloudApiOptions } from '../cloud-api/connection';
import { createAnthropicMessages } from '../cloud-api/inference/anthropic';
import { createOpenAiResources } from '../cloud-api/inference/openai';
import type { ProviderOptions } from '../cloud-api/inference/provider';
import { systemOne as createDecision } from '../cloud-api/inference/typesafe';
import { claimReceipt } from '../receipts/receipt';
import type {
  Base64EmbeddingCreateParams,
  ChatCompletion,
  CreateEmbeddingResponse,
  EmbeddingCreateParams,
  EncodedEmbeddingResponse,
  FloatEmbeddingCreateParams,
  Response as InferenceResponse,
  Message,
} from '../types/inference-client';
import type {
  ChatCompletionInput,
  ChatCompletionInputNonStreaming,
  ChatCompletionInputStreaming,
  ChatCompletionOptions,
  EmbeddingOptions,
  MessageInput,
  MessageInputNonStreaming,
  MessageInputStreaming,
  MessageOptions,
  ResponseInput,
  ResponseInputNonStreaming,
  ResponseInputStreaming,
  ResponseOptions,
  StandaloneOptions,
  SystemOneOptions,
} from '../types/standalone';
import type {
  ChatCompletionsStream,
  MessagesStream,
  ResponsesStream,
} from '../types/streams';
import type { SystemOneDecision, SystemOneParams } from '../types/systemone';
import { invalidInput, VerificationError } from '../utils/errors';
import { createSender } from './execute';
import {
  isPqModelKey,
  type ModelKey,
  modelKeyPin,
  resolveKeyMode,
} from './model-key';
import { resolveE2ee } from './options';

function resolveModelKey(key: ModelKey): ModelKey {
  if (isPqModelKey(key)) return { ...key };
  try {
    return { ...key, publicKey: modelKeyPin(key) };
  } catch (cause) {
    throw new VerificationError(
      { code: 'e2ee.model_public_key_invalid' },
      { cause },
    );
  }
}

function providerOptions(options: StandaloneOptions): ProviderOptions {
  const cloud = resolveCloudApiOptions(options);
  if (
    options.modelKey &&
    options.signingAlgo &&
    options.modelKey.signingAlgo !== options.signingAlgo
  )
    throw invalidInput({
      field: 'signingAlgo',
      reason: 'unsupported_value',
      expected: 'the algorithm of the model key',
    });
  const signingAlgo = options.modelKey?.signingAlgo ?? options.signingAlgo;
  const e2ee = resolveE2ee(
    {
      ...options,
      modelKeyMode: resolveKeyMode(options.modelKey, options.modelKeyMode),
    },
    signingAlgo,
  );
  const modelKey = options.modelKey && resolveModelKey(options.modelKey);
  if (e2ee && !modelKey) {
    throw invalidInput({
      field: 'modelKey',
      reason: 'unsupported_value',
      expected: 'a model key for E2EE',
    });
  }

  const send = createSender({ cloud, e2ee, ohttp: false, signingAlgo });
  const target = {
    fetch: options.fetch ?? globalThis.fetch,
    modelKey,
    recordExchange:
      options.receipt &&
      claimReceipt(
        options.receipt,
        modelKey,
        e2ee?.keyMode === 'ephemeral',
        signingAlgo,
      ),
  };
  return {
    cloud,
    startRequest: () => (request, deadline) =>
      send(request, { source: 'provider', deadline, target: () => target }),
  };
}

/** Create a Chat completion using the supplied connection. */
export function createChatCompletion(
  body: ChatCompletionInputNonStreaming,
  options?: ChatCompletionOptions,
  requestOptions?: openai.OpenAI.RequestOptions,
): openai.APIPromise<ChatCompletion>;
export function createChatCompletion(
  body: ChatCompletionInputStreaming,
  options?: ChatCompletionOptions,
  requestOptions?: openai.OpenAI.RequestOptions,
): openai.APIPromise<ChatCompletionsStream>;
export function createChatCompletion(
  body: ChatCompletionInput,
  options?: ChatCompletionOptions,
  requestOptions?: openai.OpenAI.RequestOptions,
): openai.APIPromise<ChatCompletion | ChatCompletionsStream>;
export function createChatCompletion(
  body: ChatCompletionInput,
  options: ChatCompletionOptions = {},
  requestOptions?: openai.OpenAI.RequestOptions,
) {
  return createOpenAiResources(
    providerOptions(options),
  ).chat.completions.create(body, requestOptions);
}

/** Create embeddings using the supplied connection. */
export function createEmbedding(
  body: Base64EmbeddingCreateParams,
  options?: EmbeddingOptions,
  requestOptions?: openai.OpenAI.RequestOptions,
): openai.APIPromise<EncodedEmbeddingResponse>;
export function createEmbedding(
  body: FloatEmbeddingCreateParams,
  options?: EmbeddingOptions,
  requestOptions?: openai.OpenAI.RequestOptions,
): openai.APIPromise<CreateEmbeddingResponse>;
export function createEmbedding(
  body: EmbeddingCreateParams,
  options?: EmbeddingOptions,
  requestOptions?: openai.OpenAI.RequestOptions,
): openai.APIPromise<CreateEmbeddingResponse | EncodedEmbeddingResponse>;
export function createEmbedding(
  body: EmbeddingCreateParams,
  options: EmbeddingOptions = {},
  requestOptions?: openai.OpenAI.RequestOptions,
) {
  return createOpenAiResources(providerOptions(options)).embeddings.create(
    body,
    requestOptions,
  );
}

/** Create a Response using the supplied connection. */
export function createResponse(
  body: ResponseInputNonStreaming,
  options?: ResponseOptions,
  requestOptions?: openai.OpenAI.RequestOptions,
): openai.APIPromise<InferenceResponse>;
export function createResponse(
  body: ResponseInputStreaming,
  options?: ResponseOptions,
  requestOptions?: openai.OpenAI.RequestOptions,
): openai.APIPromise<ResponsesStream>;
export function createResponse(
  body: ResponseInput,
  options?: ResponseOptions,
  requestOptions?: openai.OpenAI.RequestOptions,
): openai.APIPromise<InferenceResponse | ResponsesStream>;
export function createResponse(
  body: ResponseInput,
  options: ResponseOptions = {},
  requestOptions?: openai.OpenAI.RequestOptions,
) {
  return createOpenAiResources(providerOptions(options)).responses.create(
    body,
    requestOptions,
  );
}

/** Create a Message using the supplied connection. */
export function createMessage(
  body: MessageInputNonStreaming,
  options?: MessageOptions,
  requestOptions?: anthropic.Anthropic.RequestOptions,
): anthropic.APIPromise<Message>;
export function createMessage(
  body: MessageInputStreaming,
  options?: MessageOptions,
  requestOptions?: anthropic.Anthropic.RequestOptions,
): anthropic.APIPromise<MessagesStream>;
export function createMessage(
  body: MessageInput,
  options?: MessageOptions,
  requestOptions?: anthropic.Anthropic.RequestOptions,
): anthropic.APIPromise<Message | MessagesStream>;
export function createMessage(
  body: MessageInput,
  options: MessageOptions = {},
  requestOptions?: anthropic.Anthropic.RequestOptions,
) {
  return createAnthropicMessages(providerOptions(options)).create(
    body,
    requestOptions,
  );
}

export function systemOne<const Questions extends typesafe.Questions>(
  body: SystemOneParams<Questions>,
  options: SystemOneOptions = {},
  requestOptions?: typesafe.RequestOptions,
): typesafe.APIPromise<SystemOneDecision<Questions>> {
  return createDecision(providerOptions(options), body, requestOptions);
}

export type CreateChatCompletion = typeof createChatCompletion;
export type CreateEmbedding = typeof createEmbedding;
export type CreateResponse = typeof createResponse;
export type CreateMessage = typeof createMessage;
export type SystemOne = typeof systemOne;
