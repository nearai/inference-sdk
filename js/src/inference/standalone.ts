import { Buffer } from 'buffer';
import type * as anthropic from '@anthropic-ai/sdk';
import type * as typesafe from '@typesafe-ai/sdk';
import type * as openai from 'openai';
import { resolveCloudApiOptions } from '../cloud-api/connection';
import { createAnthropicMessages } from '../cloud-api/inference/anthropic';
import { createOpenAiResources } from '../cloud-api/inference/openai';
import type { ProviderOptions } from '../cloud-api/inference/provider';
import { systemOne as createDecision } from '../cloud-api/inference/typesafe';
import { claimReceipt } from '../receipts/receipt';
import type { E2eeModelKey } from '../types/e2ee';
import type {
  ChatCompletion,
  CreateEmbeddingResponse,
  EmbeddingCreateParams,
  EncodedEmbeddingResponse,
  Response as InferenceResponse,
  Message,
} from '../types/inference-client';
import type {
  ChatCompletionOptions,
  ChatInput,
  EmbeddingOptions,
  MessageOptions,
  MessagesInput,
  ResponseInput,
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
import { canonicalE2eePublicKey } from './e2ee';
import { createSender } from './execute';
import { resolveE2ee } from './options';

// Use the same key representation for routing, encryption, and receipt verification.
function canonicalModelKey(key: E2eeModelKey): E2eeModelKey {
  try {
    const bytes = canonicalE2eePublicKey(key);
    const raw = key.signingAlgo === 'ecdsa' ? bytes.subarray(1) : bytes;
    return {
      signingAlgo: key.signingAlgo,
      publicKey: Buffer.from(raw).toString('hex'),
    };
  } catch (cause) {
    throw new VerificationError(
      { code: 'e2ee.model_public_key_invalid' },
      { cause },
    );
  }
}

function providerOptions(options: StandaloneOptions): ProviderOptions {
  const cloud = resolveCloudApiOptions(options);
  const e2ee = resolveE2ee(options);
  const modelKey = options.modelKey && canonicalModelKey(options.modelKey);
  if (e2ee && !modelKey) {
    throw invalidInput({
      field: 'modelKey',
      reason: 'unsupported_value',
      expected: 'a model key for E2EE',
    });
  }

  const send = createSender({ cloud, e2ee, ohttp: false });
  const target = {
    fetch: options.fetch ?? globalThis.fetch,
    modelKey,
    record:
      options.receipt &&
      claimReceipt(options.receipt, modelKey, e2ee?.keyMode === 'ephemeral'),
  };
  return {
    cloud,
    startRequest: () => (request, deadline) =>
      send(request, { source: 'provider', deadline, target: () => target }),
  };
}

/** Create a Chat completion using the supplied connection. */
export function createChatCompletion(
  body: ChatInput & { stream?: false | null },
  options?: ChatCompletionOptions,
  requestOptions?: openai.OpenAI.RequestOptions,
): openai.APIPromise<ChatCompletion>;
export function createChatCompletion(
  body: ChatInput & { stream: true },
  options?: ChatCompletionOptions,
  requestOptions?: openai.OpenAI.RequestOptions,
): openai.APIPromise<ChatCompletionsStream>;
export function createChatCompletion(
  body: ChatInput,
  options?: ChatCompletionOptions,
  requestOptions?: openai.OpenAI.RequestOptions,
): openai.APIPromise<ChatCompletion | ChatCompletionsStream>;
export function createChatCompletion(
  body: ChatInput,
  options: ChatCompletionOptions = {},
  requestOptions?: openai.OpenAI.RequestOptions,
) {
  return createOpenAiResources(
    providerOptions(options),
  ).chat.completions.create(body, requestOptions);
}

/** Create embeddings using the supplied connection. */
export function createEmbedding(
  body: EmbeddingCreateParams & { encoding_format: 'base64' },
  options?: EmbeddingOptions,
  requestOptions?: openai.OpenAI.RequestOptions,
): openai.APIPromise<EncodedEmbeddingResponse>;
export function createEmbedding(
  body: EmbeddingCreateParams & { encoding_format?: 'float' },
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
  body: ResponseInput & { stream?: false | null },
  options?: ResponseOptions,
  requestOptions?: openai.OpenAI.RequestOptions,
): openai.APIPromise<InferenceResponse>;
export function createResponse(
  body: ResponseInput & { stream: true },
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
  body: MessagesInput & { stream?: false },
  options?: MessageOptions,
  requestOptions?: anthropic.Anthropic.RequestOptions,
): anthropic.APIPromise<Message>;
export function createMessage(
  body: MessagesInput & { stream: true },
  options?: MessageOptions,
  requestOptions?: anthropic.Anthropic.RequestOptions,
): anthropic.APIPromise<MessagesStream>;
export function createMessage(
  body: MessagesInput,
  options?: MessageOptions,
  requestOptions?: anthropic.Anthropic.RequestOptions,
): anthropic.APIPromise<Message | MessagesStream>;
export function createMessage(
  body: MessagesInput,
  options: MessageOptions = {},
  requestOptions?: anthropic.Anthropic.RequestOptions,
) {
  return createAnthropicMessages(providerOptions(options)).create(
    body,
    requestOptions,
  );
}

export function systemOne<const Q extends typesafe.Questions>(
  body: SystemOneParams<Q>,
  options: SystemOneOptions = {},
  requestOptions?: typesafe.RequestOptions,
): typesafe.APIPromise<SystemOneDecision<Q>> {
  return createDecision(providerOptions(options), body, requestOptions);
}

export type CreateChatCompletion = typeof createChatCompletion;
export type CreateEmbedding = typeof createEmbedding;
export type CreateResponse = typeof createResponse;
export type CreateMessage = typeof createMessage;
export type SystemOne = typeof systemOne;
