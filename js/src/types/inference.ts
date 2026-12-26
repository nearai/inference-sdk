import type * as anthropic from '@anthropic-ai/sdk';
import type { Stream as AnthropicStream } from '@anthropic-ai/sdk/core/streaming';
import type * as typesafe from '@typesafe-ai/sdk';
import type * as openai from 'openai';
import type { Stream as OpenAIStream } from 'openai/core/streaming';
import type * as v from 'valibot';
import type { ModelKey } from '../encryption/model-key';
import type { ResponseReceipt } from '../response/receipt';
import type { InferenceRequestSchema } from '../schemas/inference';
import type { SigningAlgo } from './attestation-common';
import type { CloudApiOptions } from './cloud-api';
import type { E2eeVersion, ModelKeyOptions } from './e2ee';
import type {
  AnthropicPromise,
  AnthropicRequestOptions,
  OpenAIPromise,
  OpenAIRequestOptions,
  TypeSafePromise,
  TypeSafeRequestOptions,
} from './providers';
import type { JsonObject } from './shared';

export type InferenceRequestBody = v.InferOutput<typeof InferenceRequestSchema>;

/** Parsed JSON returned by the secure Chat Completions path. */
export type SecureChatCompletionResponse = JsonObject;

/** Parsed JSON in one secure Chat Completions SSE event. */
export type SecureChatCompletionStreamChunk = JsonObject;

export type E2eeOptions = ModelKeyOptions & {
  /**
   * Encrypt Chat, Embeddings or image generation payloads to the model key.
   * Embeddings and image generation require v4. ML-DSA selects an ephemeral key automatically.
   * Defaults to `false`.
   * Clients select a verified key. Standalone calls require an explicit modelKey.
   */
  readonly e2ee?: boolean;
  /**
   * E2EE protocol version used when `e2ee` is enabled (`3` or `4`).
   * Defaults to `4`.
   */
  readonly e2eeVersion?: E2eeVersion;
};

export type InferenceOptions = CloudApiOptions & {
  /** Select the Gateway signature algorithm when no model key is supplied. */
  signingAlgo?: SigningAlgo;
  /** Capture the wire exchange for later verification. Use a new receipt per call. */
  receipt?: ResponseReceipt;
};

type RoutedInferenceOptions = InferenceOptions & {
  /** Pin routing even for plaintext requests. Required for E2EE. */
  modelKey?: ModelKey;
};

export type StandaloneOptions = RoutedInferenceOptions & E2eeOptions;

// Chat Completions
export type ChatCompletionOptions = StandaloneOptions;
export type ChatCompletionsCreateParams =
  openai.OpenAI.ChatCompletionCreateParams;
export type ChatCompletionsCreateParamsNonStreaming =
  openai.OpenAI.ChatCompletionCreateParamsNonStreaming;
export type ChatCompletionsCreateParamsStreaming =
  openai.OpenAI.ChatCompletionCreateParamsStreaming;

export type ChatCompletion = openai.OpenAI.ChatCompletion;
export type ChatCompletionChunk = openai.OpenAI.ChatCompletionChunk;
export type ChatCompletionsStream = OpenAIStream<ChatCompletionChunk>;

export type InferenceChat = {
  readonly completions: InferenceChatCompletions;
};

export type InferenceChatCompletions = {
  create(
    body: ChatCompletionsCreateParamsNonStreaming,
    requestOptions?: OpenAIRequestOptions,
  ): OpenAIPromise<ChatCompletion>;
  create(
    body: ChatCompletionsCreateParamsStreaming,
    requestOptions?: OpenAIRequestOptions,
  ): OpenAIPromise<ChatCompletionsStream>;
  create(
    body: ChatCompletionsCreateParams,
    requestOptions?: OpenAIRequestOptions,
  ): OpenAIPromise<ChatCompletion | ChatCompletionsStream>;
};

// Embeddings
export type EmbeddingOptions = RoutedInferenceOptions & { e2ee?: boolean };
export type EmbeddingCreateParams = openai.OpenAI.EmbeddingCreateParams;
export type EmbeddingCreateParamsFloat = EmbeddingCreateParams & {
  encoding_format?: 'float';
};
export type EmbeddingCreateParamsBase64 = EmbeddingCreateParams & {
  encoding_format: 'base64';
};

export type CreateEmbeddingResponse = openai.OpenAI.CreateEmbeddingResponse & {
  id: string;
};

type Base64Embedding = Omit<openai.OpenAI.Embedding, 'embedding'> & {
  embedding: string;
};

export type Base64EmbeddingResponse = Omit<CreateEmbeddingResponse, 'data'> & {
  data: Base64Embedding[];
};

export type InferenceEmbeddings = {
  create(
    body: EmbeddingCreateParamsFloat,
    requestOptions?: OpenAIRequestOptions,
  ): OpenAIPromise<CreateEmbeddingResponse>;
  create(
    body: EmbeddingCreateParamsBase64,
    requestOptions?: OpenAIRequestOptions,
  ): OpenAIPromise<Base64EmbeddingResponse>;
  create(
    body: EmbeddingCreateParams,
    requestOptions?: OpenAIRequestOptions,
  ): OpenAIPromise<CreateEmbeddingResponse | Base64EmbeddingResponse>;
};

// Image generation
export type ImageGenerationOptions = RoutedInferenceOptions & {
  e2ee?: boolean;
};
export type ImageGenerateParams =
  openai.OpenAI.ImageGenerateParamsNonStreaming & { model: string };
export type ImagesResponse = openai.OpenAI.ImagesResponse & { id: string };

export type InferenceImages = {
  generate(
    body: ImageGenerateParams,
    requestOptions?: OpenAIRequestOptions,
  ): OpenAIPromise<ImagesResponse>;
};

// Responses
type RequiredResponseModel = { model: string };

export type ResponseOptions = RoutedInferenceOptions;
/** The model identifies the deployment to verify and route to. */
export type ResponsesCreateParams =
  openai.OpenAI.Responses.ResponseCreateParams & RequiredResponseModel;
export type ResponsesCreateParamsNonStreaming =
  openai.OpenAI.Responses.ResponseCreateParamsNonStreaming &
    RequiredResponseModel;
export type ResponsesCreateParamsStreaming =
  openai.OpenAI.Responses.ResponseCreateParamsStreaming & RequiredResponseModel;

export type Response = openai.OpenAI.Responses.Response;
export type ResponseStreamEvent = openai.OpenAI.Responses.ResponseStreamEvent;
export type ResponsesStream = OpenAIStream<ResponseStreamEvent>;

export type InferenceResponses = {
  create(
    body: ResponsesCreateParamsNonStreaming,
    requestOptions?: OpenAIRequestOptions,
  ): OpenAIPromise<Response>;
  create(
    body: ResponsesCreateParamsStreaming,
    requestOptions?: OpenAIRequestOptions,
  ): OpenAIPromise<ResponsesStream>;
  create(
    body: ResponsesCreateParams,
    requestOptions?: OpenAIRequestOptions,
  ): OpenAIPromise<Response | ResponsesStream>;
};

// Messages
export type MessageOptions = InferenceOptions;
export type MessagesCreateParams = anthropic.Anthropic.MessageCreateParams;
export type MessagesCreateParamsNonStreaming =
  anthropic.Anthropic.MessageCreateParamsNonStreaming;
export type MessagesCreateParamsStreaming =
  anthropic.Anthropic.MessageCreateParamsStreaming;

export type Message = anthropic.Anthropic.Message;
export type RawMessageStreamEvent = anthropic.Anthropic.RawMessageStreamEvent;
export type MessagesStream = AnthropicStream<RawMessageStreamEvent>;

export type InferenceMessages = {
  create(
    body: MessagesCreateParamsNonStreaming,
    requestOptions?: AnthropicRequestOptions,
  ): AnthropicPromise<Message>;
  create(
    body: MessagesCreateParamsStreaming,
    requestOptions?: AnthropicRequestOptions,
  ): AnthropicPromise<MessagesStream>;
  create(
    body: MessagesCreateParams,
    requestOptions?: AnthropicRequestOptions,
  ): AnthropicPromise<Message | MessagesStream>;
};

// System One
export type SystemOneOptions = RoutedInferenceOptions;
export type SystemOneQuestions = typesafe.Questions;
/** A TypeSafe request with the model used for deployment verification. */
export type SystemOneParams<
  Questions extends SystemOneQuestions = SystemOneQuestions,
> = typesafe.SystemOneRequest<Questions> & { model: string };

export type SystemOneDecision<
  Questions extends SystemOneQuestions = SystemOneQuestions,
> = typesafe.SystemOneResult<Questions> & { readonly decisionId: string };

export type SystemOneMethod = <const Questions extends SystemOneQuestions>(
  body: SystemOneParams<Questions>,
  requestOptions?: TypeSafeRequestOptions,
) => TypeSafePromise<SystemOneDecision<Questions>>;
