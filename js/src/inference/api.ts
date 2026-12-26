import { createAnthropicResources } from '../providers/anthropic';
import { createOpenAiResources } from '../providers/openai';
import { createTypeSafeResources } from '../providers/typesafe';
import type {
  Base64EmbeddingResponse,
  ChatCompletion,
  ChatCompletionOptions,
  ChatCompletionsCreateParams,
  ChatCompletionsCreateParamsNonStreaming,
  ChatCompletionsCreateParamsStreaming,
  ChatCompletionsStream,
  CreateEmbeddingResponse,
  EmbeddingCreateParams,
  EmbeddingCreateParamsBase64,
  EmbeddingCreateParamsFloat,
  EmbeddingOptions,
  ImageGenerateParams,
  ImageGenerationOptions,
  ImagesResponse,
  Message,
  MessageOptions,
  MessagesCreateParams,
  MessagesCreateParamsNonStreaming,
  MessagesCreateParamsStreaming,
  MessagesStream,
  Response,
  ResponseOptions,
  ResponsesCreateParams,
  ResponsesCreateParamsNonStreaming,
  ResponsesCreateParamsStreaming,
  ResponsesStream,
  SystemOneDecision,
  SystemOneOptions,
  SystemOneParams,
  SystemOneQuestions,
} from '../types/inference';
import type {
  AnthropicPromise,
  AnthropicRequestOptions,
  OpenAIPromise,
  OpenAIRequestOptions,
  TypeSafePromise,
  TypeSafeRequestOptions,
} from '../types/providers';
import { standalone } from './standalone';

/** Create a Chat completion using the supplied connection. */
export function createChatCompletion(
  body: ChatCompletionsCreateParamsNonStreaming,
  options?: ChatCompletionOptions,
  requestOptions?: OpenAIRequestOptions,
): OpenAIPromise<ChatCompletion>;
export function createChatCompletion(
  body: ChatCompletionsCreateParamsStreaming,
  options?: ChatCompletionOptions,
  requestOptions?: OpenAIRequestOptions,
): OpenAIPromise<ChatCompletionsStream>;
export function createChatCompletion(
  body: ChatCompletionsCreateParams,
  options?: ChatCompletionOptions,
  requestOptions?: OpenAIRequestOptions,
): OpenAIPromise<ChatCompletion | ChatCompletionsStream>;
export function createChatCompletion(
  body: ChatCompletionsCreateParams,
  options: ChatCompletionOptions = {},
  requestOptions?: OpenAIRequestOptions,
) {
  return createOpenAiResources(standalone(options)).chat.completions.create(
    body,
    requestOptions,
  );
}

/** Create embeddings using the supplied connection. */
export function createEmbedding(
  body: EmbeddingCreateParamsFloat,
  options?: EmbeddingOptions,
  requestOptions?: OpenAIRequestOptions,
): OpenAIPromise<CreateEmbeddingResponse>;
export function createEmbedding(
  body: EmbeddingCreateParamsBase64,
  options?: EmbeddingOptions,
  requestOptions?: OpenAIRequestOptions,
): OpenAIPromise<Base64EmbeddingResponse>;
export function createEmbedding(
  body: EmbeddingCreateParams,
  options?: EmbeddingOptions,
  requestOptions?: OpenAIRequestOptions,
): OpenAIPromise<CreateEmbeddingResponse | Base64EmbeddingResponse>;
export function createEmbedding(
  body: EmbeddingCreateParams,
  options: EmbeddingOptions = {},
  requestOptions?: OpenAIRequestOptions,
) {
  return createOpenAiResources(standalone(options)).embeddings.create(
    body,
    requestOptions,
  );
}

/** Generate images using the supplied connection. */
export function generateImage(
  body: ImageGenerateParams,
  options: ImageGenerationOptions = {},
  requestOptions?: OpenAIRequestOptions,
): OpenAIPromise<ImagesResponse> {
  return createOpenAiResources(standalone(options)).images.generate(
    body,
    requestOptions,
  );
}

/** Create a Response using the supplied connection. */
export function createResponse(
  body: ResponsesCreateParamsNonStreaming,
  options?: ResponseOptions,
  requestOptions?: OpenAIRequestOptions,
): OpenAIPromise<Response>;
export function createResponse(
  body: ResponsesCreateParamsStreaming,
  options?: ResponseOptions,
  requestOptions?: OpenAIRequestOptions,
): OpenAIPromise<ResponsesStream>;
export function createResponse(
  body: ResponsesCreateParams,
  options?: ResponseOptions,
  requestOptions?: OpenAIRequestOptions,
): OpenAIPromise<Response | ResponsesStream>;
export function createResponse(
  body: ResponsesCreateParams,
  options: ResponseOptions = {},
  requestOptions?: OpenAIRequestOptions,
) {
  return createOpenAiResources(standalone(options)).responses.create(
    body,
    requestOptions,
  );
}

/** Create a Message using the supplied connection. */
export function createMessage(
  body: MessagesCreateParamsNonStreaming,
  options?: MessageOptions,
  requestOptions?: AnthropicRequestOptions,
): AnthropicPromise<Message>;
export function createMessage(
  body: MessagesCreateParamsStreaming,
  options?: MessageOptions,
  requestOptions?: AnthropicRequestOptions,
): AnthropicPromise<MessagesStream>;
export function createMessage(
  body: MessagesCreateParams,
  options?: MessageOptions,
  requestOptions?: AnthropicRequestOptions,
): AnthropicPromise<Message | MessagesStream>;
export function createMessage(
  body: MessagesCreateParams,
  options: MessageOptions = {},
  requestOptions?: AnthropicRequestOptions,
) {
  return createAnthropicResources(standalone(options)).messages.create(
    body,
    requestOptions,
  );
}

/** Create a System One decision using the supplied connection. */
export function systemOne<const Questions extends SystemOneQuestions>(
  body: SystemOneParams<Questions>,
  options: SystemOneOptions = {},
  requestOptions?: TypeSafeRequestOptions,
): TypeSafePromise<SystemOneDecision<Questions>> {
  return createTypeSafeResources(standalone(options)).systemOne(
    body,
    requestOptions,
  );
}

export type CreateChatCompletion = typeof createChatCompletion;
export type CreateEmbedding = typeof createEmbedding;
export type GenerateImage = typeof generateImage;
export type CreateResponse = typeof createResponse;
export type CreateMessage = typeof createMessage;
export type SystemOne = typeof systemOne;
