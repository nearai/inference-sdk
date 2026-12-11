import type { OpenAI } from 'openai';

export * from 'openai';
export { default } from 'openai';
export type * from 'openai/resources/chat/completions';
export type * as responses from 'openai/resources/responses/responses';
export type * as shared from 'openai/resources/shared';
export type RequestOptions = OpenAI.RequestOptions;

export type ChatCompletionsCreateParams = OpenAI.ChatCompletionCreateParams;
export type ResponsesCreateParams = OpenAI.Responses.ResponseCreateParams;
export type Response = OpenAI.Responses.Response;
export type ResponseStreamEvent = OpenAI.Responses.ResponseStreamEvent;
export type ChatCompletionsStream =
  import('openai/core/streaming').Stream<OpenAI.ChatCompletionChunk>;
export type ResponsesStream =
  import('openai/core/streaming').Stream<ResponseStreamEvent>;
