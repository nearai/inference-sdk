import type * as anthropic from '@anthropic-ai/sdk/core/streaming';
import type * as openai from 'openai/core/streaming';
import type {
  ChatCompletionChunk,
  RawMessageStreamEvent,
  ResponseStreamEvent,
} from './inference-client';

export type ChatCompletionsStream = openai.Stream<ChatCompletionChunk>;
export type ResponsesStream = openai.Stream<ResponseStreamEvent>;
export type MessagesStream = anthropic.Stream<RawMessageStreamEvent>;
