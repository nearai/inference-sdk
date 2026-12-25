import type * as anthropic from '@anthropic-ai/sdk';
import type * as typesafe from '@typesafe-ai/sdk';
import type * as openai from 'openai';

export type OpenAIRequestOptions = openai.OpenAI.RequestOptions;
export type OpenAIPromise<Result> = openai.APIPromise<Result>;

export type AnthropicRequestOptions = anthropic.Anthropic.RequestOptions;
export type AnthropicPromise<Result> = anthropic.APIPromise<Result>;

export type TypeSafeRequestOptions = typesafe.RequestOptions;
export type TypeSafePromise<Result> = typesafe.APIPromise<Result>;
