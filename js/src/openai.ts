import type { OpenAI } from 'openai';

export type * from 'openai/resources/chat/completions';
export type * as responses from 'openai/resources/responses/responses';
export type * as shared from 'openai/resources/shared';
export type RequestOptions = OpenAI.RequestOptions;
