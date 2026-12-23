import type * as anthropic from '@anthropic-ai/sdk';
import type * as typesafe from '@typesafe-ai/sdk';
import type * as openai from 'openai';
import type { ResponseReceipt } from '../receipts/receipt';
import type {
  AttestationVerificationResult,
  ChatCompletion,
  CreateEmbeddingResponse,
  EmbeddingCreateParams,
  EncodedEmbeddingResponse,
  InferenceChatCompletions,
  InferenceMessages,
  Response as InferenceResponse,
  InferenceResponses,
  InferenceSettings,
  Message,
  VerifyOptions,
} from './inference-client';
import type {
  ChatCompletionsStream,
  MessagesStream,
  ResponsesStream,
} from './streams';
import type { SystemOneDecision, SystemOneParams } from './systemone';

export type DeploymentOptions<Gateway> = InferenceSettings & {
  gatewayVerification?: Gateway;
};
export type PreflightOptions<Gateway> = DeploymentOptions<Gateway> &
  VerifyOptions;
export type InferenceOptions<Gateway> = DeploymentOptions<Gateway> & {
  /** Capture the signed exchange for later verification. Use a new receipt per call. */
  receipt?: ResponseReceipt;
};

export type ChatInput = Parameters<InferenceChatCompletions['create']>[0];
export type MessagesInput = Parameters<InferenceMessages['create']>[0];
export type ResponseInput = Parameters<InferenceResponses['create']>[0] & {
  model: string;
};

/** Check the deployment for a model without sending a prompt. */
export type VerifyDeployment<Options> = (
  model: string,
  options?: Options,
) => Promise<AttestationVerificationResult>;

/** Send a verified Chat Completions request. */
export type CreateChatCompletion<Options> = {
  (
    body: ChatInput & { stream?: false | null },
    options?: Options,
    requestOptions?: openai.OpenAI.RequestOptions,
  ): openai.APIPromise<ChatCompletion>;
  (
    body: ChatInput & { stream: true },
    options?: Options,
    requestOptions?: openai.OpenAI.RequestOptions,
  ): openai.APIPromise<ChatCompletionsStream>;
  (
    body: ChatInput,
    options?: Options,
    requestOptions?: openai.OpenAI.RequestOptions,
  ): openai.APIPromise<ChatCompletion | ChatCompletionsStream>;
};

/** Send a verified Embeddings request. */
export type CreateEmbedding<Options> = {
  (
    body: EmbeddingCreateParams & { encoding_format: 'base64' },
    options?: Options,
    requestOptions?: openai.OpenAI.RequestOptions,
  ): openai.APIPromise<EncodedEmbeddingResponse>;
  (
    body: EmbeddingCreateParams & { encoding_format?: 'float' },
    options?: Options,
    requestOptions?: openai.OpenAI.RequestOptions,
  ): openai.APIPromise<CreateEmbeddingResponse>;
  (
    body: EmbeddingCreateParams,
    options?: Options,
    requestOptions?: openai.OpenAI.RequestOptions,
  ): openai.APIPromise<CreateEmbeddingResponse | EncodedEmbeddingResponse>;
};

/** Send a verified Responses request. */
export type CreateResponse<Options> = {
  (
    body: ResponseInput & { stream?: false | null },
    options?: Options,
    requestOptions?: openai.OpenAI.RequestOptions,
  ): openai.APIPromise<InferenceResponse>;
  (
    body: ResponseInput & { stream: true },
    options?: Options,
    requestOptions?: openai.OpenAI.RequestOptions,
  ): openai.APIPromise<ResponsesStream>;
  (
    body: ResponseInput,
    options?: Options,
    requestOptions?: openai.OpenAI.RequestOptions,
  ): openai.APIPromise<InferenceResponse | ResponsesStream>;
};

/** Send a verified Messages request. */
export type CreateMessage<Options> = {
  (
    body: MessagesInput & { stream?: false },
    options?: Options,
    requestOptions?: anthropic.Anthropic.RequestOptions,
  ): anthropic.APIPromise<Message>;
  (
    body: MessagesInput & { stream: true },
    options?: Options,
    requestOptions?: anthropic.Anthropic.RequestOptions,
  ): anthropic.APIPromise<MessagesStream>;
  (
    body: MessagesInput,
    options?: Options,
    requestOptions?: anthropic.Anthropic.RequestOptions,
  ): anthropic.APIPromise<Message | MessagesStream>;
};

/** Request a verified System One decision. */
export type SystemOne<Options> = <const Q extends typesafe.Questions>(
  body: SystemOneParams<Q>,
  options?: Options,
  requestOptions?: typesafe.RequestOptions,
) => typesafe.APIPromise<SystemOneDecision<Q>>;
