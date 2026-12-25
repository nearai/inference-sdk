import type * as anthropic from '@anthropic-ai/sdk';
import type * as openai from 'openai';
import type { ModelKey } from '../inference/model-key';
import type { ResponseReceipt } from '../receipts/receipt';
import type { SigningAlgo } from './attestation-common';
import type { CloudApiOptions } from './cloud-api';
import type {
  AttestationVerificationResult,
  ChatCompletionsCreateParams,
  DeploymentSettings,
  E2eeOptions,
  MessagesCreateParams,
  ResponsesCreateParams,
  VerifyOptions,
} from './inference-client';

export type VerifyDeploymentOptions<Gateway> = DeploymentSettings<Gateway> &
  VerifyOptions;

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
export type ChatCompletionOptions = StandaloneOptions;
export type EmbeddingOptions = RoutedInferenceOptions & { e2ee?: boolean };
export type ResponseOptions = RoutedInferenceOptions;
export type MessageOptions = InferenceOptions;
export type SystemOneOptions = RoutedInferenceOptions;

export type ChatCompletionInput = ChatCompletionsCreateParams;
export type ChatCompletionInputNonStreaming =
  openai.OpenAI.ChatCompletionCreateParamsNonStreaming;
export type ChatCompletionInputStreaming =
  openai.OpenAI.ChatCompletionCreateParamsStreaming;

type RequiredResponseModel = { model: string };
export type ResponseInput = ResponsesCreateParams & RequiredResponseModel;
export type ResponseInputNonStreaming =
  openai.OpenAI.Responses.ResponseCreateParamsNonStreaming &
    RequiredResponseModel;
export type ResponseInputStreaming =
  openai.OpenAI.Responses.ResponseCreateParamsStreaming & RequiredResponseModel;

export type MessageInput = MessagesCreateParams;
export type MessageInputNonStreaming =
  anthropic.Anthropic.MessageCreateParamsNonStreaming;
export type MessageInputStreaming =
  anthropic.Anthropic.MessageCreateParamsStreaming;

/** Check the deployment for a model without sending a prompt. */
export type VerifyDeployment<Options> = (
  model: string,
  options?: Options,
) => Promise<AttestationVerificationResult>;
