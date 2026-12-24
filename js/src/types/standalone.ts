import type { ResponseReceipt } from '../receipts/receipt';
import type { CloudApiOptions } from './cloud-api';
import type { E2eeModelKey } from './e2ee';
import type {
  AttestationVerificationResult,
  E2eeOptions,
  InferenceChatCompletions,
  InferenceMessages,
  InferenceResponses,
  InferenceSettings,
  VerifyOptions,
} from './inference-client';

export type PreflightOptions<Gateway> = InferenceSettings &
  VerifyOptions & {
    gatewayVerification?: Gateway;
  };

export type InferenceOptions = CloudApiOptions & {
  /** Capture the wire exchange for later verification. Use a new receipt per call. */
  receipt?: ResponseReceipt;
};

type RoutedInferenceOptions = InferenceOptions & {
  /** Pin routing even for plaintext requests. Required for E2EE. */
  modelKey?: E2eeModelKey;
};

export type StandaloneOptions = RoutedInferenceOptions & E2eeOptions;
export type ChatCompletionOptions = StandaloneOptions;
export type EmbeddingOptions = RoutedInferenceOptions & { e2ee?: boolean };
export type ResponseOptions = RoutedInferenceOptions;
export type MessageOptions = InferenceOptions;
export type SystemOneOptions = RoutedInferenceOptions;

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
