import type { ModelKey } from '../inference/model-key';
import type { ResponseReceipt } from '../receipts/receipt';
import type { CloudApiOptions } from './cloud-api';
import type {
  AttestationVerificationResult,
  DeploymentSettings,
  E2eeOptions,
  InferenceChatCompletions,
  InferenceMessages,
  InferenceResponses,
  VerifyOptions,
} from './inference-client';

export type VerifyDeploymentOptions<Gateway> = DeploymentSettings<Gateway> &
  VerifyOptions;

export type InferenceOptions = CloudApiOptions & {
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

export type ChatCompletionInput = Parameters<
  InferenceChatCompletions['create']
>[0];
export type ResponseInput = Parameters<InferenceResponses['create']>[0] & {
  model: string;
};
export type MessageInput = Parameters<InferenceMessages['create']>[0];

/** Check the deployment for a model without sending a prompt. */
export type VerifyDeployment<Options> = (
  model: string,
  options?: Options,
) => Promise<AttestationVerificationResult>;
