import type * as anthropic from '@anthropic-ai/sdk';
import type * as openai from 'openai';
import type * as v from 'valibot';
import type {
  GoldenMeasurementsResult,
  GoldenMeasurementsVerifier,
} from '../golden';
import type { InferenceRequestSchema } from '../schemas';
import type { SigningAlgo } from './attestation-common';
import type { CompletionSignature } from './chat';
import type { CloudApiOptions } from './cloud-api';
import type { E2eeModelKey, E2eeVersion } from './e2ee';
import type { Awaitable } from './shared';
import type {
  AttestationPolicy,
  GatewayAttestationVerifiers,
  MeasuredDeployment,
  ModelAttestationPolicy,
  ModelAttestationVerifiers,
  VerifiedGatewayAttestation,
  VerifiedModelAttestation,
} from './verification';

export type ChatCompletionsCreateParams =
  openai.OpenAI.ChatCompletionCreateParams;
export type ChatCompletion = openai.OpenAI.ChatCompletion;
export type ChatCompletionChunk = openai.OpenAI.ChatCompletionChunk;
export type EmbeddingCreateParams = openai.OpenAI.EmbeddingCreateParams;
type WithReceiptId<T> = T & { id?: string };
export type CreateEmbeddingResponse =
  WithReceiptId<openai.OpenAI.CreateEmbeddingResponse>;
// The OpenAI SDK exposes the encoded response only through its first overload.
export type EncodedEmbeddingResponse =
  openai.OpenAI.Embeddings['create'] extends {
    (
      body: EmbeddingCreateParams & { encoding_format: 'base64' },
    ): openai.APIPromise<infer Encoded>;
    (body: EmbeddingCreateParams): unknown;
  }
    ? WithReceiptId<Encoded>
    : never;
export type ResponsesCreateParams =
  openai.OpenAI.Responses.ResponseCreateParams;
export type Response = openai.OpenAI.Responses.Response;
export type ResponseStreamEvent = openai.OpenAI.Responses.ResponseStreamEvent;
export type MessagesCreateParams = anthropic.Anthropic.MessageCreateParams;
export type Message = anthropic.Anthropic.Message;
export type RawMessageStreamEvent = anthropic.Anthropic.RawMessageStreamEvent;

/** Parsed JSON used to identify a Chat Completions request. */
export type ChatCompletionRequest = v.InferOutput<
  typeof InferenceRequestSchema
>;

/** JSON object preserved by the secure Chat transport. */
export type SecureChatJsonObject = Record<string, unknown>;

/** Parsed JSON accepted by the E2EE Chat Completions path. */
export type SecureChatCompletionRequest = ChatCompletionRequest &
  SecureChatJsonObject;

/** Parsed JSON returned by the secure Chat Completions path. */
export type SecureChatCompletionResponse = SecureChatJsonObject;

/** Parsed JSON in one secure Chat Completions SSE event. */
export type SecureChatCompletionStreamChunk = SecureChatJsonObject;

/** Check the Gateway before requesting model information. */
export type GatewayDeploymentPolicy = (
  deployment: MeasuredDeployment,
) => Awaitable<void>;

/** Check a verified model deployment against the requested model ID. */
export type DeploymentPolicy = (
  params: DeploymentPolicyParams,
) => Awaitable<void>;

export type DeploymentPolicyParams = {
  readonly model: string;
  readonly deployment: MeasuredDeployment;
};

export type GatewayVerificationPolicy = AttestationPolicy & {
  readonly deployment?: GatewayDeploymentPolicy;
};

export type ModelVerificationPolicy = ModelAttestationPolicy & {
  readonly deployment?: DeploymentPolicy;
};

/** Gateway checks shared by all transports. */
export type GatewaySettings = {
  readonly policy?: GatewayVerificationPolicy;
  readonly verifiers?: GatewayAttestationVerifiers;
};

/** Verification policy and hardware verifiers for model reports. */
export type ModelVerificationOptions = {
  readonly policy?: ModelVerificationPolicy;
  readonly verifiers?: ModelAttestationVerifiers;
};

/** The Gateway signs OHTTP key attestations with Ed25519. */
type OhttpOptions =
  | {
      /** Verify the OHTTP key configuration. Clients also use it for inference. */
      readonly ohttp?: false;
      /** Signing and field-encryption algorithm. Defaults to ed25519. */
      readonly signingAlgo?: SigningAlgo;
    }
  | {
      readonly ohttp: true;
      /** OHTTP requires Ed25519 evidence. Defaults to ed25519. */
      readonly signingAlgo?: 'ed25519';
    };

type ModelKeyOptions = {
  /** Request a process-scoped model key. Sending with this key requires Chat E2EE v4. */
  readonly modelKeyMode?: 'ephemeral';
};

export type E2eeOptions = ModelKeyOptions & {
  /**
   * Encrypt Chat or Embeddings payloads to the model key.
   * Embeddings require v4 with the default model key.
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

/** Deployment settings shared by clients and standalone preflight. */
export type DeploymentSettings<Gateway = GatewaySettings> = Omit<
  CloudApiOptions,
  'fetch'
> &
  OhttpOptions &
  ModelKeyOptions & {
    /** Set true to check Gateway and model evidence against the production catalog, or supply a verifier. Defaults to false. */
    goldenMeasurements?: boolean | GoldenMeasurementsVerifier;
    readonly gatewayVerification?: Gateway;
    readonly modelVerification?: ModelVerificationOptions;
  };

export type InferenceConfigInput<Gateway = GatewaySettings> =
  DeploymentSettings<Gateway> &
    E2eeOptions & {
      /** @deprecated Use modelVerification.policy.deployment with the same callback. */
      readonly deploymentPolicy?: DeploymentPolicy;
      /**
       * How long to reuse a successfully verified Gateway/model session for the
       * same model across verifyDeployment() and inference requests.
       * Defaults to 60 minutes. Set `0` to verify every request.
       */
      readonly attestationCacheTimeToLiveMs?: number;
      /** Retain response verification records for this long after the body finishes. Defaults to 60 minutes. */
      readonly responseCacheTimeToLiveMs?: number;
    };

export type VerifyOptions = {
  /** Refresh this model's attestation and the online Golden catalog when enabled. */
  readonly forceRefresh?: boolean;
};

/** Reports that passed attestation and deployment policy checks. */
export type DeploymentEvidence = {
  readonly gateway: VerifiedGatewayAttestation;
  /** Verified model reports. Empty for Gateway-only models. */
  readonly models: readonly VerifiedModelAttestation[];
  /** Unix time in milliseconds when verification completed. */
  readonly verifiedAt: number;
};

/** Successful preflight, including the Golden match when enabled. */
export type AttestationVerificationResult = DeploymentEvidence & {
  goldenMeasurements?: GoldenMeasurementsResult;
  /** Selected routing and encryption key for this deployment, if available. */
  modelKey?: E2eeModelKey;
  /** Authenticated OHTTP key configuration when OHTTP was requested. */
  ohttpKeyConfig?: Uint8Array;
};

/** A response signature verified against the model evidence used for the request. */
export type VerifiedModelCompletionResult = {
  readonly id: string;
  /** @deprecated Use `id` instead. */
  readonly completionId: string;
  readonly signatureKind: 'provider_tee';
  readonly signature: CompletionSignature;
  /** Verified reports sharing the request's selected signer. */
  readonly attestations: readonly VerifiedModelAttestation[];
  /**
   * Report used to select the request's model public key, retained for compatibility.
   * @deprecated Use `attestations` for all verified reports sharing the selected signer.
   */
  readonly attestation: VerifiedModelAttestation;
};

/** A response signature verified against the Gateway evidence used for the request. */
export type VerifiedGatewayCompletionResult = {
  readonly id: string;
  /** @deprecated Use `id` instead. */
  readonly completionId: string;
  readonly signatureKind: 'gateway';
  readonly signature: CompletionSignature;
  readonly attestation: VerifiedGatewayAttestation;
};

/** Successful byte-exact response verification. */
export type VerifiedCompletionResult =
  VerifiedModelCompletionResult | VerifiedGatewayCompletionResult;

/** The supported OpenAI-compatible chat surface. */
export type InferenceChat = {
  readonly completions: InferenceChatCompletions;
};

// Preserve the providers' JSON, streaming and dynamic-stream overloads.
export type InferenceChatCompletions = Pick<
  openai.OpenAI.Chat.Completions,
  'create'
>;
export type InferenceEmbeddings = {
  create(
    body: EmbeddingCreateParams & { encoding_format: 'base64' },
    options?: openai.OpenAI.RequestOptions,
  ): openai.APIPromise<EncodedEmbeddingResponse>;
  create(
    body: EmbeddingCreateParams & { encoding_format?: 'float' },
    options?: openai.OpenAI.RequestOptions,
  ): openai.APIPromise<CreateEmbeddingResponse>;
  create(
    body: EmbeddingCreateParams,
    options?: openai.OpenAI.RequestOptions,
  ): openai.APIPromise<CreateEmbeddingResponse | EncodedEmbeddingResponse>;
};
export type InferenceResponses = Pick<openai.OpenAI.Responses, 'create'>;
export type InferenceMessages = Pick<anthropic.Anthropic.Messages, 'create'>;
