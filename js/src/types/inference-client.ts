import type * as anthropicStreaming from '@anthropic-ai/sdk/core/streaming';
import type * as anthropicMessages from '@anthropic-ai/sdk/resources/messages';
import type * as openaiStreaming from 'openai/core/streaming';
import type * as openaiChat from 'openai/resources/chat/completions';
import type * as openaiResponses from 'openai/resources/responses/responses';
import type * as v from 'valibot';
import type { ChatCompletionRequestSchema } from '../schemas';
import type { SigningAlgo } from './attestation-common';
import type { CompletionSignature } from './chat';
import type { AttestationClientOptions } from './cloud-api';
import type { E2eeVersion } from './e2ee';
import type { Awaitable } from './shared';
import type {
  AttestationPolicy,
  AttestationVerifiers,
  MeasuredDeployment,
  ModelAttestationPolicy,
  ModelAttestationVerifiers,
  VerifiedGatewayAttestation,
  VerifiedModelAttestation,
} from './verification';

export type ChatCompletionsCreateParams = openaiChat.ChatCompletionCreateParams;
export type ChatCompletion = openaiChat.ChatCompletion;
export type ChatCompletionChunk = openaiChat.ChatCompletionChunk;
export type ChatCompletionsStream = openaiStreaming.Stream<ChatCompletionChunk>;
export type ResponsesCreateParams = openaiResponses.ResponseCreateParams;
export type Response = openaiResponses.Response;
export type ResponseStreamEvent = openaiResponses.ResponseStreamEvent;
export type ResponsesStream = openaiStreaming.Stream<ResponseStreamEvent>;
export type MessagesCreateParams = anthropicMessages.MessageCreateParams;
export type Message = anthropicMessages.Message;
export type RawMessageStreamEvent = anthropicMessages.RawMessageStreamEvent;
export type MessagesStream = anthropicStreaming.Stream<RawMessageStreamEvent>;

/** Parsed JSON used to identify a Chat Completions request. */
export type ChatCompletionRequest = v.InferOutput<
  typeof ChatCompletionRequestSchema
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

/** Application policy for the authenticated measurements of one model deployment. */
export type DeploymentPolicy = (
  params: DeploymentPolicyParams,
) => Awaitable<void>;

export type DeploymentPolicyParams = {
  readonly model: string;
  readonly deployment: MeasuredDeployment;
};

/** Advanced verification settings for Gateway evidence used by `InferenceClient`. */
export type GatewayVerificationOptions = {
  /**
   * The generic client cannot observe an HTTPS peer certificate, so Gateway
   * evidence always uses the no-TLS report-data layout.
   */
  readonly includeSpkiFingerprint?: false;
  readonly policy?: AttestationPolicy;
  readonly verifiers?: AttestationVerifiers;
};

/** Gateway-evidence settings supported by the Node-specific inference client. */
export type NodeGatewayVerificationOptions = Omit<
  GatewayVerificationOptions,
  'includeSpkiFingerprint'
> & {
  /**
   * Request and verify the Gateway TLS SPKI fingerprint. Defaults to `true`.
   * Set this to `false` when the configured endpoint is an aggregator or
   * proxy rather than the attested Gateway.
   */
  readonly includeSpkiFingerprint?: boolean;
};

/** Advanced verification settings for model evidence used by `InferenceClient`. */
export type ModelVerificationOptions = {
  readonly policy?: ModelAttestationPolicy;
  readonly verifiers?: ModelAttestationVerifiers;
};

/** Settings shared by generic and Node verified Chat clients. */
export type InferenceClientCommonOptions = {
  /**
   * How long to reuse a successfully verified Gateway/model session for the
   * same model across verify(), Chat, Responses, Messages, and System One.
   * Defaults to 60 minutes. Set `0` to verify every request.
   */
  readonly attestationCacheTimeToLiveMs?: number;
  /** Retain response verification records for this long after the body finishes. Defaults to 60 minutes. */
  readonly responseCacheTimeToLiveMs?: number;
  /**
   * Encrypt Chat payloads directly to the verified model key.
   * Defaults to `false` in both Gateway and direct clients.
   * Enabling E2EE requires verified NEAR model evidence. With E2EE disabled,
   * supported NEAR deployments still use model verification and key routing;
   * Incognito models use Gateway verification only.
   */
  readonly e2ee?: boolean;
  /**
   * E2EE protocol version used when `e2ee` is enabled (`3` or `4`).
   * Defaults to `4`.
   */
  readonly e2eeVersion?: E2eeVersion;
  /**
   * Optional caller-owned allowlist for authenticated model measurements.
   * It receives the model passed to verify() or named by each Chat or
   * System One request.
   * Runs after `modelVerification.verifiers.deployment` when both are supplied.
   */
  readonly deploymentPolicy?: DeploymentPolicy;
  readonly modelVerification?: ModelVerificationOptions;
};

/** OHTTP key attestations are signed with Ed25519 on both endpoint types. */
export type InferenceEncryptionOptions =
  | {
      /** Encapsulate Chat requests with OHTTP. Defaults to false. Independent of Chat E2EE. */
      readonly ohttp?: false;
      /** Signing and field-encryption algorithm. Defaults to ed25519. */
      readonly signingAlgo?: SigningAlgo;
    }
  | {
      readonly ohttp: true;
      /** OHTTP requires Ed25519 evidence. Defaults to ed25519. */
      readonly signingAlgo?: 'ed25519';
    };

/** Configuration for browser-compatible verified Chat Completions. */
export type InferenceClientOptions = Omit<AttestationClientOptions, 'fetch'> &
  InferenceClientCommonOptions & {
    readonly gatewayVerification?: GatewayVerificationOptions;
  } & InferenceEncryptionOptions;

/** Options accepted by the Node-specific `InferenceClient`. */
export type NodeInferenceClientOptions = Omit<
  AttestationClientOptions,
  'fetch'
> &
  InferenceClientCommonOptions & {
    readonly gatewayVerification?: NodeGatewayVerificationOptions;
  } & InferenceEncryptionOptions;

export type VerifyOptions = {
  /** Refresh this model's attestation even while its cached session is valid. */
  readonly forceRefresh?: boolean;
};

/** Gateway and model attestation results, shared by verify() and Chat for this model. */
export type AttestationVerificationResult = {
  readonly gateway: VerifiedGatewayAttestation;
  /** Every returned model report. Empty for Gateway-only models. */
  readonly models: readonly VerifiedModelAttestation[];
  /** Unix time in milliseconds when verification completed. */
  readonly verifiedAt: number;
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
  | VerifiedModelCompletionResult
  | VerifiedGatewayCompletionResult;

/** The supported OpenAI-compatible chat surface. */
export type InferenceChat = {
  readonly completions: InferenceChatCompletions;
};

// Each official create method overloads JSON, streaming and a runtime stream flag.
// Keep its request and result types while removing the per-call retry override.
type SingleAttempt<Options> = Omit<NonNullable<Options>, 'maxRetries'>;
type InferenceResource<Create> = Create extends {
  (body: infer Json, options?: infer Options): infer JsonResult;
  (body: infer Stream, options?: infer Options): infer StreamResult;
  (body: infer Body, options?: infer Options): infer Result;
}
  ? {
      create(body: Json, options?: SingleAttempt<Options>): JsonResult;
      create(body: Stream, options?: SingleAttempt<Options>): StreamResult;
      create(body: Body, options?: SingleAttempt<Options>): Result;
    }
  : never;

export type InferenceChatCompletions = InferenceResource<
  openaiChat.Completions['create']
>;
export type InferenceResponses = InferenceResource<
  openaiResponses.Responses['create']
>;
export type InferenceMessages = InferenceResource<
  anthropicMessages.Messages['create']
>;
