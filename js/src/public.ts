// Shared by the browser and Node entry points. Each binds its own transport.

// Deployment verification
export type {
  VerifyOptions,
  GatewayVerificationPolicy,
  GatewayDeploymentPolicy,
  ModelVerificationOptions,
  ModelVerificationPolicy,
  DeploymentPolicy,
  DeploymentPolicyParams,
  AttestationVerificationResult,
  DeploymentEvidence,
} from './types/deployment';
export type {
  MeasuredDeployment,
  RuntimeMeasurements,
} from './types/verification';

// Attestation reports
export { fetchModelAttestations } from './cloud-api/attestation';
export type {
  FetchedGatewayAttestation,
  FetchModelAttestationsParams,
  FetchedModelAttestations,
} from './types/cloud-api';
export type {
  AttestationEvidence,
  AttestationEventLog,
  SigningAlgo,
  SigningIdentity,
} from './types/attestation-common';
export type { GatewayAttestation } from './types/attestation-gateway';
export { modelAttestationFromDstack } from './attestation/model';
export type { ModelAttestation } from './types/attestation-model';
export type {
  ComposeManagerAttestation,
  ComposeManagerAction,
  VerifiedComposeManagerAttestation,
} from './types/compose-manager';

// Gateway and model verification
export { verifyGatewayAttestation } from './attestation/gateway';
export { verifyModelAttestation } from './attestation/model';
export type {
  GatewayAttestationPolicy,
  GatewayAttestationVerifiers,
  VerifiedAttestationEvidence,
  TcbStatus,
  GatewayClientBinding,
  GatewayTlsBinding,
  VerifyGatewayAttestationParams,
  VerifiedGatewayAttestation,
  ModelAttestationPolicy,
  ModelAttestationVerifiers,
  ModelClientBinding,
  VerifyModelAttestationParams,
  VerifiedModelAttestation,
  GpuEvidenceStatus,
} from './types/verification';

// Hardware verifiers
export { createDefaultIntelCpuVerifier } from './hardware/intel';
export { createDefaultAmdCpuVerifier } from './hardware/amd';
export { createDefaultNvidiaGpuVerifier } from './hardware/nvidia';
export type {
  CpuVerifiers,
  IntelCpuVerifier,
  CreateDefaultIntelCpuVerifierParams,
  TdxBootMeasurements,
  TdxQuoteVerificationResult,
  AmdCpuVerifier,
  CreateDefaultAmdCpuVerifierParams,
  SnpReportEvidence,
  SnpReportVerificationResult,
  GpuVerifiers,
  NvidiaGpuVerifier,
  CreateDefaultNvidiaGpuVerifierParams,
} from './types/verification';

// Offline collateral
export {
  fetchGatewayCollateral,
  fetchModelCollateral,
  parseModelCollateralParams,
  parseModelCpuCollateralParams,
  modelIntelQuote,
  type FetchGatewayCollateralParams,
  type FetchModelCollateralParams,
  type HardwareSources,
  type ModelCollateralParams,
} from './attestation/collateral';
export { parseIntelCollateralParams } from './hardware/intel';
export type {
  GatewayCollateral,
  ModelCollateral,
  CpuCollateral,
  GpuCollateral,
  IntelTdxCollateral,
  IntelPcsResponse,
  AmdSnpCollateral,
} from './types/collateral';
export type { NvidiaJwks } from './types/nvidia';

// Golden Measurements
export {
  verifyGoldenMeasurements,
  createDefaultGoldenMeasurementsVerifier,
  fetchGoldenMeasurementsCatalog,
  type FetchGoldenMeasurementsCatalogParams,
  GoldenMeasurementsCatalog,
  type VerifyGoldenMeasurementsParams,
  type GoldenMeasurementsVerifier,
  type CreateDefaultGoldenMeasurementsVerifierParams,
  type GoldenMeasurementsMaterials,
  type GoldenMeasurementsReport,
  type GoldenMeasurementsResult,
} from './golden';

// Standalone inference
export type { ModelKey } from './encryption/model-key';
export type { InferenceOptions } from './types/inference';
export type {
  OpenAIRequestOptions,
  OpenAIPromise,
  AnthropicRequestOptions,
  AnthropicPromise,
  TypeSafeRequestOptions,
  TypeSafePromise,
} from './types/providers';

// Chat Completions
export {
  createChatCompletion,
  type CreateChatCompletion,
} from './inference/api';
export type {
  ChatCompletionOptions,
  InferenceChat,
  InferenceChatCompletions,
  ChatCompletionsCreateParams,
  ChatCompletionsCreateParamsNonStreaming,
  ChatCompletionsCreateParamsStreaming,
  ChatCompletion,
  ChatCompletionChunk,
  ChatCompletionsStream,
} from './types/inference';

// Embeddings
export { createEmbedding, type CreateEmbedding } from './inference/api';
export type {
  EmbeddingOptions,
  InferenceEmbeddings,
  EmbeddingCreateParams,
  EmbeddingCreateParamsFloat,
  EmbeddingCreateParamsBase64,
  CreateEmbeddingResponse,
  Base64EmbeddingResponse,
} from './types/inference';

// Image generation
export { generateImage, type GenerateImage } from './inference/api';
export type {
  ImageGenerationOptions,
  InferenceImages,
  ImageGenerateParams,
  ImagesResponse,
} from './types/inference';

// Responses
export { createResponse, type CreateResponse } from './inference/api';
export type {
  ResponseOptions,
  InferenceResponses,
  ResponsesCreateParams,
  ResponsesCreateParamsNonStreaming,
  ResponsesCreateParamsStreaming,
  Response,
  ResponseStreamEvent,
  ResponsesStream,
} from './types/inference';

// Messages
export { createMessage, type CreateMessage } from './inference/api';
export type {
  MessageOptions,
  InferenceMessages,
  MessagesCreateParams,
  MessagesCreateParamsNonStreaming,
  MessagesCreateParamsStreaming,
  Message,
  RawMessageStreamEvent,
  MessagesStream,
} from './types/inference';

// System One
export { systemOne, type SystemOne } from './inference/api';
export type {
  SystemOneOptions,
  SystemOneMethod,
  SystemOneQuestions,
  SystemOneParams,
  SystemOneDecision,
} from './types/inference';

// Response receipts
export {
  createResponseReceipt,
  verifyResponse,
  type ResponseReceipt,
  type VerifyResponseOptions,
} from './response/receipt';
export type {
  VerifiedCompletionResult,
  VerifiedGatewayCompletionResult,
  VerifiedModelCompletionResult,
} from './types/response';

// Response signatures
export { fetchCompletionSignature } from './cloud-api/signature';
export { findModelAttestationsForSignature } from './response/signers';
export {
  verifyGatewayResponse,
  verifyModelResponse,
} from './response/signatures';
export type {
  CompletionSignature,
  CompletionSignatureKind,
  CompletionSignatureReference,
} from './types/chat';
export type {
  FetchCompletionSignatureParams,
  FindModelAttestationsForSignatureParams,
} from './types/cloud-api';
export type {
  VerifyGatewayResponseParams,
  ModelResponseContext,
  VerifyModelResponseParams,
} from './types/verification';

// End-to-end encryption
export {
  prepareE2eeChatRequest,
  prepareE2eeV4Request,
} from './encryption/request';
export type {
  E2eeVersion,
  E2eeV4EndpointPath,
  PrepareE2eeChatRequestParams,
  PrepareE2eeV4RequestParams,
  PreparedE2eeRequest,
} from './types/e2ee';

// Oblivious HTTP
export { verifyOhttpKeyConfig } from './attestation/ohttp';
export { createOhttpFetch } from './transport/ohttp';
export type {
  OhttpAttestation,
  VerifyOhttpKeyConfigParams,
  CreateOhttpFetchParams,
} from './types/ohttp';

// Model attestation capabilities
export { supportsNearModelAttestation } from './cloud-api/metadata';
export type { ModelAttestationCapabilities } from './types/cloud-api';

// Shared configuration and utilities
export {
  DEFAULT_NEAR_AI_CLOUD_BASE_URL,
  NO_ALIASING_HEADER,
} from './cloud-api/connection';
export type { Awaitable } from './types/shared';

// Errors
export {
  getSdkError,
  ApiError,
  isApiError,
  VerificationError,
  isVerificationError,
  type SdkErrorOptions,
  type ApiErrorCode,
  type ApiErrorJson,
  type ApiFailure,
  type VerificationErrorCode,
  type VerificationErrorJson,
  type VerificationFailure,
} from './utils/errors';

// Provider SDKs
export * as openai from './openai.js';
export * as anthropic from './anthropic.js';
export * as typesafe from './typesafe.js';

// Deprecated exports
/** @deprecated Use anthropic instead. */
export * as ant from './anthropic.js';
export type { E2eeModelKey, PreparedE2eeChatRequest } from './compat/e2ee';
export type {
  AttestationPolicy,
  DeploymentVerifier,
} from './types/verification';
export type {
  AttestationClientOptions,
  ModelMetadata,
} from './compat/attestation-client';
export {
  createTdxQuoteVerifier,
  createGpuEvidenceVerifier,
} from './compat/verifiers';
export type {
  TdxQuoteVerifier,
  CreateTdxQuoteVerifierParams,
  GpuEvidenceVerifier,
  CreateGpuEvidenceVerifierParams,
} from './compat/verifiers';
export { findModelAttestationForSignature } from './compat/receipts';
export type { FindModelAttestationForSignatureParams } from './compat/receipts';
export type {
  InferenceSystemOne,
  SystemOneAnswer,
  SystemOneBoxCoordinates,
  SystemOneImageAsset,
  SystemOneQuestion,
  SystemOneRequest,
  SystemOneRequestOptions,
  SystemOneResponse,
  SystemOneResult,
} from './compat/systemone';
