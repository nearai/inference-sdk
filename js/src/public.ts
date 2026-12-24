// Shared by the browser and Node entry points. Each binds its own transport.

// Models
export {
  listModels,
  listModelCatalog,
  retrieveModel,
  supportsNearModelAttestation,
} from './cloud-api/models';
export type {
  ListModelsParams,
  RetrieveModelParams,
  Model,
  ModelList,
  ModelArchitecture,
  ModelDatacenter,
  ModelOpenRouter,
  ModelTopProvider,
  ModelPricing,
  UpcomingModelPricing,
} from './types/cloud-api';
export type {
  ModelCatalogParams,
  ModelCatalog,
  ModelCatalogEntry,
  ModelCatalogMetadata,
  ModelAttestationCapabilities,
  ModelCatalogPricing,
  UpcomingCatalogPricing,
  DecimalPrice,
} from './types/cloud-api';

// Standalone inference
export type { InferenceOptions } from './types/standalone';

// Chat Completions
export {
  createChatCompletion,
  type CreateChatCompletion,
} from './inference/standalone';
export type { ChatCompletionOptions } from './types/standalone';
export type {
  InferenceChat,
  InferenceChatCompletions,
  ChatCompletionsCreateParams,
  ChatCompletion,
  ChatCompletionChunk,
} from './types/inference-client';
export type { ChatCompletionsStream } from './types/streams';

// Embeddings
export { createEmbedding, type CreateEmbedding } from './inference/standalone';
export type { EmbeddingOptions } from './types/standalone';
export type {
  InferenceEmbeddings,
  EmbeddingCreateParams,
  CreateEmbeddingResponse,
} from './types/inference-client';

// Responses
export { createResponse, type CreateResponse } from './inference/standalone';
export type { ResponseOptions } from './types/standalone';
export type {
  InferenceResponses,
  ResponsesCreateParams,
  Response,
  ResponseStreamEvent,
} from './types/inference-client';
export type { ResponsesStream } from './types/streams';

// Messages
export { createMessage, type CreateMessage } from './inference/standalone';
export type { MessageOptions } from './types/standalone';
export type {
  InferenceMessages,
  MessagesCreateParams,
  Message,
  RawMessageStreamEvent,
} from './types/inference-client';
export type { MessagesStream } from './types/streams';

// System One
export { systemOne, type SystemOne } from './inference/standalone';
export type { SystemOneOptions } from './types/standalone';
export type { SystemOneParams, SystemOneDecision } from './types/systemone';

// Provider SDKs
export * as openai from './openai.js';
export * as anthropic from './anthropic.js';
export * as typesafe from './typesafe.js';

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
} from './types/inference-client';
export type {
  MeasuredDeployment,
  RuntimeMeasurements,
} from './types/verification';

// Response receipts
export {
  createResponseReceipt,
  verifyResponse,
  type ResponseReceipt,
  type VerifyResponseOptions,
} from './receipts/receipt';
export type {
  VerifiedCompletionResult,
  VerifiedGatewayCompletionResult,
  VerifiedModelCompletionResult,
} from './types/inference-client';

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
  AttestationPolicy,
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
  fetchGoldenMeasurementsMaterials,
  GoldenMeasurementsCatalog,
  type VerifyGoldenMeasurementsParams,
  type GoldenMeasurementsVerifier,
  type CreateDefaultGoldenMeasurementsVerifierParams,
  type GoldenMeasurementsMaterials,
  type GoldenMeasurementsReport,
  type GoldenMeasurementsResult,
} from './golden';

// Response signatures
export { fetchCompletionSignature } from './cloud-api/signature';
export { findModelAttestationsForSignature } from './receipts/signers';
export {
  verifyGatewayResponse,
  verifyModelResponse,
} from './receipts/signatures';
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
  VerifyModelResponseParams,
} from './types/verification';

// End-to-end encryption
export {
  prepareE2eeChatRequest,
  prepareE2eeV4Request,
} from './inference/e2ee-request';
export type {
  E2eeModelKey,
  E2eeVersion,
  E2eeV4EndpointPath,
  PrepareE2eeChatRequestParams,
  PrepareE2eeV4RequestParams,
  PreparedE2eeChatRequest,
} from './types/e2ee';

// Oblivious HTTP
export { verifyOhttpKeyConfig } from './attestation/ohttp';
export { createOhttpFetch } from './transport/ohttp';
export type {
  OhttpAttestation,
  VerifyOhttpKeyConfigParams,
  CreateOhttpFetchParams,
} from './types/ohttp';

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

// Deprecated exports
/** @deprecated Use anthropic instead. */
export * as ant from './anthropic.js';
export type { DeploymentVerifier } from './types/verification';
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
